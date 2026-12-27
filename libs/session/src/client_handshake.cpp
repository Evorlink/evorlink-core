// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/session/client_handshake.hpp>

#include "internal.hpp"

namespace evorlink::session
{

using namespace std::chrono_literals;
using protocol::ProtocolErrorCode;
namespace handshake = protocol::handshake;

auto ClientHandshake::state() const -> ClientState
{
    return session_ && session_->closed() ? ClientState::Closed : state_;
}

auto ClientHandshake::cancel() -> void
{
    if (session_) {
        session_->close();
    }
    state_ = ClientState::Closed;
    noise_.reset();
    keys_.reset();
    initial_.clear();
    retry_.clear();
    outgoing_.clear();
}

auto ClientHandshake::schedule(TimePoint now) -> void
{
    interval_ = 1s;
    next_send_ = now + interval_;
}

auto ClientHandshake::start(
    const crypto::SecretKey & local,
    const crypto::PublicKey & server,
    const Endpoint & endpoint,
    TimePoint now,
    std::uint16_t frame_limit,
    std::span<const std::byte> extensions
) -> common::Result<Datagram>
{
    if (state_ != ClientState::Idle) {
        return detail::unexpected_frame();
    }
    if (!detail::valid_limit(frame_limit)) {
        return detail::failure(ProtocolErrorCode::InvalidFrameLimit, "Invalid client frame limit.");
    }
    if (!endpoint.port() || endpoint.address().is_unspecified()) {
        return detail::failure(ProtocolErrorCode::InvalidEndpoint, "Missing server address or port.");
    }

    handshake::Init init;
    if (auto status = crypto::random_bytes(init.random); !status) {
        return std::unexpected(std::move(status.error()));
    }
    auto header = detail::encode_header(init, 0, extensions);
    if (!header) {
        return std::unexpected(std::move(header.error()));
    }
    std::array<std::byte, protocol::wire::MAX_HANDSHAKE_SIZE> prologue;
    auto size = handshake::build_prologue(*header, init.random, prologue);
    if (!size) {
        return std::unexpected(std::move(size.error()));
    }
    auto noise = crypto::NoiseXK::initiator(local, server, std::span(prologue).first(*size));
    if (!noise) {
        return std::unexpected(std::move(noise.error()));
    }
    auto written = noise->write_message(detail::encode_limit(frame_limit), init.noise_message);
    if (!written) {
        return std::unexpected(std::move(written.error()));
    }
    auto packet = detail::encode(init, 0, extensions);
    if (!packet) {
        return std::unexpected(std::move(packet.error()));
    }

    endpoint_ = endpoint;
    frame_limit_ = frame_limit;
    noise_ = std::move(*noise);
    initial_ = *packet;
    outgoing_ = std::move(*packet);
    state_ = ClientState::WaitResponse;
    deadline_ = now + 30s;
    schedule(now);
    return outgoing_;
}

auto ClientHandshake::next_wakeup() const noexcept -> TimePoint
{
    return std::min(next_send_, deadline_);
}

auto ClientHandshake::poll(TimePoint now) -> common::Result<Datagram>
{
    if (state_ != ClientState::WaitResponse && state_ != ClientState::WaitAck) {
        return Datagram {};
    }
    if (now >= deadline_) {
        cancel();
        return detail::failure(ProtocolErrorCode::Expired, "Handshake timed out.");
    }
    if (now < next_send_) {
        return Datagram {};
    }
    interval_ = std::min(8s, 2 * interval_);
    next_send_ = now + interval_;
    return outgoing_;
}

auto ClientHandshake::receive(const Endpoint & source, std::span<const std::byte> frame, TimePoint now)
    -> common::Result<Datagram>
{
    if (state_ != ClientState::WaitResponse && state_ != ClientState::WaitAck) {
        return detail::unexpected_frame();
    }
    if (now >= deadline_) {
        cancel();
        return detail::failure(ProtocolErrorCode::Expired, "Handshake timed out.");
    }
    if (source != endpoint_) {
        return detail::failure(ProtocolErrorCode::InvalidEndpoint, "Unexpected handshake endpoint.");
    }

    auto decoded = handshake::decode_frame(frame);
    if (!decoded) {
        return std::unexpected(std::move(decoded.error()));
    }
    if (state_ == ClientState::WaitAck) {
        return finish(*decoded, now);
    }
    if (std::holds_alternative<handshake::Retry>(decoded->message) && retry_.empty()) {
        return retry(*decoded, now);
    }
    if (std::holds_alternative<handshake::Response>(decoded->message)) {
        return respond(*decoded, now);
    }
    return detail::unexpected_frame();
}

auto ClientHandshake::retry(const handshake::FrameView & frame, TimePoint now) -> common::Result<Datagram>
{
    const auto & retry = std::get<handshake::Retry>(frame.message);
    auto initial = handshake::decode_frame(initial_);
    if (!initial) {
        return std::unexpected(std::move(initial.error()));
    }
    auto init = std::get<handshake::Init>(initial->message);
    if (init.random != retry.random) {
        return detail::unexpected_frame();
    }

    // Reuse M1 and the original extension bytes without advancing Noise.
    init.cookie = retry.cookie;
    auto packet = detail::encode(init, 0, initial->extensions());
    if (!packet) {
        return std::unexpected(std::move(packet.error()));
    }
    retry_.assign(frame.bytes.begin(), frame.bytes.end());
    outgoing_ = std::move(*packet);
    schedule(now);
    return outgoing_;
}

auto ClientHandshake::respond(const handshake::FrameView & frame, TimePoint now) -> common::Result<Datagram>
{
    const auto & response = std::get<handshake::Response>(frame.message);
    auto initial = handshake::decode_frame(initial_);
    if (!initial) {
        return std::unexpected(std::move(initial.error()));
    }
    handshake::RequestTranscript request {*initial};
    if (!retry_.empty()) {
        auto retry = handshake::decode_frame(retry_);
        auto retried = handshake::decode_frame(outgoing_);
        if (!retry || !retried) {
            return detail::unexpected_frame();
        }
        request.retry = *retry;
        request.retried_init = *retried;
    }

    auto binding = handshake::compute_binding(request, frame.header_bytes(), response.random);
    if (!binding) {
        return std::unexpected(std::move(binding.error()));
    }
    const auto id = frame.header.session_id;
    handshake::Confirm confirm;
    auto header = detail::encode_header(confirm, id);
    if (!header) {
        return std::unexpected(std::move(header.error()));
    }
    auto digest = handshake::compute_confirm_digest(*header);
    if (!digest) {
        return std::unexpected(std::move(digest.error()));
    }

    detail::ResponsePayload payload;
    auto read = noise_->read_message(response.noise_message, payload, [&](detail::Bytes bytes) {
        if (bytes.size() != payload.size() || !crypto::constant_time_equal(bytes.first(binding->size()), *binding)) {
            return false;
        }
        const auto limit = detail::decode_limit(bytes.last(2));
        return detail::valid_limit(limit) && limit <= frame_limit_;
    });
    if (!read) {
        return std::unexpected(std::move(read.error()));
    }

    auto written = noise_->write_message(*digest, confirm.noise_message);
    if (!written) {
        cancel();
        return std::unexpected(std::move(written.error()));
    }
    auto split = noise_->split();
    noise_.reset();
    if (!split) {
        cancel();
        return std::unexpected(std::move(split.error()));
    }
    auto keys = handshake::derive_keys(*split);
    if (!keys) {
        cancel();
        return std::unexpected(std::move(keys.error()));
    }
    auto packet = detail::encode(confirm, id);
    if (!packet) {
        cancel();
        return std::unexpected(std::move(packet.error()));
    }

    id_ = id;
    peer_ = split->peer_static;
    frame_limit_ = detail::decode_limit(std::span(payload).last(2));
    keys_ = std::move(*keys);
    outgoing_ = std::move(*packet);
    initial_.clear();
    retry_.clear();
    state_ = ClientState::WaitAck;
    schedule(now);
    return outgoing_;
}

auto ClientHandshake::finish(const handshake::FrameView & frame, TimePoint now) -> common::Result<Datagram>
{
    if (frame.header.session_id != id_) {
        return detail::unexpected_frame();
    }
    if (auto status = handshake::verify_proof(keys_->finish, frame); !status) {
        return std::unexpected(std::move(status.error()));
    }
    if (const auto * reject = std::get_if<handshake::Reject>(&frame.message)) {
        rejection_ = reject->reason_code;
        cancel();
        return Datagram {};
    }

    Session::Keys traffic {std::move(keys_->c2s), std::move(keys_->s2c)};
    keys_.reset();
    session_.reset(new Session(id_, endpoint_, peer_, frame_limit_, std::move(traffic), true, now));
    outgoing_.clear();
    state_ = ClientState::Established;
    return session_->send_control(protocol::control::Keepalive {}, now);
}

} // namespace evorlink::session
