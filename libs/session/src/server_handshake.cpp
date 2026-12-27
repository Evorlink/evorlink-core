// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/session/server_handshake.hpp>

#include <evorlink/protocol/handshake/cookie.hpp>

#include "internal.hpp"

namespace evorlink::session
{

using namespace std::chrono_literals;
using protocol::ProtocolErrorCode;
namespace handshake = protocol::handshake;

namespace
{

auto at_capacity()
{
    return detail::failure(ProtocolErrorCode::ResourceLimit, "Handshake resource limit reached.");
}

// Own reconstructed bytes until the server has computed the prologue and binding.
struct RequestFrames
{
    Datagram initial;
    Datagram retry;
    handshake::RequestTranscript transcript;
};

auto reconstruct(const handshake::FrameView & frame) -> common::Result<RequestFrames>
{
    auto init = std::get<handshake::Init>(frame.message);
    if (!init.cookie) {
        return RequestFrames {{}, {}, {frame}};
    }

    handshake::Retry retry {init.random, *init.cookie};
    init.cookie.reset();
    auto original = detail::encode(init, 0, frame.extensions());
    if (!original) {
        return std::unexpected(std::move(original.error()));
    }
    auto challenge = detail::encode(retry, 0);
    if (!challenge) {
        return std::unexpected(std::move(challenge.error()));
    }
    auto initial = handshake::decode_frame(*original);
    auto retry_frame = handshake::decode_frame(*challenge);
    if (!initial || !retry_frame) {
        return detail::unexpected_frame();
    }

    return RequestFrames {
        std::move(*original),
        std::move(*challenge),
        {*initial, *retry_frame, frame},
    };
}

auto result_frame(
    const crypto::SecretKey & finish,
    std::uint64_t id,
    std::optional<std::uint16_t> reason
) -> common::Result<Datagram>
{
    handshake::Message message = handshake::Ack {};
    if (reason) {
        message = handshake::Reject {.reason_code = *reason};
    }
    auto header = detail::encode_header(message, id);
    if (!header) {
        return std::unexpected(std::move(header.error()));
    }
    auto proof = reason ? handshake::compute_reject_proof(finish, *header, *reason)
                        : handshake::compute_ack_proof(finish, *header);
    if (!proof) {
        return std::unexpected(std::move(proof.error()));
    }
    if (reason) {
        std::get<handshake::Reject>(message).proof = *proof;
    } else {
        std::get<handshake::Ack>(message).proof = *proof;
    }
    return detail::encode(message, id);
}

} // namespace

ServerHandshake::ServerHandshake(crypto::SecretKey local, Authorize authorize, ServerOptions options)
    : local_(std::move(local))
    , authorize_(std::move(authorize))
    , options_(options)
{}

auto ServerHandshake::find_session(std::uint64_t id) const -> std::shared_ptr<Session>
{
    auto it = sessions_.find(id);
    if (it == sessions_.end() || it->second->closed()) {
        return {};
    }
    return it->second;
}

auto ServerHandshake::active_sessions() const -> std::vector<std::shared_ptr<Session>>
{
    std::vector<std::shared_ptr<Session>> active;
    active.reserve(sessions_.size());
    for (const auto & [id, session] : sessions_) {
        if (!session->closed()) {
            active.push_back(session);
        }
    }
    return active;
}

auto ServerHandshake::poll(TimePoint now) -> void
{
    if (now - rotated_ >= 60s) {
        previous_key_.reset();
    }
    std::erase_if(pending_, [now](const auto & item) {
        return now >= item.second.deadline;
    });
    std::erase_if(sessions_, [now](const auto & item) {
        auto & session = *item.second;
        std::lock_guard lock(session.mutex_);
        return session.expire(now);
    });
    std::erase_if(results_, [&](const auto & item) {
        return now >= item.second.deadline || (item.second.accepted && !sessions_.contains(item.first));
    });
}

auto ServerHandshake::allow_request(const Endpoint & source, TimePoint now) -> bool
{
    if (now - rate_start_ >= 1s || requests_ == 0) {
        rate_start_ = now;
        requests_ = 0;
        requests_by_ip_.clear();
        poll(now);
    }
    if (requests_ >= options_.requests_per_second) {
        return false;
    }
    ++requests_;
    return ++requests_by_ip_[source.address()] <= options_.requests_per_ip;
}

auto ServerHandshake::rotate_cookie_key(TimePoint now) -> common::Status
{
    if (cookie_key_ && now - rotated_ < 10min) {
        return {};
    }
    auto key = crypto::generate_key();
    if (!key) [[unlikely]] {
        return std::unexpected(std::move(key.error()));
    }
    previous_key_ = std::move(cookie_key_);
    cookie_key_ = std::move(*key);
    rotated_ = now;
    return {};
}

auto ServerHandshake::allocate_id() const -> common::Result<std::uint64_t>
{
    std::uint64_t id {};
    do {
        if (auto status = crypto::random_bytes(std::as_writable_bytes(std::span(&id, 1))); !status) {
            return std::unexpected(std::move(status.error()));
        }
    } while (!id || pending_.contains(id) || sessions_.contains(id) || results_.contains(id));
    return id;
}

auto ServerHandshake::receive(
    const Endpoint & source,
    std::span<const std::byte> frame,
    TimePoint now,
    std::uint64_t unix_seconds
) -> common::Result<Datagram>
{
    if (!detail::valid_limit(options_.frame_limit)) {
        return detail::failure(ProtocolErrorCode::InvalidFrameLimit, "Invalid server frame limit.");
    }
    if (!source.port() || source.address().is_unspecified()) {
        return detail::failure(ProtocolErrorCode::InvalidEndpoint, "Missing client address or port.");
    }
    if (!allow_request(source, now)) {
        return at_capacity();
    }
    auto decoded = handshake::decode_frame(frame);
    if (!decoded) {
        return std::unexpected(std::move(decoded.error()));
    }
    if (std::holds_alternative<handshake::Init>(decoded->message)) {
        return handle_init(source, *decoded, now, unix_seconds);
    }
    if (std::holds_alternative<handshake::Confirm>(decoded->message)) {
        return handle_confirm(source, *decoded, now);
    }
    return detail::unexpected_frame();
}

auto ServerHandshake::handle_init(
    const Endpoint & source,
    const handshake::FrameView & frame,
    TimePoint now,
    std::uint64_t unix_seconds
) -> common::Result<Datagram>
{
    const auto & init = std::get<handshake::Init>(frame.message);
    auto request = reconstruct(frame);
    if (!request) {
        return std::unexpected(std::move(request.error()));
    }
    const auto & initial = request->transcript.initial;
    if (options_.require_cookie) {
        if (auto status = rotate_cookie_key(now); !status) {
            return std::unexpected(std::move(status.error()));
        }
        const auto address = source.address();
        const auto v4 = address.is_v4() ? address.to_v4().to_bytes() : asio::ip::address_v4::bytes_type {};
        const auto v6 = address.is_v6() ? address.to_v6().to_bytes() : asio::ip::address_v6::bytes_type {};
        const handshake::CookieEndpoint endpoint {
            address.is_v4() ? detail::Bytes(std::as_bytes(std::span(v4))) : detail::Bytes(std::as_bytes(std::span(v6))),
            source.port(),
        };

        if (!init.cookie) {
            auto cookie = handshake::generate_cookie(*cookie_key_, endpoint, initial, unix_seconds);
            if (!cookie) {
                return std::unexpected(std::move(cookie.error()));
            }
            return detail::encode(handshake::Retry {init.random, *cookie}, 0);
        }
        auto status = handshake::verify_cookie(*cookie_key_, endpoint, initial, *init.cookie, unix_seconds);
        if (!status && previous_key_ && now - rotated_ < 60s) {
            status = handshake::verify_cookie(*previous_key_, endpoint, initial, *init.cookie, unix_seconds);
        }
        if (!status) {
            return std::unexpected(std::move(status.error()));
        }
    } else if (init.cookie) {
        return detail::unexpected_frame();
    }

    std::size_t count = 0;
    for (const auto & [id, pending] : pending_) {
        if (pending.endpoint.address() == source.address()) {
            ++count;
        }
        if (pending.endpoint == source && pending.random == init.random) {
            if (now >= pending.deadline || !std::ranges::equal(pending.request, frame.bytes)) {
                return detail::unexpected_frame();
            }
            return pending.response;
        }
    }
    for (const auto & [id, result] : results_) {
        if (result.endpoint == source && result.random == init.random) {
            return detail::unexpected_frame();
        }
    }
    if (count >= options_.pending_per_ip || pending_.size() >= options_.pending_limit ||
        pending_.size() + results_.size() >= options_.result_limit) {
        return at_capacity();
    }

    std::array<std::byte, protocol::wire::MAX_HANDSHAKE_SIZE> prologue;
    auto size = handshake::build_prologue(initial.header_bytes(), init.random, prologue);
    if (!size) {
        return std::unexpected(std::move(size.error()));
    }
    auto noise = crypto::NoiseXK::responder(local_, std::span(prologue).first(*size));
    if (!noise) {
        return std::unexpected(std::move(noise.error()));
    }
    std::array<std::byte, 2> limit;
    auto read = noise->read_message(init.noise_message, limit, [](detail::Bytes bytes) {
        return bytes.size() == 2 && detail::valid_limit(detail::decode_limit(bytes));
    });
    if (!read) {
        return std::unexpected(std::move(read.error()));
    }

    const auto selected = std::min(options_.frame_limit, detail::decode_limit(limit));
    auto id = allocate_id();
    if (!id) {
        return std::unexpected(std::move(id.error()));
    }
    handshake::Response response {.random = init.random};
    auto header = detail::encode_header(response, *id);
    if (!header) {
        return std::unexpected(std::move(header.error()));
    }
    auto binding = handshake::compute_binding(request->transcript, *header, init.random);
    if (!binding) {
        return std::unexpected(std::move(binding.error()));
    }

    detail::ResponsePayload payload;
    auto end = std::ranges::copy(*binding, payload.begin()).out;
    std::ranges::copy(detail::encode_limit(selected), end);
    auto written = noise->write_message(payload, response.noise_message);
    if (!written) {
        return std::unexpected(std::move(written.error()));
    }
    auto packet = detail::encode(response, *id);
    if (!packet) {
        return std::unexpected(std::move(packet.error()));
    }
    pending_.emplace(*id, Pending {
        .endpoint = source,
        .random = init.random,
        .request = Datagram(frame.bytes.begin(), frame.bytes.end()),
        .response = *packet,
        .noise = std::move(*noise),
        .frame_limit = selected,
        .deadline = now + 30s,
    });
    return packet;
}

auto ServerHandshake::rejection(const crypto::PublicKey & peer) const -> std::optional<std::uint16_t>
{
    if (!authorize_ || !authorize_(peer)) {
        return 1;
    }
    const auto count = std::ranges::count_if(sessions_, [&](const auto & item) {
        return item.second->peer_static() == peer;
    });
    if (sessions_.size() >= options_.session_limit || static_cast<std::size_t>(count) >= options_.sessions_per_key) {
        return 2;
    }
    return {};
}

auto ServerHandshake::handle_confirm(
    const Endpoint & source,
    const handshake::FrameView & frame,
    TimePoint now
) -> common::Result<Datagram>
{
    const auto id = frame.header.session_id;
    if (auto it = results_.find(id); it != results_.end()) {
        const auto & cached = it->second;
        if (now >= cached.deadline || source != cached.endpoint ||
            !std::ranges::equal(frame.bytes, cached.confirm) || (cached.accepted && !find_session(id))) {
            return detail::unexpected_frame();
        }
        return cached.response;
    }

    auto it = pending_.find(id);
    if (it == pending_.end() || it->second.endpoint != source || now >= it->second.deadline) {
        return detail::unexpected_frame();
    }
    auto digest = handshake::compute_confirm_digest(frame.header_bytes());
    if (!digest) {
        return std::unexpected(std::move(digest.error()));
    }
    const auto & confirm = std::get<handshake::Confirm>(frame.message);
    crypto::Digest payload;
    auto read = it->second.noise.read_message(confirm.noise_message, payload, [&](detail::Bytes bytes) {
        return crypto::constant_time_equal(bytes, *digest);
    });
    if (!read) {
        return std::unexpected(std::move(read.error()));
    }

    // Only an authenticated CONFIRM consumes the pending handshake.
    auto pending = std::move(it->second);
    pending_.erase(it);
    auto split = pending.noise.split();
    if (!split) {
        return std::unexpected(std::move(split.error()));
    }
    auto keys = handshake::derive_keys(*split);
    if (!keys) {
        return std::unexpected(std::move(keys.error()));
    }
    // Closing a session immediately frees its capacity, even within the current rate interval.
    poll(now);
    const auto reason = rejection(split->peer_static);
    auto result = result_frame(keys->finish, id, reason);
    if (!result) {
        return std::unexpected(std::move(result.error()));
    }
    if (!reason) {
        Session::Keys traffic {std::move(keys->s2c), std::move(keys->c2s)};
        sessions_.emplace(id, std::shared_ptr<Session>(new Session(
            id, source, split->peer_static, pending.frame_limit, std::move(traffic), false, now
        )));
    }

    results_.emplace(id, CachedResult {
        .endpoint = source,
        .random = pending.random,
        .confirm = Datagram(frame.bytes.begin(), frame.bytes.end()),
        .response = *result,
        .deadline = now + 35s,
        .accepted = !reason,
    });
    return result;
}

} // namespace evorlink::session
