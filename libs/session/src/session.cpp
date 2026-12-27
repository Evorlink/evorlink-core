// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/session/session.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <utility>

#include <evorlink/crypto/aead.hpp>
#include <evorlink/protocol/control/codec.hpp>
#include <evorlink/protocol/protocol_error.hpp>
#include <evorlink/protocol/wire/codec.hpp>

namespace evorlink::session
{

using namespace std::chrono_literals;
using protocol::ProtocolErrorCode;
namespace control = protocol::control;
namespace wire = protocol::wire;

namespace
{

constexpr std::uint64_t MAX_SEQUENCE = 0xffffffff;
constexpr std::uint64_t REKEY_SEQUENCE = 0xf0000000;
constexpr auto HEARTBEAT_INTERVAL = 20s;
constexpr auto PROBE_TIMEOUT = 5s;

auto make_nonce(std::span<const std::byte> header) -> crypto::Nonce
{
    crypto::Nonce nonce {};
    std::ranges::copy(header.subspan(16, 8), nonce.begin() + 4);
    return nonce;
}

auto unavailable()
{
    return std::unexpected(common::Error {
        ProtocolErrorCode::InvalidState, "Session is closed or not ready."
    });
}

} // namespace

Session::Session(
    std::uint64_t id,
    const Endpoint & endpoint,
    const crypto::PublicKey & peer,
    std::uint16_t frame_limit,
    Keys keys,
    bool ready,
    TimePoint now
)
    : id_(id)
    , endpoint_(endpoint)
    , peer_(peer)
    , frame_limit_(frame_limit)
    , udp_budget_(frame_limit)
    , keys_(std::move(keys))
    , ready_(ready)
    , established_(now)
    , last_received_(now)
    , heartbeat_due_(now + HEARTBEAT_INTERVAL)
{}

auto Session::ready() const -> bool
{
    std::lock_guard lock(mutex_);
    return ready_;
}

auto Session::closed() const -> bool
{
    std::lock_guard lock(mutex_);
    return !keys_;
}

auto Session::needs_rekey(TimePoint now) const -> bool
{
    std::lock_guard lock(mutex_);
    return keys_ && (now - established_ >= 55min || std::max(sent_, highest_) >= REKEY_SEQUENCE);
}

auto Session::set_udp_budget(std::size_t bytes) -> void
{
    std::lock_guard lock(mutex_);
    udp_budget_ = std::min<std::size_t>(frame_limit_, bytes);
}

auto Session::max_payload_size(std::size_t extension_size) const -> std::size_t
{
    std::lock_guard lock(mutex_);
    if (extension_size > std::numeric_limits<std::uint8_t>::max() - wire::FIXED_HEADER_LENGTH) {
        return 0;
    }
    const auto overhead = wire::FIXED_HEADER_LENGTH + extension_size + wire::AUTH_TAG_LENGTH;
    return udp_budget_ > overhead ? udp_budget_ - overhead : 0;
}

auto Session::close_locked() -> void
{
    keys_.reset();
    ready_ = false;
    probe_.reset();
    window_.reset();
}

auto Session::close() -> void
{
    std::lock_guard lock(mutex_);
    close_locked();
}

auto Session::expire(TimePoint now) -> bool
{
    if (now - established_ >= 60min || now - last_received_ >= 90s) {
        close_locked();
    }
    return !keys_;
}

auto Session::accepts(std::uint64_t sequence) const -> bool
{
    if (sequence == 0 || sequence > MAX_SEQUENCE) {
        return false;
    }
    return sequence > highest_ || (highest_ - sequence < window_.size() && !window_[highest_ - sequence]);
}

auto Session::commit(std::uint64_t sequence) -> void
{
    if (sequence > highest_) {
        window_ <<= sequence - highest_;
        highest_ = sequence;
    }
    window_.set(highest_ - sequence);
}

auto Session::seal(
    wire::PacketType type,
    std::span<const std::byte> payload,
    std::span<const std::byte> extensions,
    TimePoint now
) -> common::Result<Datagram>
{
    if (expire(now) || !ready_) {
        return unavailable();
    }
    if (extensions.size() > std::numeric_limits<std::uint8_t>::max() - wire::FIXED_HEADER_LENGTH ||
        payload.size() > frame_limit_ ||
        wire::FIXED_HEADER_LENGTH + extensions.size() + payload.size() + wire::AUTH_TAG_LENGTH > udp_budget_) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPacketLength, "Message exceeds the sending budget."
        });
    }

    const wire::FixedHeader header {
        .type = type,
        .header_length = static_cast<std::uint8_t>(wire::FIXED_HEADER_LENGTH + extensions.size()),
        .payload_length = static_cast<std::uint16_t>(payload.size()),
        .session_id = id_,
        .sequence_number = sent_ + 1,
    };

    Datagram frame(wire::packet_size(header));
    auto aad = std::span(frame).first(header.header_length);
    if (auto status = wire::encode_header(header, extensions, aad); !status) {
        return std::unexpected(std::move(status.error()));
    }

    // Consume the sequence before encryption, even when sealing or sending fails.
    ++sent_;
    auto ciphertext = std::span(frame).subspan(header.header_length, payload.size());
    auto tag = crypto::seal(keys_->send, make_nonce(aad), aad, payload, ciphertext);
    if (sent_ == MAX_SEQUENCE) {
        close_locked();
    }
    if (!tag) [[unlikely]] {
        return std::unexpected(std::move(tag.error()));
    }
    std::ranges::copy(*tag, frame.end() - wire::AUTH_TAG_LENGTH);
    return frame;
}

auto Session::send_data(
    std::span<const std::byte> data,
    TimePoint now,
    std::span<const std::byte> extensions
) -> common::Result<Datagram>
{
    std::lock_guard lock(mutex_);
    return seal(wire::PacketType::Data, data, extensions, now);
}

auto Session::control_frame(
    const control::Message & message,
    TimePoint now,
    std::span<const std::byte> extensions
) -> common::Result<Datagram>
{
    const bool ping = std::holds_alternative<control::Ping>(message);
    if (ping && probe_ && now - probe_->started < PROBE_TIMEOUT) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidState, "A probe is already in progress."
        });
    }

    std::array<std::byte, 9> bytes;
    auto payload = std::span(bytes).first(control::message_size(message));
    if (auto status = control::encode_message(message, payload); !status) {
        return std::unexpected(std::move(status.error()));
    }
    auto frame = seal(wire::PacketType::Control, payload, extensions, now);
    if (ping && frame && keys_) {
        probe_ = Probe {sent_, now};
    }
    if (std::holds_alternative<control::Close>(message)) {
        close_locked();
    }
    return frame;
}

auto Session::send_control(
    const control::Message & message,
    TimePoint now,
    std::span<const std::byte> extensions
) -> common::Result<Datagram>
{
    std::lock_guard lock(mutex_);
    return control_frame(message, now, extensions);
}

auto Session::on_sent(TimePoint now) -> void
{
    std::lock_guard lock(mutex_);
    heartbeat_due_ = now + HEARTBEAT_INTERVAL;
}

auto Session::receive(const Endpoint & source, std::span<const std::byte> frame, TimePoint now)
    -> common::Result<ReceivedFrame>
{
    std::lock_guard lock(mutex_);
    if (expire(now)) {
        return unavailable();
    }
    if (frame.size() > frame_limit_) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPacketLength, "Frame exceeds the negotiated limit."
        });
    }
    if (source != endpoint_) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidEndpoint, "Unexpected session endpoint."
        });
    }
    auto packet = wire::decode_packet(frame);
    if (!packet) {
        return std::unexpected(std::move(packet.error()));
    }
    const auto & header = packet->header;
    if (header.session_id != id_ || header.type == wire::PacketType::Handshake) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidSessionId, "Expected a frame for this session."
        });
    }
    const auto sequence = header.sequence_number;
    if (!accepts(sequence)) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::Replay, "Sequence number rejected by the replay window."
        });
    }

    auto aad = frame.first(header.header_length);
    crypto::AuthTag tag;
    std::ranges::copy(packet->trailer, tag.begin());
    ReceivedFrame result;
    result.data.resize(header.payload_length);
    auto status = crypto::open(keys_->receive, make_nonce(aad), aad, packet->payload, tag, result.data);
    if (!status) {
        if (++failures_ >= (std::uint64_t {1} << 32)) {
            close_locked();
        }
        return std::unexpected(std::move(status.error()));
    }

    // The lock covers precheck, authentication and commit. Invalid semantics still consume a sequence.
    commit(sequence);
    if (sequence == MAX_SEQUENCE) {
        close_locked();
    }
    if (header.type == wire::PacketType::Control) {
        auto message = control::decode_message(result.data);
        if (!message) {
            return std::unexpected(std::move(message.error()));
        }
        result.data.clear();
        result.control = *message;
        if (const auto * pong = std::get_if<control::Pong>(&*message)) {
            if (!probe_ || probe_->sequence != pong->ping_sequence_number || now - probe_->started >= PROBE_TIMEOUT) {
                return std::unexpected(common::Error {
                    ProtocolErrorCode::InvalidSequenceNumber, "Unmatched or expired PONG."
                });
            }
            result.round_trip_time = now - probe_->started;
            probe_.reset();
        }
        if (std::holds_alternative<control::Close>(*message)) {
            close_locked();
        }
    }

    if (keys_) {
        last_received_ = now;
        if (!ready_) {
            ready_ = true;
            heartbeat_due_ = now + HEARTBEAT_INTERVAL;
        }
        if (result.control && std::holds_alternative<control::Ping>(*result.control)) {
            auto reply = control_frame(control::Pong {sequence}, now);
            if (!reply) {
                return std::unexpected(std::move(reply.error()));
            }
            result.reply = std::move(*reply);
        }
    }
    return result;
}

auto Session::poll(TimePoint now) -> common::Result<TimerEvent>
{
    std::lock_guard lock(mutex_);
    if (expire(now)) {
        return unavailable();
    }

    TimerEvent event;
    if (probe_ && now - probe_->started >= PROBE_TIMEOUT) {
        probe_.reset();
        event.probe_timed_out = true;
    }
    if (ready_ && now >= heartbeat_due_) {
        heartbeat_due_ = now + 1s;
        auto frame = control_frame(control::Keepalive {}, now);
        if (!frame) {
            return std::unexpected(std::move(frame.error()));
        }
        event.heartbeat = std::move(*frame);
    }
    return event;
}

} // namespace evorlink::session
