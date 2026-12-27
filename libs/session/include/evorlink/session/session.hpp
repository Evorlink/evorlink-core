// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bitset>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

#include <asio/ip/udp.hpp>

#include <evorlink/common/result.hpp>
#include <evorlink/crypto/types.hpp>
#include <evorlink/protocol/control/message.hpp>
#include <evorlink/protocol/wire/packet.hpp>

namespace evorlink::session
{

using Endpoint = asio::ip::udp::endpoint;
using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;
using Datagram = std::vector<std::byte>;

struct ReceivedFrame
{
    Datagram data;
    std::optional<protocol::control::Message> control;
    std::optional<Clock::duration> round_trip_time;
    Datagram reply;
};

struct TimerEvent
{
    bool probe_timed_out {};
    Datagram heartbeat;
};

class Session final
{
private:
    friend class ClientHandshake;
    friend class ServerHandshake;

    struct Keys
    {
        crypto::SecretKey send;
        crypto::SecretKey receive;
    };

    struct Probe
    {
        std::uint64_t sequence;
        TimePoint started;
    };

    Session(
        std::uint64_t id,
        const Endpoint & endpoint,
        const crypto::PublicKey & peer,
        std::uint16_t frame_limit,
        Keys keys,
        bool ready,
        TimePoint now
    );

public:
    [[nodiscard]]
    auto id() const noexcept -> std::uint64_t
    {
        return id_;
    }

    [[nodiscard]]
    auto endpoint() const noexcept -> const Endpoint &
    {
        return endpoint_;
    }

    [[nodiscard]]
    auto peer_static() const noexcept -> const crypto::PublicKey &
    {
        return peer_;
    }

    [[nodiscard]]
    auto frame_limit() const noexcept -> std::uint16_t
    {
        return frame_limit_;
    }

    [[nodiscard]]
    auto ready() const -> bool;

    [[nodiscard]]
    auto closed() const -> bool;

    [[nodiscard]]
    auto needs_rekey(TimePoint now) const -> bool;

    auto set_udp_budget(std::size_t bytes) -> void;

    [[nodiscard]]
    auto max_payload_size(std::size_t extension_size = 0) const -> std::size_t;

    [[nodiscard]]
    auto send_data(
        std::span<const std::byte> data,
        TimePoint now,
        std::span<const std::byte> extensions = {}
    ) -> common::Result<Datagram>;

    [[nodiscard]]
    auto send_control(
        const protocol::control::Message & message,
        TimePoint now,
        std::span<const std::byte> extensions = {}
    ) -> common::Result<Datagram>;

    // Call only after successful UDP submission, including automatic replies.
    auto on_sent(TimePoint now) -> void;

    [[nodiscard]]
    auto receive(const Endpoint & source, std::span<const std::byte> frame, TimePoint now)
        -> common::Result<ReceivedFrame>;

    [[nodiscard]]
    auto poll(TimePoint now) -> common::Result<TimerEvent>;

    // Local teardown without sending. Use send_control(Close {}, now) for a graceful close.
    auto close() -> void;

private:
    auto expire(TimePoint now) -> bool;

    auto close_locked() -> void;

    auto accepts(std::uint64_t sequence) const -> bool;

    auto commit(std::uint64_t sequence) -> void;

    auto seal(
        protocol::wire::PacketType type,
        std::span<const std::byte> payload,
        std::span<const std::byte> extensions,
        TimePoint now
    ) -> common::Result<Datagram>;

    auto control_frame(
        const protocol::control::Message & message,
        TimePoint now,
        std::span<const std::byte> extensions = {}
    ) -> common::Result<Datagram>;

private:
    mutable std::mutex mutex_;
    std::uint64_t id_;
    Endpoint endpoint_;
    crypto::PublicKey peer_;
    std::uint16_t frame_limit_;
    std::size_t udp_budget_;
    std::optional<Keys> keys_;
    bool ready_;
    TimePoint established_;
    TimePoint last_received_;
    TimePoint heartbeat_due_;
    std::optional<Probe> probe_;
    std::uint64_t sent_ {};
    std::uint64_t highest_ {};
    std::uint64_t failures_ {};
    std::bitset<1024> window_;
};

} // namespace evorlink::session
