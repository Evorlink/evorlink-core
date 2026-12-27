// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <memory>
#include <optional>

#include <evorlink/protocol/handshake/frame.hpp>
#include <evorlink/protocol/handshake/keys.hpp>
#include <evorlink/session/session.hpp>

namespace evorlink::session
{

enum class ClientState
{
    Idle,
    WaitResponse,
    WaitAck,
    Established,
    Closed,
};

// One attempt per instance. Drive start, receive, poll and cancel on the same executor.
class ClientHandshake final
{
public:
    [[nodiscard]]
    auto start(
        const crypto::SecretKey & local,
        const crypto::PublicKey & server,
        const Endpoint & endpoint,
        TimePoint now,
        std::uint16_t frame_limit = 1440,
        std::span<const std::byte> extensions = {}
    ) -> common::Result<Datagram>;

    [[nodiscard]]
    auto receive(const Endpoint & source, std::span<const std::byte> frame, TimePoint now)
        -> common::Result<Datagram>;

    [[nodiscard]]
    auto poll(TimePoint now) -> common::Result<Datagram>;

    // While waiting, wake for the next retransmission or the overall deadline.
    [[nodiscard]]
    auto next_wakeup() const noexcept -> TimePoint;

    auto cancel() -> void;

    [[nodiscard]]
    auto state() const -> ClientState;

    [[nodiscard]]
    auto rejection() const noexcept -> std::optional<std::uint16_t>
    {
        return rejection_;
    }

    [[nodiscard]]
    auto session() const -> std::shared_ptr<Session>
    {
        return session_;
    }

private:
    auto retry(const protocol::handshake::FrameView & frame, TimePoint now) -> common::Result<Datagram>;

    auto respond(const protocol::handshake::FrameView & frame, TimePoint now) -> common::Result<Datagram>;

    auto finish(const protocol::handshake::FrameView & frame, TimePoint now) -> common::Result<Datagram>;

    auto schedule(TimePoint now) -> void;

private:
    ClientState state_ {ClientState::Idle};
    Endpoint endpoint_;
    TimePoint deadline_;
    TimePoint next_send_;
    std::chrono::seconds interval_ {};
    std::uint16_t frame_limit_ {};
    std::uint64_t id_ {};
    crypto::PublicKey peer_ {};
    std::optional<crypto::NoiseXK> noise_;
    std::optional<protocol::handshake::HandshakeKeys> keys_;
    Datagram initial_;
    Datagram retry_;
    Datagram outgoing_;
    std::optional<std::uint16_t> rejection_;
    std::shared_ptr<Session> session_;
};

} // namespace evorlink::session
