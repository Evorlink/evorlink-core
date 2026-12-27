// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <vector>

#include <evorlink/crypto/noise.hpp>
#include <evorlink/protocol/handshake/frame.hpp>
#include <evorlink/session/session.hpp>

namespace evorlink::session
{

struct ServerOptions
{
    std::uint16_t frame_limit {1440};
    bool require_cookie {true};
    std::size_t pending_limit {1024};
    std::size_t pending_per_ip {16};
    std::size_t session_limit {4096};
    std::size_t sessions_per_key {4};
    std::size_t result_limit {8192};
    std::size_t requests_per_second {1000};
    std::size_t requests_per_ip {20};
};

// Serialize access on the listener's executor. The authorization callback must not reenter the listener.
class ServerHandshake final
{
public:
    using Authorize = std::function<bool(const crypto::PublicKey &)>;

    ServerHandshake(crypto::SecretKey local, Authorize authorize, ServerOptions options = {});

    [[nodiscard]]
    auto receive(
        const Endpoint & source,
        std::span<const std::byte> frame,
        TimePoint now,
        std::uint64_t unix_seconds
    ) -> common::Result<Datagram>;

    [[nodiscard]]
    auto find_session(std::uint64_t id) const -> std::shared_ptr<Session>;

    // Own the snapshot across asynchronous heartbeat and shutdown sends.
    [[nodiscard]]
    auto active_sessions() const -> std::vector<std::shared_ptr<Session>>;

    auto poll(TimePoint now) -> void;

private:
    struct Pending
    {
        Endpoint endpoint;
        protocol::handshake::Random random;
        Datagram request;
        Datagram response;
        crypto::NoiseXK noise;
        std::uint16_t frame_limit;
        TimePoint deadline;
    };

    struct CachedResult
    {
        Endpoint endpoint;
        protocol::handshake::Random random;
        Datagram confirm;
        Datagram response;
        TimePoint deadline;
        bool accepted;
    };

    auto allow_request(const Endpoint & source, TimePoint now) -> bool;
    auto rotate_cookie_key(TimePoint now) -> common::Status;
    auto allocate_id() const -> common::Result<std::uint64_t>;

    auto handle_init(
        const Endpoint & source,
        const protocol::handshake::FrameView & frame,
        TimePoint now,
        std::uint64_t unix_seconds
    ) -> common::Result<Datagram>;

    auto handle_confirm(
        const Endpoint & source,
        const protocol::handshake::FrameView & frame,
        TimePoint now
    ) -> common::Result<Datagram>;

    auto rejection(const crypto::PublicKey & peer) const -> std::optional<std::uint16_t>;

private:
    crypto::SecretKey local_;
    Authorize authorize_;
    ServerOptions options_;
    std::optional<crypto::SecretKey> cookie_key_;
    std::optional<crypto::SecretKey> previous_key_;
    TimePoint rotated_ {};
    TimePoint rate_start_ {};
    std::size_t requests_ {};
    std::map<asio::ip::address, std::size_t> requests_by_ip_;
    std::map<std::uint64_t, Pending> pending_;
    std::map<std::uint64_t, CachedResult> results_;
    std::map<std::uint64_t, std::shared_ptr<Session>> sessions_;
};

} // namespace evorlink::session
