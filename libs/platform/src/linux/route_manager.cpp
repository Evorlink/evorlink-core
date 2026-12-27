// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/platform/route_manager.hpp>

#include <array>
#include <cstring>
#include <expected>
#include <format>
#include <limits>
#include <span>
#include <system_error>

#include <arpa/inet.h>

#include <evorlink/platform/platform_error.hpp>
#include <evorlink/platform/netlink.hpp>

namespace evorlink::platform
{

namespace
{

auto invalid_reply()
{
    return std::unexpected(common::Error {
        PlatformErrorCode::RouteLookupFailed, "Invalid IPv4 route reply."
    });
}

auto decode_path(std::span<const std::byte> payload) -> common::Result<RoutePath>
{
    rtmsg message;
    if (payload.size() < sizeof(message)) [[unlikely]] {
        return invalid_reply();
    }
    std::memcpy(&message, payload.data(), sizeof(message));
    if (message.rtm_family != AF_INET ||
        (message.rtm_type != RTN_UNICAST && message.rtm_type != RTN_LOCAL)) [[unlikely]] {
        return invalid_reply();
    }

    RoutePath path;
    auto attributes = payload.subspan(NLMSG_ALIGN(sizeof(message)));
    while (!attributes.empty()) {
        rtattr header;
        if (attributes.size() < sizeof(header)) [[unlikely]] {
            return invalid_reply();
        }
        std::memcpy(&header, attributes.data(), sizeof(header));
        const auto size = RTA_ALIGN(header.rta_len);
        if (header.rta_len < RTA_LENGTH(0) || size > attributes.size()) [[unlikely]] {
            return invalid_reply();
        }

        // Never interpret a next hop we cannot represent as a direct route.
        if (header.rta_type == RTA_VIA || header.rta_type == RTA_MULTIPATH) [[unlikely]] {
            return invalid_reply();
        }
        if (header.rta_type == RTA_OIF || header.rta_type == RTA_GATEWAY || header.rta_type == RTA_PREFSRC) {
            std::uint32_t value;
            if (header.rta_len != RTA_LENGTH(sizeof(value))) [[unlikely]] {
                return invalid_reply();
            }
            std::memcpy(&value, attributes.data() + RTA_LENGTH(0), sizeof(value));
            if (header.rta_type == RTA_OIF) {
                path.interface_index = value;
            } else if (header.rta_type == RTA_GATEWAY) {
                path.gateway = asio::ip::address_v4(ntohl(value));
            } else {
                path.source = asio::ip::address_v4(ntohl(value));
            }
        }
        attributes = attributes.subspan(size);
    }
    if (path.interface_index == 0) [[unlikely]] {
        return invalid_reply();
    }
    return path;
}

auto change_route(const Route & route, std::uint16_t operation) -> common::Status
{
    // Linux treats a zero priority as a wildcard when deleting IPv4 routes.
    if (route.destination.address() != route.destination.network() ||
        route.interface_index == 0 || route.interface_index > std::numeric_limits<int>::max() ||
        route.metric == 0) [[unlikely]] {
        return std::unexpected(common::Error {
            PlatformErrorCode::InvalidRoute, "Expected a network prefix, interface index and positive metric."
        });
    }
    if (route.gateway && (route.gateway->is_unspecified() || route.gateway->is_multicast() ||
                          *route.gateway == asio::ip::address_v4::broadcast())) [[unlikely]] {
        return std::unexpected(common::Error {
            PlatformErrorCode::InvalidRoute, "Expected a unicast IPv4 gateway."
        });
    }

    rtmsg message {};
    message.rtm_family = AF_INET;
    message.rtm_dst_len = static_cast<std::uint8_t>(route.destination.prefix_length());
    message.rtm_table = RT_TABLE_MAIN;
    message.rtm_protocol = RTPROT_STATIC;
    message.rtm_scope = route.gateway ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
    message.rtm_type = RTN_UNICAST;

    struct DirectRoute
    {
        rtmsg message;
        Attribute32 destination;
        Attribute32 output;
        Attribute32 metric;
    };
    const DirectRoute direct {
        message,
        {RTA_DST, htonl(route.destination.address().to_uint())},
        {RTA_OIF, route.interface_index},
        {RTA_PRIORITY, route.metric}
    };

    const bool add = operation == RTM_NEWROUTE;
    const std::uint16_t flags = add ? NLM_F_CREATE | NLM_F_EXCL : 0;
    std::error_code error;
    if (route.gateway) {
        struct GatewayRoute
        {
            DirectRoute route;
            Attribute32 gateway;
        };
        const GatewayRoute payload {direct, {RTA_GATEWAY, htonl(route.gateway->to_uint())}};
        error = update(operation, payload, flags);
    } else {
        error = update(operation, direct, flags);
    }
    if (!error) {
        return {};
    }

    auto code = add ? PlatformErrorCode::AddRouteFailed : PlatformErrorCode::RemoveRouteFailed;
    if (add && error == std::errc::file_exists) {
        code = PlatformErrorCode::RouteAlreadyExists;
    } else if (!add && error == std::errc::no_such_process) {
        code = PlatformErrorCode::RouteNotFound;
    } else if (error == std::errc::no_such_device) {
        code = PlatformErrorCode::InterfaceNotFound;
    }
    return std::unexpected(common::Error {
        code, std::format("{} route {} on interface {}: {}", add ? "Add" : "Remove",
                          route.destination.to_string(), route.interface_index, error.message())
    });
}

} // namespace

auto RouteManager::lookup(const asio::ip::address_v4 & destination) const -> common::Result<RoutePath>
{
    struct Lookup
    {
        rtmsg message;
        Attribute32 destination;
    };
    rtmsg message {};
    message.rtm_family = AF_INET;
    message.rtm_dst_len = 32;
    const Lookup payload {message, {RTA_DST, htonl(destination.to_uint())}};

    std::array<std::byte, 8192> buffer;
    auto reply = request(RTM_GETROUTE, payload, RTM_NEWROUTE, buffer);
    if (!reply) [[unlikely]] {
        const auto error = reply.error();
        const bool missing = error == std::errc::network_unreachable || error == std::errc::host_unreachable;
        return std::unexpected(common::Error {
            missing ? PlatformErrorCode::RouteNotFound : PlatformErrorCode::RouteLookupFailed,
            std::format("Look up route to {}: {}", destination.to_string(), error.message())
        });
    }
    return decode_path(*reply);
}

auto RouteManager::add(const Route & route) const -> common::Status
{
    return change_route(route, RTM_NEWROUTE);
}

auto RouteManager::remove(const Route & route) const -> common::Status
{
    return change_route(route, RTM_DELROUTE);
}

} // namespace evorlink::platform
