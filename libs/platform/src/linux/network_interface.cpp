// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/platform/network_interface.hpp>

#include <algorithm>
#include <cerrno>
#include <expected>
#include <format>
#include <limits>
#include <system_error>

#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <evorlink/platform/platform_error.hpp>
#include <evorlink/platform/netlink.hpp>

namespace evorlink::platform
{

namespace
{

auto interface_error(
    PlatformErrorCode code,
    std::string_view operation,
    std::string_view name,
    std::error_code error
)
{
    if (error == std::errc::no_such_device || error == std::errc::no_such_device_or_address) {
        code = PlatformErrorCode::InterfaceNotFound;
    }
    return std::unexpected(common::Error {
        code, std::format("{} ({}): {}", operation, name, error.message())
    });
}

auto query(std::string_view name, unsigned long command) -> common::Result<ifreq>
{
    // Linux ioctls interpret a colon as the start of an interface alias.
    if (name.empty() || name.size() >= IFNAMSIZ || name == "." || name == ".." ||
        name.contains('\0') || name.find_first_of(":/ \t\n\v\f\r") != std::string_view::npos) [[unlikely]] {
        return std::unexpected(common::Error {
            PlatformErrorCode::InvalidInterfaceName, "Invalid network interface name."
        });
    }

    ifreq request {};
    std::ranges::copy(name, request.ifr_name);
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) [[unlikely]] {
        return interface_error(PlatformErrorCode::InterfaceQueryFailed, "socket", name,
                               {errno, std::generic_category()});
    }

    const int result = ::ioctl(fd, command, &request);
    const int error = errno;
    ::close(fd);
    if (result < 0) [[unlikely]] {
        return interface_error(PlatformErrorCode::InterfaceQueryFailed, "Query interface", name,
                               {error, std::generic_category()});
    }
    return request;
}

auto change_address(
    const NetworkInterface & interface,
    const asio::ip::address_v4 & address,
    std::uint8_t prefix_length,
    std::uint16_t operation
) -> common::Status
{
    if (prefix_length > 32) [[unlikely]] {
        return std::unexpected(common::Error {
            PlatformErrorCode::InvalidPrefixLength, "IPv4 prefix length exceeds 32."
        });
    }
    if (address.is_unspecified() || address.is_multicast() ||
        address == asio::ip::address_v4::broadcast()) [[unlikely]] {
        return std::unexpected(common::Error {
            PlatformErrorCode::InvalidAddress, "Expected a local unicast IPv4 address."
        });
    }
    const auto index = interface.index();
    if (!index) [[unlikely]] {
        return std::unexpected(index.error());
    }

    // Supply both attributes so deletion matches the local address and prefix.
    struct Address
    {
        ifaddrmsg message;
        Attribute32 local;
        Attribute32 address;
    };
    const auto ip = htonl(address.to_uint());
    const Address payload {
        {AF_INET, prefix_length, 0, RT_SCOPE_UNIVERSE, *index},
        {IFA_LOCAL, ip},
        {IFA_ADDRESS, ip}
    };
    const bool add = operation == RTM_NEWADDR;
    const auto error = update(operation, payload, add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    if (error) [[unlikely]] {
        return interface_error(
            add ? PlatformErrorCode::AddAddressFailed : PlatformErrorCode::RemoveAddressFailed,
            add ? "Add IPv4 address" : "Remove IPv4 address",
            interface.name(),
            error
        );
    }
    return {};
}

} // namespace

NetworkInterface::NetworkInterface(std::string_view name)
    : name_(name)
{}

auto NetworkInterface::name() const noexcept -> std::string_view
{
    return name_;
}

auto NetworkInterface::index() const -> common::Result<std::uint32_t>
{
    auto result = query(name_, SIOCGIFINDEX);
    if (!result) [[unlikely]] {
        return std::unexpected(result.error());
    }
    return result->ifr_ifindex;
}

auto NetworkInterface::add_address(
    const asio::ip::address_v4 & address,
    std::uint8_t prefix_length
) -> common::Status
{
    return change_address(*this, address, prefix_length, RTM_NEWADDR);
}

auto NetworkInterface::remove_address(
    const asio::ip::address_v4 & address,
    std::uint8_t prefix_length
) -> common::Status
{
    return change_address(*this, address, prefix_length, RTM_DELADDR);
}

auto NetworkInterface::set_mtu(std::uint32_t mtu) -> common::Status
{
    if (mtu == 0 || mtu > std::numeric_limits<int>::max()) [[unlikely]] {
        return std::unexpected(common::Error {
            PlatformErrorCode::InvalidMtu, "Invalid interface MTU."
        });
    }
    const auto id = index();
    if (!id) [[unlikely]] {
        return std::unexpected(id.error());
    }

    struct Link
    {
        ifinfomsg message;
        Attribute32 mtu;
    };
    const Link payload {
        {AF_UNSPEC, 0, 0, static_cast<int>(*id), 0, 0},
        {IFLA_MTU, mtu}
    };
    if (auto error = update(RTM_NEWLINK, payload)) [[unlikely]] {
        return interface_error(PlatformErrorCode::SetMtuFailed, "Set MTU", name_, error);
    }
    return {};
}

auto NetworkInterface::mtu() const -> common::Result<std::uint32_t>
{
    auto result = query(name_, SIOCGIFMTU);
    if (!result) [[unlikely]] {
        return std::unexpected(result.error());
    }
    return result->ifr_mtu;
}

auto NetworkInterface::set_up(bool enabled) -> common::Status
{
    const auto id = index();
    if (!id) [[unlikely]] {
        return std::unexpected(id.error());
    }

    ifinfomsg message {};
    message.ifi_index = static_cast<int>(*id);
    message.ifi_flags = enabled ? IFF_UP : 0;
    message.ifi_change = IFF_UP;
    if (auto error = update(RTM_NEWLINK, message)) [[unlikely]] {
        return interface_error(PlatformErrorCode::SetUpFailed, "Set interface state", name_, error);
    }
    return {};
}

auto NetworkInterface::is_up() const -> common::Result<bool>
{
    auto result = query(name_, SIOCGIFFLAGS);
    if (!result) [[unlikely]] {
        return std::unexpected(result.error());
    }
    return (result->ifr_flags & IFF_UP) != 0;
}

} // namespace evorlink::platform
