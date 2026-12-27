// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/platform/tun_device.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <expected>
#include <format>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <asio/as_tuple.hpp>
#include <asio/buffer.hpp>
#include <asio/error.hpp>
#include <asio/posix/stream_descriptor.hpp>
#include <asio/use_awaitable.hpp>

#include <evorlink/platform/platform_error.hpp>

namespace evorlink::platform
{

namespace
{

auto open_error(std::string_view operation, int error)
{
    return std::unexpected(common::Error {
        PlatformErrorCode::OpenFailed,
        std::format("{}: {}", operation, std::error_code(error, std::generic_category()).message())
    });
}

auto io_error(PlatformErrorCode code, const asio::error_code & ec)
{
    if (ec == asio::error::operation_aborted) {
        code = PlatformErrorCode::OperationCancelled;
    }
    return std::unexpected(common::Error {code, ec.message()});
}

} // namespace

struct TunDevice::Impl
{
    explicit Impl(asio::any_io_executor executor)
        : descriptor(std::move(executor))
    {}

    asio::posix::stream_descriptor descriptor;
    std::array<char, IFNAMSIZ> name {};
};

TunDevice::TunDevice(asio::any_io_executor executor)
    : impl_(std::make_unique<Impl>(std::move(executor)))
{}

TunDevice::~TunDevice() = default;

auto TunDevice::open(std::string_view name) -> common::Status
{
    if (is_open()) [[unlikely]] {
        return std::unexpected(common::Error {
            PlatformErrorCode::AlreadyOpen, "TUN device is already open."
        });
    }
    if (name.size() >= IFNAMSIZ || name.contains('\0')) [[unlikely]] {
        return std::unexpected(common::Error {
            PlatformErrorCode::InvalidInterfaceName, "Invalid TUN interface name."
        });
    }

    ifreq request {};
    request.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL);
    std::ranges::copy(name, request.ifr_name);

    const int fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) [[unlikely]] {
        return open_error("open /dev/net/tun", errno);
    }
    if (::ioctl(fd, TUNSETIFF, &request) < 0) [[unlikely]] {
        const int error = errno;
        ::close(fd);
        return open_error("TUNSETIFF", error);
    }

    asio::error_code ec;
    impl_->descriptor.assign(fd, ec);
    if (ec) [[unlikely]] {
        ::close(fd);
        return std::unexpected(common::Error {PlatformErrorCode::OpenFailed, ec.message()});
    }

    // The kernel resolves an empty name or a template such as "evor%d".
    std::ranges::copy(request.ifr_name, impl_->name.begin());
    return {};
}

auto TunDevice::read_packet(std::span<std::byte> buffer)
    -> asio::awaitable<common::Result<std::size_t>>
{
    if (!is_open()) [[unlikely]] {
        co_return std::unexpected(common::Error {
            PlatformErrorCode::NotOpen, "TUN device is not open."
        });
    }
    if (buffer.empty()) [[unlikely]] {
        co_return std::unexpected(common::Error {
            PlatformErrorCode::InvalidBuffer, "Empty TUN receive buffer."
        });
    }

    // With IFF_NO_PI a short buffer silently truncates the packet. Read one extra byte.
    std::byte overflow;
    const std::array buffers {
        asio::buffer(buffer.data(), buffer.size()),
        asio::buffer(&overflow, 1)
    };
    auto [ec, bytes] = co_await impl_->descriptor.async_read_some(
        buffers, asio::as_tuple(asio::use_awaitable)
    );
    if (ec) [[unlikely]] {
        co_return io_error(PlatformErrorCode::ReadFailed, ec);
    }
    if (bytes > buffer.size()) [[unlikely]] {
        co_return std::unexpected(common::Error {
            PlatformErrorCode::PacketTooLarge, "TUN packet exceeds the receive buffer."
        });
    }
    co_return bytes;
}

auto TunDevice::write_packet(std::span<const std::byte> packet)
    -> asio::awaitable<common::Result<std::size_t>>
{
    if (!is_open()) [[unlikely]] {
        co_return std::unexpected(common::Error {
            PlatformErrorCode::NotOpen, "TUN device is not open."
        });
    }
    if (packet.empty()) [[unlikely]] {
        co_return std::unexpected(common::Error {
            PlatformErrorCode::InvalidBuffer, "Empty TUN packet."
        });
    }

    // A second write would inject a separate IP packet.
    auto [ec, bytes] = co_await impl_->descriptor.async_write_some(
        asio::buffer(packet.data(), packet.size()), asio::as_tuple(asio::use_awaitable)
    );
    if (ec) [[unlikely]] {
        co_return io_error(PlatformErrorCode::WriteFailed, ec);
    }
    if (bytes != packet.size()) [[unlikely]] {
        co_return std::unexpected(common::Error {
            PlatformErrorCode::WriteFailed, "Incomplete TUN packet write."
        });
    }
    co_return bytes;
}

auto TunDevice::name() const noexcept -> std::string_view
{
    return impl_->name.data();
}

auto TunDevice::is_open() const noexcept -> bool
{
    return impl_->descriptor.is_open();
}

auto TunDevice::cancel() noexcept -> void
{
    asio::error_code ignored;
    impl_->descriptor.cancel(ignored);
}

auto TunDevice::close() noexcept -> void
{
    asio::error_code ignored;
    impl_->descriptor.close(ignored);
    impl_->name.fill('\0');
}

} // namespace evorlink::platform
