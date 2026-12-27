// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/platform/netlink.hpp>

#include <cerrno>
#include <cstring>
#include <limits>

#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace evorlink::platform
{

namespace
{

auto system_error(int error)
{
    return std::unexpected(std::error_code(error, std::generic_category()));
}

auto exchange_message(
    int fd,
    std::span<const std::byte> request,
    std::uint16_t reply_type,
    std::span<std::byte> buffer
) -> Reply
{
    const timeval timeout {2, 0};
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) [[unlikely]] {
        return system_error(errno);
    }

    sockaddr_nl kernel {};
    kernel.nl_family = AF_NETLINK;
    ssize_t sent;
    do {
        sent = ::sendto(fd, request.data(), request.size(), 0,
                        reinterpret_cast<const sockaddr *>(&kernel), sizeof(kernel));
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) [[unlikely]] {
        return system_error(errno);
    }
    if (static_cast<std::size_t>(sent) != request.size()) [[unlikely]] {
        return system_error(EIO);
    }

    sockaddr_nl sender {};
    socklen_t length = sizeof(sender);
    ssize_t received;
    do {
        received = ::recvfrom(fd, buffer.data(), buffer.size(), MSG_TRUNC,
                              reinterpret_cast<sockaddr *>(&sender), &length);
    } while (received < 0 && errno == EINTR);
    if (received < 0) [[unlikely]] {
        return system_error(errno);
    }
    if (static_cast<std::size_t>(received) > buffer.size()) [[unlikely]] {
        return system_error(EMSGSIZE);
    }
    if (length != sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid != 0 ||
        received < NLMSG_HDRLEN) [[unlikely]] {
        return system_error(EPROTO);
    }

    nlmsghdr header;
    std::memcpy(&header, buffer.data(), sizeof(header));
    if (header.nlmsg_len < NLMSG_HDRLEN || header.nlmsg_len > received ||
        header.nlmsg_seq != RequestSequence || (header.nlmsg_flags & NLM_F_MULTI)) [[unlikely]] {
        return system_error(EPROTO);
    }

    const auto payload = buffer.subspan(NLMSG_HDRLEN, header.nlmsg_len - NLMSG_HDRLEN);
    if (header.nlmsg_type == NLMSG_ERROR) {
        nlmsgerr ack;
        if (payload.size() < sizeof(ack)) [[unlikely]] {
            return system_error(EPROTO);
        }
        std::memcpy(&ack, payload.data(), sizeof(ack));
        if (ack.error > 0 || ack.error == std::numeric_limits<int>::min()) [[unlikely]] {
            return system_error(EPROTO);
        }
        if (ack.error < 0) [[unlikely]] {
            return system_error(-ack.error);
        }
    }
    if (header.nlmsg_type != reply_type) [[unlikely]] {
        return system_error(EPROTO);
    }
    return payload;
}

} // namespace

auto send_request(
    std::span<const std::byte> request,
    std::uint16_t reply_type,
    std::span<std::byte> buffer
) -> Reply
{
    const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) [[unlikely]] {
        return system_error(errno);
    }
    auto reply = exchange_message(fd, request, reply_type, buffer);
    ::close(fd);
    return reply;
}

} // namespace evorlink::platform
