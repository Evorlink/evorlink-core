// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/common/result.hpp>
#include <evorlink/protocol/wire/extension.hpp>
#include <evorlink/protocol/wire/header.hpp>
#include <evorlink/protocol/wire/packet.hpp>

namespace evorlink::protocol::wire
{

[[nodiscard]]
auto encode_header(const FixedHeader & header, std::span<std::byte> data) -> common::Status;

[[nodiscard]]
auto encode_header(
    const FixedHeader & header,
    std::span<const std::byte> extensions,
    std::span<std::byte> data
) -> common::Status;

[[nodiscard]]
auto decode_header(std::span<const std::byte> data) -> common::Result<FixedHeader>;

[[nodiscard]]
auto encode_extension(const ExtensionView & extension, std::span<std::byte> data) -> common::Status;

[[nodiscard]]
auto decode_extension(std::span<const std::byte> data) -> common::Result<ExtensionView>;

[[nodiscard]]
auto encode_packet(const PacketView & packet, std::span<std::byte> data) -> common::Status;

[[nodiscard]]
auto decode_packet(std::span<const std::byte> data) -> common::Result<PacketView>;

} // namespace evorlink::protocol::wire
