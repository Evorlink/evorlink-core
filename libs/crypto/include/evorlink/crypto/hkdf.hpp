// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>
#include <string_view>

#include <evorlink/crypto/types.hpp>

namespace evorlink::crypto
{

// The two inputs are processed as IKM = first || second without an extra secret copy.
[[nodiscard]]
auto hkdf_sha256_extract(
    std::span<const std::byte> salt,
    std::span<const std::byte> first,
    std::span<const std::byte> second = {}
) -> common::Result<SecretKey>;

[[nodiscard]]
auto hkdf_sha256_expand(const SecretKey & prk, std::string_view info, std::span<std::byte> output)
    -> common::Status;

[[nodiscard]]
auto hkdf_sha256_expand_key(const SecretKey & prk, std::string_view info) -> common::Result<SecretKey>;

} // namespace evorlink::crypto
