// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/crypto/types.hpp>

namespace evorlink::crypto
{

[[nodiscard]]
auto sha256(std::span<const std::byte> data) -> common::Result<Digest>;

[[nodiscard]]
auto hmac_sha256(const SecretKey & key, std::span<const std::byte> data) -> common::Result<Mac>;

[[nodiscard]]
auto verify_hmac_sha256(const SecretKey & key, std::span<const std::byte> data, const Mac & mac) -> common::Status;

} // namespace evorlink::crypto
