// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/crypto/aead.hpp>
#include <evorlink/crypto/hash.hpp>
#include <evorlink/crypto/hkdf.hpp>
#include <evorlink/crypto/random.hpp>
#include <evorlink/crypto/secure_memory.hpp>
#include <evorlink/crypto/x25519.hpp>

#include <algorithm>
#include <functional>
#include <utility>

#include <sodium.h>

#include "internal.hpp"
#include "noise_backend.h"

namespace evorlink::crypto
{

using detail::failure;
using detail::input;
using detail::KeyAccess;
using detail::output;

static_assert(SecretKey::SIZE == crypto_aead_chacha20poly1305_ietf_KEYBYTES);
static_assert(SecretKey::SIZE == crypto_auth_hmacsha256_KEYBYTES);
static_assert(SecretKey::SIZE == crypto_kdf_hkdf_sha256_KEYBYTES);
static_assert(SecretKey::SIZE == crypto_scalarmult_curve25519_SCALARBYTES);
static_assert(PublicKey {}.size() == crypto_scalarmult_curve25519_BYTES);
static_assert(Nonce {}.size() == crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
static_assert(AuthTag {}.size() == crypto_aead_chacha20poly1305_ietf_ABYTES);
static_assert(Mac {}.size() == crypto_auth_hmacsha256_BYTES);
static_assert(Digest {}.size() == crypto_hash_sha256_BYTES);

auto initialize() -> common::Status
{
    static const int status = sodium_init();
    if (status < 0) [[unlikely]] {
        return failure(CryptoErrorCode::InitializationFailed, "Could not initialize libsodium.");
    }
    return {};
}

void secure_zero(std::span<std::byte> buffer) noexcept
{
    if (!buffer.empty()) {
        sodium_memzero(buffer.data(), buffer.size());
    }
}

auto constant_time_equal(std::span<const std::byte> a, std::span<const std::byte> b) noexcept -> bool
{
    return a.size() == b.size() && (a.empty() || sodium_memcmp(a.data(), b.data(), a.size()) == 0);
}

auto SecretKey::from_bytes(std::span<const std::byte> bytes) -> common::Result<SecretKey>
{
    if (bytes.size() != SIZE) {
        return failure(CryptoErrorCode::InvalidLength, "Expected 32 key bytes.");
    }
    SecretKey key;
    std::ranges::copy(bytes, key.bytes_.begin());
    return key;
}

SecretKey::~SecretKey()
{
    secure_zero(bytes_);
}

SecretKey::SecretKey(SecretKey && other) noexcept
    : bytes_(other.bytes_)
    , valid_(std::exchange(other.valid_, false))
{
    secure_zero(other.bytes_);
}

auto SecretKey::operator=(SecretKey && other) noexcept -> SecretKey &
{
    if (this != &other) {
        bytes_ = other.bytes_;
        valid_ = std::exchange(other.valid_, false);
        secure_zero(other.bytes_);
    }
    return *this;
}

namespace
{

auto check_key(const SecretKey & key) -> common::Status
{
    if (key.bytes().empty()) {
        return failure(CryptoErrorCode::InvalidKey, "Key has been moved.");
    }
    return initialize();
}

auto check_aead(const SecretKey & key, std::span<const std::byte> src, std::span<std::byte> dst)
    -> common::Status
{
    if (src.size() != dst.size() || src.size() > crypto_aead_chacha20poly1305_ietf_MESSAGEBYTES_MAX) {
        return failure(CryptoErrorCode::InvalidLength, "Invalid AEAD buffer length.");
    }
    const std::less<> before;
    if (!src.empty() && src.data() != dst.data() &&
        before(src.data(), dst.data() + dst.size()) && before(dst.data(), src.data() + src.size())) {
        return failure(CryptoErrorCode::InvalidLength, "Partially overlapping AEAD buffers.");
    }
    return check_key(key);
}

} // namespace

auto random_bytes(std::span<std::byte> bytes) -> common::Status
{
    if (auto status = initialize(); !status) {
        return status;
    }
    if (!bytes.empty()) {
        randombytes_buf(bytes.data(), bytes.size());
    }
    return {};
}

auto generate_key() -> common::Result<SecretKey>
{
    auto key = KeyAccess::create();
    if (auto status = random_bytes(KeyAccess::writable(key)); !status) {
        return std::unexpected(std::move(status.error()));
    }
    return key;
}

auto sha256(std::span<const std::byte> data) -> common::Result<Digest>
{
    if (auto status = initialize(); !status) {
        return std::unexpected(std::move(status.error()));
    }
    Digest digest;
    if (crypto_hash_sha256(output(digest), input(data), data.size()) != 0) {
        return failure(CryptoErrorCode::OperationFailed, "SHA-256 failed.");
    }
    return digest;
}

auto hmac_sha256(const SecretKey & key, std::span<const std::byte> data) -> common::Result<Mac>
{
    if (auto status = check_key(key); !status) {
        return std::unexpected(std::move(status.error()));
    }
    Mac mac;
    if (crypto_auth_hmacsha256(output(mac), input(data), data.size(), input(key.bytes())) != 0) {
        return failure(CryptoErrorCode::OperationFailed, "HMAC-SHA256 failed.");
    }
    return mac;
}

auto verify_hmac_sha256(const SecretKey & key, std::span<const std::byte> data, const Mac & mac)
    -> common::Status
{
    if (auto status = check_key(key); !status) {
        return status;
    }
    if (crypto_auth_hmacsha256_verify(input(mac), input(data), data.size(), input(key.bytes())) != 0) {
        return failure(CryptoErrorCode::AuthenticationFailed, "Invalid HMAC-SHA256.");
    }
    return {};
}

auto hkdf_sha256_extract(
    std::span<const std::byte> salt, std::span<const std::byte> first, std::span<const std::byte> second
) -> common::Result<SecretKey>
{
    if (auto status = initialize(); !status) {
        return std::unexpected(std::move(status.error()));
    }
    auto key = KeyAccess::create();
    crypto_kdf_hkdf_sha256_state state;
    const bool ok = crypto_kdf_hkdf_sha256_extract_init(&state, input(salt), salt.size()) == 0 &&
        crypto_kdf_hkdf_sha256_extract_update(&state, input(first), first.size()) == 0 &&
        crypto_kdf_hkdf_sha256_extract_update(&state, input(second), second.size()) == 0 &&
        crypto_kdf_hkdf_sha256_extract_final(&state, output(KeyAccess::writable(key))) == 0;
    sodium_memzero(&state, sizeof(state));
    if (!ok) {
        return failure(CryptoErrorCode::OperationFailed, "HKDF-SHA256 extract failed.");
    }
    return key;
}

auto hkdf_sha256_expand(const SecretKey & prk, std::string_view info, std::span<std::byte> bytes)
    -> common::Status
{
    if (auto status = check_key(prk); !status) {
        return status;
    }
    if (bytes.size() > crypto_kdf_hkdf_sha256_BYTES_MAX) {
        return failure(CryptoErrorCode::InvalidLength, "HKDF output too long.");
    }
    if (!bytes.empty() && crypto_kdf_hkdf_sha256_expand(
            output(bytes), bytes.size(), info.empty() ? "" : info.data(), info.size(), input(prk.bytes())) != 0) {
        secure_zero(bytes);
        return failure(CryptoErrorCode::OperationFailed, "HKDF-SHA256 expand failed.");
    }
    return {};
}

auto hkdf_sha256_expand_key(const SecretKey & prk, std::string_view info) -> common::Result<SecretKey>
{
    auto key = KeyAccess::create();
    if (auto status = hkdf_sha256_expand(prk, info, KeyAccess::writable(key)); !status) {
        return std::unexpected(std::move(status.error()));
    }
    return key;
}

auto x25519_public_key(const SecretKey & private_key) -> common::Result<PublicKey>
{
    if (auto status = check_key(private_key); !status) {
        return std::unexpected(std::move(status.error()));
    }
    PublicKey pub;
    if (crypto_scalarmult_curve25519_base(output(pub), input(private_key.bytes())) != 0) {
        return failure(CryptoErrorCode::InvalidKey, "Invalid X25519 key.");
    }
    return pub;
}

auto x25519(const SecretKey & private_key, const PublicKey & peer) -> common::Result<SecretKey>
{
    if (auto status = check_key(private_key); !status) {
        return std::unexpected(std::move(status.error()));
    }
    auto shared = KeyAccess::create();
    if (!evorlink_x25519_canonical(input(peer)) ||
        crypto_scalarmult_curve25519(output(KeyAccess::writable(shared)), input(private_key.bytes()), input(peer)) != 0) {
        return failure(CryptoErrorCode::InvalidKey, "Invalid X25519 public key.");
    }
    return shared;
}

auto seal(
    const SecretKey & key, const Nonce & nonce, std::span<const std::byte> aad,
    std::span<const std::byte> plaintext, std::span<std::byte> ciphertext
) -> common::Result<AuthTag>
{
    if (auto status = check_aead(key, plaintext, ciphertext); !status) {
        return std::unexpected(std::move(status.error()));
    }
    AuthTag tag;
    unsigned char empty {};
    if (crypto_aead_chacha20poly1305_ietf_encrypt_detached(
            ciphertext.empty() ? &empty : output(ciphertext), output(tag), nullptr,
            input(plaintext), plaintext.size(), input(aad), aad.size(), nullptr,
            input(nonce), input(key.bytes())) != 0) {
        return failure(CryptoErrorCode::OperationFailed, "ChaCha20-Poly1305 encryption failed.");
    }
    return tag;
}

auto open(
    const SecretKey & key, const Nonce & nonce, std::span<const std::byte> aad,
    std::span<const std::byte> ciphertext, const AuthTag & tag, std::span<std::byte> plaintext
) -> common::Status
{
    if (auto status = check_aead(key, ciphertext, plaintext); !status) {
        return status;
    }
    if (crypto_aead_chacha20poly1305_ietf_decrypt_detached(
            output(plaintext), nullptr, input(ciphertext), ciphertext.size(), input(tag),
            input(aad), aad.size(), input(nonce), input(key.bytes())) != 0) {
        secure_zero(plaintext);
        return failure(CryptoErrorCode::AuthenticationFailed, "Invalid ChaCha20-Poly1305 tag.");
    }
    return {};
}

} // namespace evorlink::crypto
