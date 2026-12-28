# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

Initial experimental release of Evorlink Core, a C++23 userspace VPN for Linux.

### Added

- Connect two Linux hosts with `evorlink-client` and `evorlink-server` using an encrypted IPv4 tunnel over UDP.
- Authenticate peers with Noise XK and X25519 public keys. Protect tunnel traffic with ChaCha20-Poly1305 and a sliding replay window.
- Maintain sessions with keepalives, automatic client reconnection, and key rotation.
- Route outbound packets by destination prefix and check incoming source addresses against each peer's `allowed_ips`.
- Configure Linux TUN interfaces and routes, and adjust the tunnel MTU to the available UDP payload size.
- Configure identities, peers, networking, and logging in TOML. Validate each configuration offline with `--check-config`.
- Build the core libraries and applications with Debug and Release CMake presets and vcpkg.
- Follow the [English](README.md) or [Simplified Chinese](docs/i18n/zh-CN/README.md) guides for setup, architecture diagrams, and development instructions.

[Unreleased]: https://github.com/Evorlink/evorlink-core/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Evorlink/evorlink-core/releases/tag/v0.1.0
