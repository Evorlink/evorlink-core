# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initialize repository conventions and the directory layout.
- Set up the C++23 build skeleton with Debug and Release CMake presets and vcpkg manifest integration.
- Add `evorlink-client` and `evorlink-server` command-line entry points with CLI11 help and argument error reporting.
- Introduce shared error and result types for consistent error handling across modules.
- Add a configurable logging module based on spdlog, supporting synchronous and asynchronous logging, log level filtering, console output, and rotating log files.
- Extend shared error handling with diagnostic messages.
- Add TOML-based configuration loading for client and server applications, including network and logging settings.
- Add string-to-log-level conversion and diagnostic error reporting for logging backend initialization failures.
- Add a required `-c, --config` option to both client and server applications for loading TOML configuration files and initializing logging at startup.
- Add client and server runtime libraries with Asio-based event loops and cooperative cancellation using `std::stop_token`.
- Add graceful shutdown support for `SIGINT` and `SIGTERM` in both client and server applications.
- Add configurable logger names through the `[logging].name` TOML setting.
- Limit the asynchronous logging queue size to 1,048,576 entries.
- Add an Asio-based UDP transport module with asynchronous datagram sending and receiving, endpoint management, and socket lifecycle management.
- Add local client and server TOML configurations for UDP communication testing.
- Integrate asynchronous UDP communication into the client and server runtimes.
- Add a binary I/O module with endian-aware encoding and decoding, bounded buffer operations, zero-copy byte views, and configurable decoding limits.
- Add UDP v1 protocol wire frame with codec.
- Add UDP v1 control message codecs with length checks, extension validation and CRC32C support.
- Add libsodium-backed cryptographic operations, move-only secret keys and a Noise-C adapter for Noise XK.
- Add handshake codecs, address verification cookies, authenticated handshake results and session key derivation.
- Add client and server handshake state machines, retransmissions, encrypted data, replay protection, keepalives and session expiry.
- Support cancellable UDP receives with deadlines and use the IPv4 path MTU to estimate the UDP payload budget on Linux.
- Add asynchronous Linux TUN packet I/O and support configuring IPv4 addresses, interface state and MTU.
- Validate IPv4 packets and map disjoint address prefixes to peer public keys for outbound selection and inbound source checks.
- Load X25519 identities, server cookie policy, tunnel settings, routes and per-peer IP permissions from TOML.
- Add a shared IPv4 data plane with per-peer session selection, source authorization and dynamic tunnel MTU adjustment.
- Add offline configuration checks with `--check-config`, automatic client reconnection and session rekeying.

### Fixed

- Detect and discard truncated UDP datagrams in both client and server receive loops to prevent processing incomplete payloads.

### Changed

- Replace the UDP echo applications with a Linux IPv4 VPN client and server. Both require `[identity]` and `[tunnel]` settings and access to a TUN device for normal operation.

### Removed

- Remove unused protocol handshake state headers that were superseded by the session handshake state machines.
