![Evorlink banner](docs/assets/banner.svg)

<h1 align="center">Evorlink</h1>
<p align="center">An experimental VPN core built with modern C++23, focused on networking, protocol design, and performance engineering.</p>
<p align="center">
    English | <a href="docs/i18n/zh-CN/README.md">简体中文</a>
</p>
<p align="center">
    <a href="https://github.com/Evorlink/evorlink-core/releases">
        <img src="https://img.shields.io/github/v/release/Evorlink/evorlink-core?style=flat-square&logo=github&color=2563EB" alt="Release">
    </a>
    <a href="./LICENSE">
        <img src="https://img.shields.io/github/license/Evorlink/evorlink-core?style=flat-square&color=16A34A" alt="License">
    </a>
    <img src="https://img.shields.io/badge/C%2B%2B-23-00599C?style=flat-square&logo=cplusplus&logoColor=white" alt="C++23">
</p>
<p align="center">
    <img src="https://img.shields.io/badge/CMake-3.27%2B-064F8C?style=flat-square&logo=cmake&logoColor=white" alt="CMake 3.27+">
    <img src="https://img.shields.io/badge/platform-Linux-FCC624?style=flat-square&logo=linux&logoColor=white" alt="Linux">
    <img src="https://img.shields.io/badge/status-experimental-F59E0B?style=flat-square" alt="Experimental">
</p>

## Overview

Evorlink is an experimental userspace VPN implementation written in modern C++23. It provides encrypted IPv4 tunneling over UDP through a custom VPN protocol, with standalone client and server applications.

The project aims to explore network programming, protocol design, cryptography, and performance engineering through the development of a VPN system from the ground up.

Evorlink adopts a modular architecture with a clear separation of concerns between network transport, protocol processing, cryptographic operations, session management, and packet forwarding.
This design facilitates independent development, testing, and experimentation with individual components.

## Features

- **Encrypted IPv4 Tunneling** — Transmit IPv4 packets over UDP through Linux TUN interfaces.
- **Asynchronous Networking** — Perform asynchronous network and tunnel I/O using Asio and C++ coroutines.
- **Peer Authentication** — Authenticate peers using the Noise XK handshake pattern and X25519 key pairs.
- **Authenticated Encryption** — Protect packet confidentiality and integrity with ChaCha20-Poly1305.
- **Replay Protection** — Detect and reject replayed packets using a sliding replay window.
- **Session Management** — Support automatic reconnection, keepalives, session expiration, and key rotation.
- **Peer-Based Routing** — Associate IPv4 prefixes with peer public keys for outbound routing and inbound source validation.
- **Dynamic MTU Adjustment** — Adjust the tunnel MTU based on the available transport payload size.
- **TOML Configuration** — Configure network interfaces, identities, peers, routes, and logging with offline validation.
- **Flexible Logging** — Support synchronous and asynchronous logging, configurable log levels, and rotating log files.

## Architecture

### Network Topology

Evorlink follows a client-server architecture and establishes encrypted IPv4 tunnels over UDP. Each endpoint uses a Linux TUN interface to exchange IP packets with the host network stack.

![Network Topology](docs/assets/network-topology.svg)

### Software Architecture

Evorlink separates application logic, session management, protocol processing, cryptographic operations, and network I/O into independent modules.

![Software Architecture](docs/assets/architecture.svg)

The runtime consists of two logical planes:

- **Control Plane** — Handles peer authentication, handshakes, session establishment, keepalives, and key rotation.
- **Data Plane** — Handles packet forwarding, peer selection, encryption, decryption, and source address validation.

### Packet Flow

![Outbound and inbound IPv4 packet processing between TUN and UDP](docs/assets/packet-flow.svg)

- **Outbound** — IPv4 packets are read from the TUN interface, matched against configured peer prefixes, encrypted, encapsulated, and transmitted over UDP.
- **Inbound** — Evorlink checks the sequence number before authenticating and decrypting the frame. It then updates the replay window and verifies that the peer may use the packet's source address before writing the packet to TUN.

## Quick Start

Connect two Linux hosts and ping the server (`10.8.0.1`) from the client (`10.8.0.2`). This example leaves the default route unchanged.

### Prerequisites

- Both hosts need `/dev/net/tun` and permission to configure network interfaces. The examples use `sudo`.
- The client must be able to reach the server on UDP port `7122`. Check that `evor0` and `10.8.0.0/24` are unused on both hosts.
- For the build, install a C++23 toolchain, CMake 3.27 or later, and vcpkg. Set `VCPKG_ROOT` to your vcpkg installation directory.
- The key generation example uses Python 3 with [cryptography](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/x25519/) 40 or later.

### Build the Applications

Run these commands on **both hosts**. Run the remaining commands from the repository root.

```sh
git clone https://github.com/Evorlink/evorlink-core.git
cd evorlink-core
cmake --preset release -DEVORLINK_CORE_APPS=ON
cmake --build --preset release-build --parallel 4
```

### Generate Keys

Set `role=server` on the server and `role=client` on the client. Run this block on each host to copy its configuration and generate a local X25519 key pair. Repeating it preserves existing files.

```sh
role=server  # Change to client on the client host.
dir="$HOME/.config/evorlink"
mkdir -p "$dir/keys"
test -e "$dir/$role.toml" || cp "configs/$role.toml" "$dir/"

python3 - "$dir/keys/$role.key" <<'PY'
import os
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

os.umask(0o077)
path = Path(sys.argv[1])
if path.exists():
    key = X25519PrivateKey.from_private_bytes(bytes.fromhex(path.read_text()))
else:
    key = X25519PrivateKey.generate()
    with path.open("x") as f:
        f.write(key.private_bytes_raw().hex() + "\n")
print(key.public_key().public_bytes_raw().hex())
PY
```

Exchange the printed **public keys** over a trusted channel. Keep each private key on the host that generated it.

### Configure the Peers

Edit the copies in `~/.config/evorlink/`. Replace the placeholders, including the angle brackets, and keep the TOML quotes and array brackets.

| File | Fields | Value |
| --- | --- | --- |
| `server.toml` | `[identity].allowed_client_public_keys` and `[[peers]].public_key` | Client public key in both places |
| `client.toml` | `[identity].server_public_key` and `[[peers]].public_key` | Server public key in both places |
| `client.toml` | `[network].address` | Replace `192.0.2.1` with the server's reachable IPv4 address |

Leave the tunnel addresses and `allowed_ips` unchanged. Each `private_key_file` path is relative to its TOML file.

### Start the Tunnel

Start the **server** first. Each command checks the local configuration before starting the application.

```sh
server=./build/release/apps/server/evorlink-server
config="$HOME/.config/evorlink/server.toml"
"$server" -c "$config" --check-config && sudo "$server" -c "$config"
```

Leave the server running and start the **client** on the other host.

```sh
client=./build/release/apps/client/evorlink-client
config="$HOME/.config/evorlink/client.toml"
"$client" -c "$config" --check-config && sudo "$client" -c "$config"
```

### Verify the Connection

When the client logs `Authenticated IPv4 session established.`, open another terminal on the client and run the following command.

```sh
ping -c 3 10.8.0.1
```

Replies from `10.8.0.1` confirm that traffic crosses the tunnel in both directions. Press `Ctrl+C` in each application terminal to stop the tunnel.

## Development

### Requirements

To build the client and server on Linux, install the following tools.

- A C11 compiler and a C++23 compiler with a matching C++ standard library
- CMake 3.27 or later and a build tool such as Make or Ninja
- Git and a bootstrapped installation of [vcpkg](https://github.com/microsoft/vcpkg)

The [CMake presets](CMakePresets.json) use `VCPKG_ROOT` to locate the vcpkg toolchain. Adjust the path to match your installation.

```sh
export VCPKG_ROOT="$HOME/vcpkg"
```

### Dependencies

During configuration, vcpkg installs the dependencies listed in [vcpkg.json](vcpkg.json). CMake fetches a pinned revision of Noise-C separately via [FetchContent](libs/crypto/noise.cmake). The first build requires network access unless the dependencies are already cached.

| Library | Purpose |
| --- | --- |
| Asio | Asynchronous network and tunnel I/O |
| CLI11 | Command-line argument parsing |
| CRC32C | Handshake frame checksums |
| libsodium | Cryptographic primitives |
| Noise-C | Noise XK handshakes |
| spdlog | Logging and log rotation |
| toml++ | TOML configuration parsing |

### Building from Source

Run the commands from the repository root. Both presets build the core libraries by default. Set `EVORLINK_CORE_APPS=ON` to include the client and server.

#### Debug Build

```sh
cmake --preset debug -DEVORLINK_CORE_APPS=ON
cmake --build --preset debug-build --parallel 4
```

To check the Debug binaries without opening a TUN device, run both commands below.

```sh
./build/debug/apps/client/evorlink-client --help
./build/debug/apps/server/evorlink-server --help
```

#### Release Build

```sh
cmake --preset release -DEVORLINK_CORE_APPS=ON
cmake --build --preset release-build --parallel 4
```

The Release binaries use the same directory layout under `build/release/`. To configure and run them, continue with [Generate Keys](#generate-keys) in the Quick Start.

#### Build Options

Pass `-D<OPTION>=ON` or `-D<OPTION>=OFF` to the configure command. CMake caches these settings separately in `build/debug/` and `build/release/`.

| Option | Default | Effect |
| --- | --- | --- |
| `EVORLINK_CORE_APPS` | `OFF` | Build `evorlink-client` and `evorlink-server` |
| `EVORLINK_CORE_TESTS` | `OFF` | Enable CTest and include `tests/` (no tests yet) |
| `EVORLINK_CORE_BENCHMARKS` | `OFF` | Include `benchmarks/` (no benchmarks yet) |
| `EVORLINK_CORE_EXAMPLES` | `OFF` | Include `examples/` (no examples yet) |

## Project Structure

```txt
evorlink-core/
├── apps/               # Client and server applications
├── benchmarks/         # Performance benchmarks (planned)
├── configs/            # Example configuration files
├── docs/               # Documentation and assets
├── examples/           # Usage examples (planned)
├── libs/               # Core libraries
│   ├── client/         # Client implementation
│   ├── common/         # Shared types and utilities
│   ├── config/         # Configuration management
│   ├── crypto/         # Cryptographic primitives
│   ├── io/             # Binary serialization and deserialization
│   ├── logging/        # Logging infrastructure
│   ├── platform/       # Platform-specific abstractions
│   ├── protocol/       # Protocol definitions and codecs
│   ├── runtime/        # Runtime infrastructure
│   ├── server/         # Server implementation
│   ├── session/        # Session management
│   ├── transport/      # Network transport
│   └── tunnel/         # Tunnel and packet processing
├── scripts/            # Development scripts (planned)
├── tests/              # Automated tests (planned)
├── CMakeLists.txt      # Root CMake configuration
├── CMakePresets.json   # CMake build presets
└── vcpkg.json          # Dependency manifest
```

## Security

Evorlink is currently intended for research, education, and testing in controlled environments. The protocol design and implementation are subject to change.

If you discover a security vulnerability, please report it privately and avoid disclosing sensitive details in public issues.

## License

This project is licensed under the Apache License 2.0. See [LICENSE](LICENSE) for the full text.

Copyright 2026 Evorlink Authors.

## Acknowledgments

We thank the authors and contributors of the projects that make Evorlink possible.

- [Asio](https://think-async.com/Asio/)
- [CLI11](https://github.com/CLIUtils/CLI11)
- [CRC32C](https://github.com/google/crc32c)
- [libsodium](https://github.com/jedisct1/libsodium)
- [Noise Protocol Framework](https://noiseprotocol.org/)
- [Noise-C](https://github.com/rweather/noise-c)
- [spdlog](https://github.com/gabime/spdlog)
- [toml++](https://github.com/marzer/tomlplusplus)
