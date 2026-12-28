![Evorlink 横幅](../../assets/banner.svg)

<h1 align="center">Evorlink</h1>
<p align="center">用现代 C++23 构建的实验性 VPN 核心，专注于网络编程、协议设计与性能工程。</p>
<p align="center">
    <a href="../../../README.md">English</a> | 简体中文
</p>
<p align="center">
    <a href="https://github.com/Evorlink/evorlink-core/releases">
        <img src="https://img.shields.io/github/v/release/Evorlink/evorlink-core?style=flat-square&logo=github&color=2563EB" alt="发布版本">
    </a>
    <a href="../../../LICENSE">
        <img src="https://img.shields.io/github/license/Evorlink/evorlink-core?style=flat-square&color=16A34A" alt="许可证">
    </a>
    <img src="https://img.shields.io/badge/C%2B%2B-23-00599C?style=flat-square&logo=cplusplus&logoColor=white" alt="C++23">
</p>
<p align="center">
    <img src="https://img.shields.io/badge/CMake-3.27%2B-064F8C?style=flat-square&logo=cmake&logoColor=white" alt="CMake 3.27+">
    <img src="https://img.shields.io/badge/platform-Linux-FCC624?style=flat-square&logo=linux&logoColor=white" alt="Linux">
    <img src="https://img.shields.io/badge/status-experimental-F59E0B?style=flat-square" alt="实验阶段">
</p>

## 项目概述

Evorlink 是一个用现代 C++23 编写的实验性用户态 VPN。它提供独立的客户端和服务端程序，通过自定义协议在 UDP 上建立加密的 IPv4 隧道。

本项目从零构建一套 VPN 系统，借此探索网络编程、协议设计、密码学和性能工程。

Evorlink 采用模块化架构，由不同模块分别负责网络传输、协议处理、密码运算、会话管理和数据包转发。开发者可以独立实现和测试各个模块，也可以针对单个模块尝试不同的实现方案。

## 功能特性

- **IPv4 加密隧道** — 通过 Linux TUN 接口收发 IPv4 数据包，使用 UDP 传输加密后的数据。
- **异步网络通信** — 使用 Asio 和 C++ 协程异步处理网络和隧道 I/O。
- **对端身份认证** — 通过 Noise XK 握手模式和 X25519 密钥对验证对端身份。
- **认证加密** — 使用 ChaCha20-Poly1305 保护数据包的机密性和完整性。
- **重放防护** — 使用滑动窗口检测并拒绝重放的数据包。
- **会话管理** — 支持自动重连、会话保活、会话过期和密钥轮换。
- **基于对端的路由** — 将 IPv4 地址前缀与对端公钥关联。发送时根据目的地址选择对端，接收时校验源地址。
- **动态调整 MTU** — 根据传输层可用的载荷大小调整隧道的最大传输单元（MTU）。
- **TOML 配置** — 通过 TOML 文件配置网络接口、身份、对端、路由和日志，支持离线检查配置。
- **日志管理** — 支持同步和异步日志、日志级别过滤及日志文件轮转。

## 系统架构

### 网络拓扑

Evorlink 客户端与服务端通过 UDP 建立加密的 IPv4 隧道。两端都通过 Linux TUN 接口与本机网络协议栈交换 IP 数据包。

![客户端与服务端通过 UDP 加密隧道连接的网络拓扑](../../assets/network-topology.svg)

### 软件架构

Evorlink 将应用逻辑、会话管理、协议处理、密码运算和网络 I/O 拆分为独立模块。

![客户端和服务端的运行时架构与共享库](../../assets/architecture.svg)

从职责上看，运行时分为两个平面。

- **控制平面** — 负责对端身份认证、握手、会话建立、保活和密钥轮换。
- **数据平面** — 负责数据包转发、对端选择、加解密和源地址校验。

### 数据包处理流程

![TUN 接口与 UDP 之间的 IPv4 数据包出站和入站处理流程](../../assets/packet-flow.svg)

- **出站** — Evorlink 从 TUN 接口读取 IPv4 数据包，根据目的地址匹配已配置的对端地址前缀，再将数据包加密、封装并通过 UDP 发送。
- **入站** — Evorlink 先检查序列号，再对收到的帧进行认证和解密。认证成功后，Evorlink 更新重放窗口，并检查对端是否获准使用该数据包的源地址。校验通过后，才将数据包写入 TUN 接口。

## 快速开始

本示例将两台 Linux 主机连接起来，从客户端（`10.8.0.2`）通过隧道 ping 服务端（`10.8.0.1`）。示例配置会保留原有的默认路由。

### 准备工作

- 确保两台主机都有 `/dev/net/tun` 设备，并且运行程序的用户有权配置网络接口。以下示例使用 `sudo`。
- 确保客户端可以访问服务端的 UDP 端口 `7122`，且两台主机上的接口名 `evor0` 和网段 `10.8.0.0/24` 均未被占用。
- 安装 C++23 工具链、CMake 3.27 或更高版本以及 vcpkg，并将 `VCPKG_ROOT` 设为 vcpkg 的安装目录。
- 生成密钥的示例需要 Python 3 和 [cryptography](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/x25519/) 40 或更高版本。

### 构建客户端和服务端

在**两台主机上**分别执行以下命令。后续命令均在仓库根目录下执行。

```sh
git clone https://github.com/Evorlink/evorlink-core.git
cd evorlink-core
cmake --preset release -DEVORLINK_CORE_APPS=ON
cmake --build --preset release-build --parallel 4
```

### 生成密钥

在服务端保留 `role=server`，在客户端将第一行改为 `role=client`。在两台主机上分别执行以下命令，复制对应的示例配置并在本机生成 X25519 密钥对。重复执行会保留已有的配置和密钥。

```sh
role=server  # 在客户端改为 role=client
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

通过可信渠道交换命令输出的**公钥**。私钥只保存在生成它的主机上。

### 配置对端

编辑 `~/.config/evorlink/` 下的配置文件。替换公钥占位符时，请连同尖括号一起替换，保留 TOML 中的引号和数组方括号。

| 文件 | 字段 | 填写内容 |
| --- | --- | --- |
| `server.toml` | `[identity].allowed_client_public_keys` 和 `[[peers]].public_key` | 两处都填客户端公钥 |
| `client.toml` | `[identity].server_public_key` 和 `[[peers]].public_key` | 两处都填服务端公钥 |
| `client.toml` | `[network].address` | 将 `192.0.2.1` 替换为客户端能访问的服务端 IPv4 地址 |

保持隧道地址和 `allowed_ips` 不变。`private_key_file` 中的相对路径以对应 TOML 文件所在的目录为基准。

### 启动隧道

先启动**服务端**。两端的启动命令都会先检查本地配置，检查通过后才会启动程序。

```sh
server=./build/release/apps/server/evorlink-server
config="$HOME/.config/evorlink/server.toml"
"$server" -c "$config" --check-config && sudo "$server" -c "$config"
```

保持服务端运行，在另一台主机上启动**客户端**。

```sh
client=./build/release/apps/client/evorlink-client
config="$HOME/.config/evorlink/client.toml"
"$client" -c "$config" --check-config && sudo "$client" -c "$config"
```

### 验证连接

当客户端日志中出现 `Authenticated IPv4 session established.` 时，在客户端另开一个终端，执行以下命令。

```sh
ping -c 3 10.8.0.1
```

收到来自 `10.8.0.1` 的回复，说明隧道已经双向连通。要停止隧道，请在运行客户端和服务端的终端中分别按 `Ctrl+C`。

## 开发指南

### 环境要求

在 Linux 上构建客户端和服务端需要以下工具。

- 支持 C11 的 C 编译器、支持 C++23 的 C++ 编译器及配套的 C++ 标准库
- CMake 3.27 或更高版本，以及 Make 或 Ninja 等构建工具
- Git 和已完成初始化的 [vcpkg](https://github.com/microsoft/vcpkg)

[CMake 预设](../../../CMakePresets.json)通过 `VCPKG_ROOT` 定位 vcpkg 工具链。请根据实际安装目录调整以下路径。

```sh
export VCPKG_ROOT="$HOME/vcpkg"
```

### 第三方依赖

配置项目时，vcpkg 会安装 [vcpkg.json](../../../vcpkg.json) 中列出的依赖。CMake 还会通过 [FetchContent](../../../libs/crypto/noise.cmake) 单独获取指定版本的 Noise-C。如果本地没有缓存所有依赖，首次构建需要联网。

| 依赖库 | 用途 |
| --- | --- |
| Asio | 网络与隧道的异步 I/O |
| CLI11 | 命令行参数解析 |
| CRC32C | 握手帧校验和计算 |
| libsodium | 密码学原语 |
| Noise-C | Noise XK 握手 |
| spdlog | 日志记录与文件轮转 |
| toml++ | TOML 配置解析 |

### 从源码构建

在仓库根目录下执行以下命令。两种预设默认都只构建核心库。将 `EVORLINK_CORE_APPS` 设为 `ON` 即可同时构建客户端和服务端。

#### 构建调试版（Debug）

```sh
cmake --preset debug -DEVORLINK_CORE_APPS=ON
cmake --build --preset debug-build --parallel 4
```

运行以下两条命令，检查调试版程序能否正常显示帮助信息。此操作无需打开 TUN 设备。

```sh
./build/debug/apps/client/evorlink-client --help
./build/debug/apps/server/evorlink-server --help
```

#### 构建发布版（Release）

```sh
cmake --preset release -DEVORLINK_CORE_APPS=ON
cmake --build --preset release-build --parallel 4
```

发布版的构建产物位于 `build/release/` 下，目录结构与调试版相同。接下来，请从快速开始的「[生成密钥](#生成密钥)」一节开始，完成配置并运行程序。

#### 构建选项

在 CMake 配置命令中传入 `-D<OPTION>=ON` 或 `-D<OPTION>=OFF` 即可切换选项。CMake 将两种预设的配置分别缓存在 `build/debug/` 和 `build/release/` 中。

| 选项 | 默认值 | 作用 |
| --- | --- | --- |
| `EVORLINK_CORE_APPS` | `OFF` | 构建 `evorlink-client` 和 `evorlink-server` |
| `EVORLINK_CORE_TESTS` | `OFF` | 启用 CTest 并包含 `tests/` 目录（暂无测试用例） |
| `EVORLINK_CORE_BENCHMARKS` | `OFF` | 包含 `benchmarks/` 目录（暂无基准测试） |
| `EVORLINK_CORE_EXAMPLES` | `OFF` | 包含 `examples/` 目录（暂无示例程序） |

## 项目结构

```txt
evorlink-core/
├── apps/               # 客户端和服务端应用程序
├── benchmarks/         # 性能基准测试（计划中）
├── configs/            # 示例配置文件
├── docs/               # 文档与资源文件
├── examples/           # 使用示例（计划中）
├── libs/               # 核心库
│   ├── client/         # 客户端实现
│   ├── common/         # 通用类型与工具
│   ├── config/         # 配置管理
│   ├── crypto/         # 密码学原语
│   ├── io/             # 二进制序列化与反序列化
│   ├── logging/        # 日志基础设施
│   ├── platform/       # 平台相关的抽象层
│   ├── protocol/       # 协议定义与编解码器
│   ├── runtime/        # 运行时基础设施
│   ├── server/         # 服务端实现
│   ├── session/        # 会话管理
│   ├── transport/      # 网络传输
│   └── tunnel/         # 隧道与数据包处理
├── scripts/            # 开发脚本（计划中）
├── tests/              # 自动化测试（计划中）
├── CMakeLists.txt      # 顶层 CMake 配置
├── CMakePresets.json   # CMake 构建预设
└── vcpkg.json          # 依赖清单
```

## 安全性

Evorlink 目前仅供在受控环境中开展研究、教学和测试。协议设计和实现可能随开发进展而变化。

如果发现安全漏洞，请通过私密渠道报告，避免在公开的 Issue 中披露敏感细节。

## 许可证

本项目采用 Apache 许可证 2.0 版（Apache License 2.0）。完整条款见 [LICENSE](../../../LICENSE)。

Copyright 2026 Evorlink Authors.

## 致谢

感谢以下开源项目的作者和贡献者，他们的工作为 Evorlink 奠定了基础。

- [Asio](https://think-async.com/Asio/)
- [CLI11](https://github.com/CLIUtils/CLI11)
- [CRC32C](https://github.com/google/crc32c)
- [libsodium](https://github.com/jedisct1/libsodium)
- [Noise Protocol Framework](https://noiseprotocol.org/)
- [Noise-C](https://github.com/rweather/noise-c)
- [spdlog](https://github.com/gabime/spdlog)
- [toml++](https://github.com/marzer/tomlplusplus)
