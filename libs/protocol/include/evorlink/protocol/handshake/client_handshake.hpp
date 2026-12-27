// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

namespace evorlink::protocol::handshake
{

enum class ClientHandshakeState : std::uint8_t
{
    Idle = 0,
    WaitResponse,
    WaitAck,
    Completed,
    Failed,
};

} // namespace evorlink::protocol::handshake
