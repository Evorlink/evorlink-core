// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

namespace evorlink::protocol::handshake
{

enum class ServerHandshakeState : std::uint8_t
{
    WaitConfirm = 0,
    Completed,
    Failed,
};

} // namespace evorlink::protocol::handshake
