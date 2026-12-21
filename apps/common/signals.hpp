// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <csignal>
#include <stop_token>
#include <system_error>

#include <asio/error.hpp>
#include <asio/error_code.hpp>
#include <asio/io_context.hpp>
#include <asio/signal_set.hpp>

#include <evorlink/common/result.hpp>

namespace evorlink::apps
{

// The engine drives this context on the calling thread. Each invocation
// owns a single signal wait, which is never rearmed.
template <typename Engine>
[[nodiscard]]
auto run_with_signals(
    asio::io_context & io,
    Engine & engine,
    std::stop_source source
) -> common::Status
{
    asio::signal_set signals {io, SIGINT, SIGTERM};
    signals.async_wait([source](const asio::error_code & ec, int) mutable {
        if (ec == asio::error::operation_aborted) {
            return;
        }
        if (ec) [[unlikely]] {
            throw std::system_error {ec, "Waiting for the shutdown signal"};
        }
        source.request_stop();
    });

    // A programmatic stop must also release the pending signal wait.
    // Only this callback accesses signals between registration and destruction.
    std::stop_callback cancel_wait {source.get_token(), [&signals]() noexcept {
        asio::error_code ignored;
        signals.cancel(ignored);
    }};

    return engine.run(source.get_token());
}

} // namespace evorlink::apps
