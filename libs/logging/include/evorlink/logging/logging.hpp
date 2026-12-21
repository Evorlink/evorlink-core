// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <string>
#include <string_view>
#include <utility>

#include <evorlink/common/result.hpp>

namespace evorlink::logging
{

enum class Level : std::uint8_t
{
    Off = 0,
    Trace,
    Debug,
    Info,
    Warn,
    Err,
    Critical,
};

[[nodiscard]]
constexpr auto from_string(std::string_view level) noexcept -> Level
{
    if (level == "off") {
        return Level::Off;
    } else if (level == "trace") {
        return Level::Trace;
    } else if (level == "debug") {
        return Level::Debug;
    } else if (level == "info") {
        return Level::Info;
    } else if (level == "warn") {
        return Level::Warn;
    } else if (level == "err") {
        return Level::Err;
    } else if (level == "critical") {
        return Level::Critical;
    } else {
        return Level::Off;
    }
}

struct Config
{
    std::string name {"evorlink"};
    Level level {Level::Info};
    bool async_enabled {false};
    bool console_enabled {true};
    bool file_enabled {false};
    std::filesystem::path file_path {"logs/evorlink.log"};
    std::size_t max_file_size {10 * 1024 * 1024};
    std::size_t max_files {3};
    std::size_t pool_size {8192};
    std::size_t thread_count {1};
    Level flush_level {Level::Err};
};

// Provides process-wide logging services.
//
// Initialize logging before starting worker threads and shut it down
// after all worker threads have stopped.
//
// Initialization and shutdown must not run concurrently with other
// logging operations.
//
// Logging operations are ignored when logging is not initialized.
class Logging final
{
public:
    Logging() = delete;

public:
    // Initializes the logging system with the specified configuration.
    // Returns an error for invalid configuration, repeated initialization,
    // or backend initialization failure.
    // Unexpected exceptions may propagate to the caller.
    [[nodiscard]]
    static auto initialize(const Config & config) -> common::Status;

    static auto shutdown() -> void;

    [[nodiscard]]
    static auto initialized() noexcept -> bool;

    [[nodiscard]]
    static auto get_level() noexcept -> Level;

    [[nodiscard]]
    static auto should_log(Level level) noexcept -> bool;

    // Flushes all logging sinks.
    // In asynchronous mode, the flush request is queued and may complete after this function returns.
    static auto flush() -> void;

    static auto write(Level level, std::string_view message) -> void;

    template <typename... Args>
    static auto log(Level level, std::format_string<Args...> fmt, Args&&... args) -> void
    {
        if (!should_log(level)) {
            return;
        }

        write(level, std::format(fmt, std::forward<Args>(args)...));
    }

    template <typename... Args>
    static auto trace(std::format_string<Args...> fmt, Args&&... args) -> void
    {
        log(Level::Trace, fmt, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static auto debug(std::format_string<Args...> fmt, Args&&... args) -> void
    {
        log(Level::Debug, fmt, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static auto info(std::format_string<Args...> fmt, Args&&... args) -> void
    {
        log(Level::Info, fmt, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static auto warn(std::format_string<Args...> fmt, Args&&... args) -> void
    {
        log(Level::Warn, fmt, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static auto error(std::format_string<Args...> fmt, Args&&... args) -> void
    {
        log(Level::Err, fmt, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static auto critical(std::format_string<Args...> fmt, Args&&... args) -> void
    {
        log(Level::Critical, fmt, std::forward<Args>(args)...);
    }
};

} // namespace evorlink::logging
