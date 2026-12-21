// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/logging/logging.hpp>

#include <cstddef>
#include <expected>
#include <format>
#include <limits>
#include <memory>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <spdlog/async.h>
#include <spdlog/common.h>
#include <spdlog/spdlog.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/sinks/rotating_file_sink.h>

#include <evorlink/common/error.hpp>
#include <evorlink/common/result.hpp>
#include <evorlink/logging/logging_error.hpp>

namespace evorlink::logging
{

namespace
{

std::shared_ptr<spdlog::details::thread_pool> async_pool;
std::shared_ptr<spdlog::logger> logger;

auto to_spdlog_level(Level level) noexcept -> spdlog::level::level_enum
{
    switch (level) {
    case Level::Off:
        return spdlog::level::off;
    case Level::Trace:
        return spdlog::level::trace;
    case Level::Debug:
        return spdlog::level::debug;
    case Level::Info:
        return spdlog::level::info;
    case Level::Warn:
        return spdlog::level::warn;
    case Level::Err:
        return spdlog::level::err;
    case Level::Critical:
        return spdlog::level::critical;
    default:
        return spdlog::level::off;
    }
}

auto from_spdlog_level(spdlog::level::level_enum level) noexcept -> Level
{
    switch (level) {
    case spdlog::level::off:
        return Level::Off;
    case spdlog::level::trace:
        return Level::Trace;
    case spdlog::level::debug:
        return Level::Debug;
    case spdlog::level::info:
        return Level::Info;
    case spdlog::level::warn:
        return Level::Warn;
    case spdlog::level::err:
        return Level::Err;
    case spdlog::level::critical:
        return Level::Critical;
    default:
        return Level::Off;
    }
}

} // namespace

auto Logging::initialize(const Config & config) -> common::Status
{
    if (logger != nullptr) [[unlikely]] {
        return std::unexpected(common::Error {
            LoggingErrorCode::AlreadyInitialized,
            "Logging is already initialized."
        });
    }

    if (config.name.empty()) [[unlikely]] {
        return std::unexpected(common::Error {
            LoggingErrorCode::EmptyName,
            "Logging name must be non-empty."
        });
    }

    if (!config.console_enabled && !config.file_enabled) [[unlikely]] {
        return std::unexpected(common::Error {
            LoggingErrorCode::NoSinkEnabled,
            "Logging must have at least one of console and file enabled."
        });
    }

    if (config.file_enabled) {
        if (config.file_path.empty()) [[unlikely]] {
            return std::unexpected(common::Error {
                LoggingErrorCode::EmptyFilePath,
                "The log file path must not be empty when file logging is enabled."
            });
        }

        if (config.max_file_size == 0) [[unlikely]] {
            return std::unexpected(common::Error {
                LoggingErrorCode::InvalidMaxFileSize,
                "The maximum log file size must be at least 1 byte."
            });
        }

        if (config.max_files > spdlog::sinks::rotating_file_sink_mt::MaxFiles) [[unlikely]] {
            return std::unexpected(common::Error {
                LoggingErrorCode::InvalidMaxFiles,
                std::format("The number of rotated log files must not exceed {}.",
                            spdlog::sinks::rotating_file_sink_mt::MaxFiles)
            });
        }
    }

    if (config.async_enabled) {
        if (config.pool_size == 0) [[unlikely]] {
            return std::unexpected(common::Error {
                LoggingErrorCode::InvalidPoolSize,
                "The async logging queue size must be at least 1."
            });
        }

        // spdlog reserves one extra slot in its circular queue.
        if (config.pool_size == std::numeric_limits<std::size_t>::max()) [[unlikely]] {
            return std::unexpected(common::Error {
                LoggingErrorCode::InvalidPoolSize,
                "The async logging queue size must be less than SIZE_MAX to reserve one extra slot."
            });
        }

        // spdlog requires the thread count to be in the range [1, 1000].
        if (config.thread_count == 0 || config.thread_count > 1000) [[unlikely]] {
            return std::unexpected(common::Error {
                LoggingErrorCode::InvalidThreadCount,
                "The async logging thread count must be in the range [1, 1000]."
            });
        }
    }

    try {
        std::vector<spdlog::sink_ptr> sinks;

        if (config.console_enabled) {
            sinks.emplace_back(std::make_shared<spdlog::sinks::stdout_color_sink_mt>());
        }

        if (config.file_enabled) {
            sinks.emplace_back(std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
                config.file_path,
                config.max_file_size,
                config.max_files
            ));
        }

        std::shared_ptr<spdlog::details::thread_pool> new_pool;
        std::shared_ptr<spdlog::logger> new_logger;

        if (config.async_enabled) {
            new_pool = std::make_shared<spdlog::details::thread_pool>(config.pool_size, config.thread_count);
            new_logger = std::make_shared<spdlog::async_logger>(
                config.name,
                sinks.begin(),
                sinks.end(),
                new_pool,
                spdlog::async_overflow_policy::block
            );
        } else {
            new_logger = std::make_shared<spdlog::logger>(
                config.name,
                sinks.begin(),
                sinks.end()
            );
        }

        new_logger->set_level(to_spdlog_level(config.level));
        new_logger->set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%^%l%$] [%n] [T%t] %v");
        new_logger->flush_on(to_spdlog_level(config.flush_level));

        logger = std::move(new_logger);
        async_pool = std::move(new_pool);
    } catch (const spdlog::spdlog_ex & e) {
        return std::unexpected(common::Error {
            LoggingErrorCode::BackendInitializationFailed,
            e.what()
        });
    } catch (const std::system_error & e) {
        return std::unexpected(common::Error {
            LoggingErrorCode::BackendInitializationFailed,
            e.what()
        });
    }

    return {};
}

auto Logging::shutdown() -> void
{
    if (logger == nullptr) {
        return;
    }

    logger->flush();
    logger.reset();
    async_pool.reset();
}

auto Logging::initialized() noexcept -> bool
{
    return logger != nullptr;
}

auto Logging::get_level() noexcept -> Level
{
    if (logger == nullptr) {
        return Level::Off;
    }

    return from_spdlog_level(logger->level());
}

auto Logging::should_log(Level level) noexcept -> bool
{
    if (logger == nullptr) {
        return false;
    }

    const auto spdlevel = to_spdlog_level(level);
    return spdlevel != spdlog::level::off && logger->should_log(spdlevel);
}

auto Logging::flush() -> void
{
    if (logger == nullptr) {
        return;
    }

    logger->flush();
}

auto Logging::write(Level level, std::string_view message) -> void
{
    const auto spdlevel = to_spdlog_level(level);

    if (logger == nullptr || spdlevel == spdlog::level::off) {
        return;
    }

    logger->log(spdlevel, message);
}

} // namespace evorlink::logging
