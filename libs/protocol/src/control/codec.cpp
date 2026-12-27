// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/protocol/control/codec.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>
#include <utility>
#include <variant>

#include <evorlink/common/result.hpp>
#include <evorlink/io/binary_io.hpp>
#include <evorlink/io/buffer_byte_reader.hpp>
#include <evorlink/io/span_byte_writer.hpp>
#include <evorlink/protocol/control/message.hpp>
#include <evorlink/protocol/protocol_error.hpp>

namespace evorlink::protocol::control
{

auto encode_message(const Message & message, std::span<std::byte> data) -> common::Status
{
    if (data.size() < message_size(message)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::BufferOverflow, "Insufficient space for control message."
        });
    }

    io::SpanByteWriter buffer(data);
    io::BigEndianBinaryWriter writer(buffer);

    return std::visit(
        [&writer](const auto & value) -> common::Status {
            using T = std::remove_cvref_t<decltype(value)>;

            if constexpr (std::is_same_v<T, Close>) {
                auto write_close_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Close));
                if (!write_close_status) [[unlikely]] {
                    return write_close_status;
                }

                if (value.reason_code) {
                    auto write_reason_code_status = writer.write_u16(*value.reason_code);
                    if (!write_reason_code_status) [[unlikely]] {
                        return write_reason_code_status;
                    }
                }

                return {};
            } else if constexpr (std::is_same_v<T, Keepalive>) {
                auto write_keepalive_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Keepalive));
                if (!write_keepalive_status) [[unlikely]] {
                    return write_keepalive_status;
                }

                return {};
            } else if constexpr (std::is_same_v<T, Ping>) {
                auto write_ping_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Ping));
                if (!write_ping_status) [[unlikely]] {
                    return write_ping_status;
                }

                return {};
            } else if constexpr (std::is_same_v<T, Pong>) {
                auto write_pong_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Pong));
                if (!write_pong_status) [[unlikely]] {
                    return write_pong_status;
                }

                auto write_ping_sequence_number_status = writer.write_u64(value.ping_sequence_number);
                if (!write_ping_sequence_number_status) [[unlikely]] {
                    return write_ping_sequence_number_status;
                }

                return {};
            } else if constexpr (std::is_same_v<T, Error>) {
                auto write_error_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Error));
                if (!write_error_status) [[unlikely]] {
                    return write_error_status;
                }

                auto write_error_code_status = writer.write_u16(value.error_code);
                if (!write_error_code_status) [[unlikely]] {
                    return write_error_code_status;
                }

                return {};
            } else {
                static_assert(false, "Unsupported control message type.");
            }
        },
        message
    );
}

auto decode_message(std::span<const std::byte> data) -> common::Result<Message>
{
    io::BufferByteReader buffer(data);
    io::BigEndianBinaryReader reader(buffer);

    auto read_message_type_result = reader.read_u8();
    if (!read_message_type_result) [[unlikely]] {
        return std::unexpected(std::move(read_message_type_result.error()));
    }

    auto message_type = static_cast<MessageType>(*read_message_type_result);
    switch (message_type) {
    case MessageType::Close: {
        if (buffer.remaining() == 0) {
            return Close {};
        }
        if (buffer.remaining() != sizeof(std::uint16_t)) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Close message length."
            });
        }

        auto read_reason_code_result = reader.read_u16();
        if (!read_reason_code_result) [[unlikely]] {
            return std::unexpected(std::move(read_reason_code_result.error()));
        }

        return Close {
            .reason_code = *read_reason_code_result,
        };
    }
    case MessageType::Keepalive: {
        if (buffer.remaining() != 0) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Keepalive message length."
            });
        }

        return Keepalive {};
    }
    case MessageType::Ping: {
        if (buffer.remaining() != 0) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Ping message length."
            });
        }

        return Ping {};
    }
    case MessageType::Pong: {
        if (buffer.remaining() != sizeof(std::uint64_t)) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Pong message length."
            });
        }

        auto read_ping_sequence_number_result = reader.read_u64();
        if (!read_ping_sequence_number_result) [[unlikely]] {
            return std::unexpected(std::move(read_ping_sequence_number_result.error()));
        }

        return Pong {
            .ping_sequence_number = *read_ping_sequence_number_result,
        };
    }
    case MessageType::Error: {
        if (buffer.remaining() != sizeof(std::uint16_t)) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Error message length."
            });
        }

        auto read_error_code_result = reader.read_u16();
        if (!read_error_code_result) [[unlikely]] {
            return std::unexpected(std::move(read_error_code_result.error()));
        }

        return Error {
            .error_code = *read_error_code_result,
        };
    }
    [[unlikely]] default:
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidMessageType, "Invalid message type."
        });
    }
}

} // namespace evorlink::protocol::control
