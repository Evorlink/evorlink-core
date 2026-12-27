// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/protocol/handshake/codec.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <type_traits>
#include <utility>
#include <variant>

#include <evorlink/common/result.hpp>
#include <evorlink/io/binary_io.hpp>
#include <evorlink/io/buffer_byte_reader.hpp>
#include <evorlink/io/span_byte_writer.hpp>
#include <evorlink/protocol/checksum/crc32c.hpp>
#include <evorlink/protocol/handshake/frame.hpp>
#include <evorlink/protocol/handshake/message.hpp>
#include <evorlink/protocol/protocol_error.hpp>
#include <evorlink/protocol/wire/codec.hpp>

namespace evorlink::protocol::handshake
{

namespace
{

auto validate_frame(const wire::FixedHeader & header, const Message & message) -> common::Status
{
    const auto * init = std::get_if<Init>(&message);
    const bool retry = std::holds_alternative<Retry>(message);
    if ((init || retry) != (header.session_id == 0)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidSessionId, "Invalid session ID for handshake message."
        });
    }
    if (retry && header.header_length != wire::FIXED_HEADER_LENGTH) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidHeaderLength, "Retry cannot carry extensions."
        });
    }
    // I1 reuses I0's extensions and adds a cookie without changing the size of M1.
    if (init && !init->cookie && wire::packet_size(header) > wire::MAX_HANDSHAKE_SIZE - COOKIE_LENGTH) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPacketLength, "Initial Init leaves no room for a retry cookie."
        });
    }
    return {};
}

auto make_header(
    const Message & message,
    std::uint64_t session_id,
    std::span<const std::byte> extensions
) -> common::Result<wire::FixedHeader>
{
    const auto payload_size = message_size(message);
    const auto base_size = wire::FIXED_HEADER_LENGTH + payload_size + wire::CHECKSUM_LENGTH;
    if (base_size > wire::MAX_HANDSHAKE_SIZE || extensions.size() > wire::MAX_HANDSHAKE_SIZE - base_size) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPacketLength, "Handshake frame exceeds the size limit."
        });
    }

    const wire::FixedHeader header {
        .type = wire::PacketType::Handshake,
        .header_length = static_cast<std::uint8_t>(wire::FIXED_HEADER_LENGTH + extensions.size()),
        .payload_length = static_cast<std::uint16_t>(payload_size),
        .session_id = session_id,
        .sequence_number = 0,
    };
    if (auto status = validate_frame(header, message); !status) {
        return std::unexpected(std::move(status.error()));
    }

    return header;
}

} // namespace

auto encode_message(const Message & message, std::span<std::byte> data) -> common::Status
{
    if (data.size() < message_size(message)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::BufferOverflow, "Insufficient space for handshake message."
        });
    }

    io::SpanByteWriter buffer(data);
    io::BigEndianBinaryWriter writer(buffer);

    return std::visit(
        [&writer](const auto & value) -> common::Status {
            using T = std::remove_cvref_t<decltype(value)>;

            if constexpr (std::is_same_v<T, Init>) {
                auto write_init_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Init));
                if (!write_init_status) [[unlikely]] {
                    return write_init_status;
                }

                auto write_random_status = writer.write_bytes(value.random);
                if (!write_random_status) [[unlikely]] {
                    return write_random_status;
                }

                const auto cookie_length = static_cast<std::uint8_t>(
                    value.cookie ? COOKIE_LENGTH : 0
                );
                auto write_cookie_length_status = writer.write_u8(cookie_length);
                if (!write_cookie_length_status) [[unlikely]] {
                    return write_cookie_length_status;
                }

                if (value.cookie) {
                    auto write_cookie_status = writer.write_bytes(*value.cookie);
                    if (!write_cookie_status) [[unlikely]] {
                        return write_cookie_status;
                    }
                }

                auto write_noise_message_status = writer.write_bytes(value.noise_message);
                if (!write_noise_message_status) [[unlikely]] {
                    return write_noise_message_status;
                }

                return {};
            } else if constexpr (std::is_same_v<T, Response>) {
                auto write_response_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Response));
                if (!write_response_status) [[unlikely]] {
                    return write_response_status;
                }

                auto write_random_status = writer.write_bytes(value.random);
                if (!write_random_status) [[unlikely]] {
                    return write_random_status;
                }

                auto write_noise_message_status = writer.write_bytes(value.noise_message);
                if (!write_noise_message_status) [[unlikely]] {
                    return write_noise_message_status;
                }

                return {};
            } else if constexpr (std::is_same_v<T, Confirm>) {
                auto write_confirm_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Confirm));
                if (!write_confirm_status) [[unlikely]] {
                    return write_confirm_status;
                }

                auto write_noise_message_status = writer.write_bytes(value.noise_message);
                if (!write_noise_message_status) [[unlikely]] {
                    return write_noise_message_status;
                }

                return {};
            } else if constexpr (std::is_same_v<T, Ack>) {
                auto write_ack_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Ack));
                if (!write_ack_status) [[unlikely]] {
                    return write_ack_status;
                }

                auto write_proof_status = writer.write_bytes(value.proof);
                if (!write_proof_status) [[unlikely]] {
                    return write_proof_status;
                }

                return {};
            } else if constexpr (std::is_same_v<T, Reject>) {
                auto write_reject_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Reject));
                if (!write_reject_status) [[unlikely]] {
                    return write_reject_status;
                }

                auto write_reason_code_status = writer.write_u16(value.reason_code);
                if (!write_reason_code_status) [[unlikely]] {
                    return write_reason_code_status;
                }

                auto write_proof_status = writer.write_bytes(value.proof);
                if (!write_proof_status) [[unlikely]] {
                    return write_proof_status;
                }

                return {};
            } else if constexpr (std::is_same_v<T, Retry>) {
                auto write_retry_status = writer.write_u8(static_cast<std::uint8_t>(MessageType::Retry));
                if (!write_retry_status) [[unlikely]] {
                    return write_retry_status;
                }

                auto write_random_status = writer.write_bytes(value.random);
                if (!write_random_status) [[unlikely]] {
                    return write_random_status;
                }

                auto write_cookie_status = writer.write_bytes(value.cookie);
                if (!write_cookie_status) [[unlikely]] {
                    return write_cookie_status;
                }

                return {};
            } else {
                static_assert(false, "Unsupported handshake message type.");
            }
        },
        message
    );
}

auto decode_message(const std::span<const std::byte> data) -> common::Result<Message>
{
    io::BufferByteReader buffer(data);
    io::BigEndianBinaryReader reader(buffer);

    auto read_message_type_result = reader.read_u8();
    if (!read_message_type_result) [[unlikely]] {
        return std::unexpected(std::move(read_message_type_result.error()));
    }

    auto message_type = static_cast<MessageType>(*read_message_type_result);
    switch (message_type) {
    case MessageType::Init: {
        constexpr std::size_t init_without_cookie =
            RANDOM_LENGTH + 1 + NOISE_M1_LENGTH;
        constexpr std::size_t init_with_cookie =
            RANDOM_LENGTH + 1 + COOKIE_LENGTH + NOISE_M1_LENGTH;
        if (buffer.remaining() != init_without_cookie &&
            buffer.remaining() != init_with_cookie) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Init message length."
            });
        }

        Init message {};

        auto read_random_status = reader.read_bytes(message.random);
        if (!read_random_status) [[unlikely]] {
            return std::unexpected(std::move(read_random_status.error()));
        }

        auto read_cookie_length_result = reader.read_u8();
        if (!read_cookie_length_result) [[unlikely]] {
            return std::unexpected(std::move(read_cookie_length_result.error()));
        }

        const auto cookie_length = *read_cookie_length_result;
        if (cookie_length == COOKIE_LENGTH) {
            if (buffer.remaining() != COOKIE_LENGTH + NOISE_M1_LENGTH) [[unlikely]] {
                return std::unexpected(common::Error {
                    ProtocolErrorCode::InvalidPayloadLength, "Invalid Init message length."
                });
            }

            Cookie cookie {};
            auto read_cookie_status = reader.read_bytes(cookie);
            if (!read_cookie_status) [[unlikely]] {
                return std::unexpected(std::move(read_cookie_status.error()));
            }
            message.cookie = cookie;
        } else if (cookie_length == 0) {
            if (buffer.remaining() != NOISE_M1_LENGTH) [[unlikely]] {
                return std::unexpected(common::Error {
                    ProtocolErrorCode::InvalidPayloadLength, "Invalid Init message length."
                });
            }
        } else {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Init cookie length."
            });
        }

        auto read_noise_message_status = reader.read_bytes(message.noise_message);
        if (!read_noise_message_status) [[unlikely]] {
            return std::unexpected(std::move(read_noise_message_status.error()));
        }

        return message;
    }
    case MessageType::Response: {
        if (buffer.remaining() != RANDOM_LENGTH + NOISE_M2_LENGTH) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Response message length."
            });
        }

        Response message {};

        auto read_random_status = reader.read_bytes(message.random);
        if (!read_random_status) [[unlikely]] {
            return std::unexpected(std::move(read_random_status.error()));
        }

        auto read_noise_message_status = reader.read_bytes(message.noise_message);
        if (!read_noise_message_status) [[unlikely]] {
            return std::unexpected(std::move(read_noise_message_status.error()));
        }

        return message;
    }
    case MessageType::Confirm: {
        if (buffer.remaining() != NOISE_M3_LENGTH) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Confirm message length."
            });
        }

        Confirm message {};

        auto read_noise_message_status = reader.read_bytes(message.noise_message);
        if (!read_noise_message_status) [[unlikely]] {
            return std::unexpected(std::move(read_noise_message_status.error()));
        }

        return message;
    }
    case MessageType::Ack: {
        if (buffer.remaining() != PROOF_LENGTH) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Ack message length."
            });
        }

        Ack message {};

        auto read_proof_status = reader.read_bytes(message.proof);
        if (!read_proof_status) [[unlikely]] {
            return std::unexpected(std::move(read_proof_status.error()));
        }

        return message;
    }
    case MessageType::Reject: {
        if (buffer.remaining() != sizeof(std::uint16_t) + PROOF_LENGTH) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Reject message length."
            });
        }

        auto read_reason_code_result = reader.read_u16();
        if (!read_reason_code_result) [[unlikely]] {
            return std::unexpected(std::move(read_reason_code_result.error()));
        }

        Reject message {
            .reason_code = *read_reason_code_result,
        };

        auto read_proof_status = reader.read_bytes(message.proof);
        if (!read_proof_status) [[unlikely]] {
            return std::unexpected(std::move(read_proof_status.error()));
        }

        return message;
    }
    case MessageType::Retry: {
        if (buffer.remaining() != RANDOM_LENGTH + COOKIE_LENGTH) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidPayloadLength, "Invalid Retry message length."
            });
        }

        Retry message {};

        auto read_random_status = reader.read_bytes(message.random);
        if (!read_random_status) [[unlikely]] {
            return std::unexpected(std::move(read_random_status.error()));
        }

        auto read_cookie_status = reader.read_bytes(message.cookie);
        if (!read_cookie_status) [[unlikely]] {
            return std::unexpected(std::move(read_cookie_status.error()));
        }

        return message;
    }
    [[unlikely]] default:
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidMessageType, "Invalid handshake message type."
        });
    }
}

auto encode_frame_header(
    const Message & message,
    std::uint64_t session_id,
    std::span<const std::byte> extensions,
    std::span<std::byte> data
) -> common::Result<std::size_t>
{
    auto header = make_header(message, session_id, extensions);
    if (!header) [[unlikely]] {
        return std::unexpected(std::move(header.error()));
    }
    if (auto status = wire::encode_header(*header, extensions, data); !status) {
        return std::unexpected(std::move(status.error()));
    }
    return header->header_length;
}

auto encode_frame(
    const Message & message,
    std::uint64_t session_id,
    std::span<const std::byte> extensions,
    std::span<std::byte> data
) -> common::Result<std::size_t>
{
    auto result = make_header(message, session_id, extensions);
    if (!result) [[unlikely]] {
        return std::unexpected(std::move(result.error()));
    }
    const auto & header = *result;
    const auto payload_size = header.payload_length;
    const auto size = wire::packet_size(header);
    if (data.size() < size) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::BufferOverflow, "Insufficient space for handshake frame."
        });
    }

    // Stage the variable fields so input extensions may overlap the output buffer.
    std::array<std::byte, wire::MAX_HANDSHAKE_SIZE> body;
    io::SpanByteWriter buffer(body);
    if (auto status = buffer.write_bytes(extensions); !status) {
        return std::unexpected(std::move(status.error()));
    }
    auto payload = std::span(body).subspan(extensions.size(), payload_size);
    if (auto status = encode_message(message, payload); !status) {
        return std::unexpected(std::move(status.error()));
    }

    // Reserve the trailer until the header, extensions and payload have their final bytes.
    constexpr std::array<std::byte, wire::CHECKSUM_LENGTH> placeholder {};
    const wire::PacketView packet {
        .header = header,
        .extensions = buffer.written(),
        .payload = payload,
        .trailer = placeholder,
    };
    auto frame = data.first(size);
    if (auto status = wire::encode_packet(packet, frame); !status) {
        return std::unexpected(std::move(status.error()));
    }

    const auto crc = checksum::crc32c(frame.first(size - wire::CHECKSUM_LENGTH));
    io::SpanByteWriter trailer(frame.last(wire::CHECKSUM_LENGTH));
    io::BigEndianBinaryWriter writer(trailer);
    if (auto status = writer.write_u32(crc); !status) {
        return std::unexpected(std::move(status.error()));
    }
    return size;
}

auto decode_frame(std::span<const std::byte> data) -> common::Result<FrameView>
{
    auto packet = wire::decode_packet(data);
    if (!packet) [[unlikely]] {
        return std::unexpected(std::move(packet.error()));
    }
    if (packet->header.type != wire::PacketType::Handshake) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPacketType, "Expected a handshake frame."
        });
    }

    io::BufferByteReader trailer(packet->trailer);
    io::BigEndianBinaryReader reader(trailer);
    auto crc = reader.read_u32();
    if (!crc) [[unlikely]] {
        return std::unexpected(std::move(crc.error()));
    }
    if (*crc != checksum::crc32c(data.first(data.size() - wire::CHECKSUM_LENGTH))) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidChecksum, "Handshake CRC-32C mismatch."
        });
    }

    auto message = decode_message(packet->payload);
    if (!message) [[unlikely]] {
        return std::unexpected(std::move(message.error()));
    }
    if (auto status = validate_frame(packet->header, *message); !status) {
        return std::unexpected(std::move(status.error()));
    }
    return FrameView {
        .header = packet->header,
        .message = std::move(*message),
        .bytes = data,
    };
}

} // namespace evorlink::protocol::handshake
