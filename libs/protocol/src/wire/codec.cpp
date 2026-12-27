// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/protocol/wire/codec.hpp>

#include <bitset>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <span>
#include <utility>

#include <evorlink/common/result.hpp>
#include <evorlink/io/binary_io.hpp>
#include <evorlink/io/buffer_byte_reader.hpp>
#include <evorlink/io/io_error.hpp>
#include <evorlink/io/span_byte_writer.hpp>
#include <evorlink/protocol/protocol_error.hpp>
#include <evorlink/protocol/wire/extension.hpp>
#include <evorlink/protocol/wire/header.hpp>
#include <evorlink/protocol/wire/packet.hpp>

namespace evorlink::protocol::wire
{

namespace
{

auto validate_header(const FixedHeader & header) -> common::Status
{
    if (header.magic != MAGIC) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidMagic,
            "Invalid magic number."
        });
    }

    if (header.version != VERSION) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::UnsupportedVersion,
            "Unsupported version."
        });
    }

    if (!is_valid_type(header.type)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPacketType,
            "Invalid packet type."
        });
    }

    if (header.flags != 0) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidFlags,
            "Invalid flags."
        });
    }

    if (header.header_length < FIXED_HEADER_LENGTH) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidHeaderLength,
            "Invalid header length."
        });
    }

    return {};
}

auto validate_extensions(std::span<const std::byte> extensions) -> common::Status
{
    std::bitset<128> seen;
    while (!extensions.empty()) {
        auto decode_extension_result = decode_extension(extensions);
        if (!decode_extension_result) [[unlikely]] {
            return std::unexpected(std::move(decode_extension_result.error()));
        }

        const auto id = decode_extension_result->id();
        if (seen[id]) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::InvalidExtension, "Duplicate extension identifier."
            });
        }
        seen.set(id);

        // v1 has no assigned extensions. Preserve unknown optional TLVs verbatim.
        if (decode_extension_result->is_mandatory()) [[unlikely]] {
            return std::unexpected(common::Error {
                ProtocolErrorCode::UnsupportedExtension, "Unknown mandatory extension."
            });
        }
        extensions = extensions.subspan(decode_extension_result->size());
    }

    return {};
}

auto validate_packet(const PacketView & packet) -> common::Status
{
    const auto & header = packet.header;
    if (packet.extensions.size() != header.header_length - FIXED_HEADER_LENGTH) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidHeaderLength, "Extension size does not match header length."
        });
    }

    if (packet.payload.size() != header.payload_length) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPayloadLength, "Payload size does not match payload length."
        });
    }

    if (packet.trailer.size() != trailer_length(header.type)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidTrailerLength, "Trailer size does not match packet type."
        });
    }

    const bool handshake = header.type == PacketType::Handshake;
    if (packet_size(header) > (handshake ? MAX_HANDSHAKE_SIZE : MAX_FRAME_SIZE)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPacketLength, "Packet exceeds the protocol size limit."
        });
    }

    if (header.type != PacketType::Data && packet.payload.empty()) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPayloadLength, "Missing handshake or control subtype."
        });
    }

    if (!handshake && header.session_id == 0) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidSessionId, "Session packets require a nonzero session ID."
        });
    }

    if (handshake != (header.sequence_number == 0)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidSequenceNumber, "Invalid sequence number for packet type."
        });
    }

    return validate_extensions(packet.extensions);
}

auto write_header(const FixedHeader & header, io::BigEndianBinaryWriter & writer) -> common::Status
{
    auto write_magic_status = writer.write_u16(header.magic);
    if (!write_magic_status) [[unlikely]] {
        return write_magic_status;
    }

    auto write_version_status = writer.write_u8(header.version);
    if (!write_version_status) [[unlikely]] {
        return write_version_status;
    }

    auto write_type_status = writer.write_u8(static_cast<std::uint8_t>(header.type));
    if (!write_type_status) [[unlikely]] {
        return write_type_status;
    }

    auto write_flags_status = writer.write_u8(header.flags);
    if (!write_flags_status) [[unlikely]] {
        return write_flags_status;
    }

    auto write_header_length_status = writer.write_u8(header.header_length);
    if (!write_header_length_status) [[unlikely]] {
        return write_header_length_status;
    }

    auto write_payload_length_status = writer.write_u16(header.payload_length);
    if (!write_payload_length_status) [[unlikely]] {
        return write_payload_length_status;
    }

    auto write_session_id_status = writer.write_u64(header.session_id);
    if (!write_session_id_status) [[unlikely]] {
        return write_session_id_status;
    }

    auto write_sequence_number_status = writer.write_u64(header.sequence_number);
    if (!write_sequence_number_status) [[unlikely]] {
        return write_sequence_number_status;
    }

    return {};
}

} // namespace

auto encode_header(const FixedHeader & header, std::span<std::byte> data) -> common::Status
{
    auto validate_header_status = validate_header(header);
    if (!validate_header_status) [[unlikely]] {
        return validate_header_status;
    }

    if (data.size() < FIXED_HEADER_LENGTH) [[unlikely]] {
        return std::unexpected(common::Error {
            io::IoErrorCode::BufferOverflow, "Insufficient space for fixed header."
        });
    }

    io::SpanByteWriter buffer(data);
    io::BigEndianBinaryWriter writer(buffer);

    return write_header(header, writer);
}

auto encode_header(
    const FixedHeader & header,
    std::span<const std::byte> extensions,
    std::span<std::byte> data
) -> common::Status
{
    if (header.header_length < FIXED_HEADER_LENGTH || extensions.size() != header.header_length - FIXED_HEADER_LENGTH) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidHeaderLength, "Invalid space for packet header and extensions."
        });
    }

    if (data.size() < header.header_length) [[unlikely]] {
        return std::unexpected(common::Error {
            io::IoErrorCode::BufferOverflow, "Insufficient space for header and extensions."
        });
    }

    if (auto status = validate_header(header); !status) {
        return status;
    }

    if (auto status = validate_extensions(extensions); !status) {
        return status;
    }

    if (!extensions.empty()) {
        std::memmove(data.data() + FIXED_HEADER_LENGTH, extensions.data(), extensions.size());
    }

    io::SpanByteWriter buffer(data);
    io::BigEndianBinaryWriter writer(buffer);

    return write_header(header, writer);
}

auto decode_header(std::span<const std::byte> data) -> common::Result<FixedHeader>
{
    io::BufferByteReader buffer(data);
    io::BigEndianBinaryReader reader(buffer);

    auto read_magic_result = reader.read_u16();
    if (!read_magic_result) [[unlikely]] {
        return std::unexpected(std::move(read_magic_result.error()));
    }

    auto read_version_result = reader.read_u8();
    if (!read_version_result) [[unlikely]] {
        return std::unexpected(std::move(read_version_result.error()));
    }

    auto read_type_result = reader.read_u8();
    if (!read_type_result) [[unlikely]] {
        return std::unexpected(std::move(read_type_result.error()));
    }

    auto read_flags_result = reader.read_u8();
    if (!read_flags_result) [[unlikely]] {
        return std::unexpected(std::move(read_flags_result.error()));
    }

    auto read_header_length_result = reader.read_u8();
    if (!read_header_length_result) [[unlikely]] {
        return std::unexpected(std::move(read_header_length_result.error()));
    }

    auto read_payload_length_result = reader.read_u16();
    if (!read_payload_length_result) [[unlikely]] {
        return std::unexpected(std::move(read_payload_length_result.error()));
    }

    auto read_session_id_result = reader.read_u64();
    if (!read_session_id_result) [[unlikely]] {
        return std::unexpected(std::move(read_session_id_result.error()));
    }

    auto read_sequence_number_result = reader.read_u64();
    if (!read_sequence_number_result) [[unlikely]] {
        return std::unexpected(std::move(read_sequence_number_result.error()));
    }

    FixedHeader header {
        .magic = *read_magic_result,
        .version = *read_version_result,
        .type = static_cast<PacketType>(*read_type_result),
        .flags = *read_flags_result,
        .header_length = *read_header_length_result,
        .payload_length = *read_payload_length_result,
        .session_id = *read_session_id_result,
        .sequence_number = *read_sequence_number_result,
    };

    auto validate_header_status = validate_header(header);
    if (!validate_header_status) [[unlikely]] {
        return std::unexpected(std::move(validate_header_status.error()));
    }

    return header;
}

auto encode_extension(const ExtensionView & extension, std::span<std::byte> data) -> common::Status
{
    const auto length = extension.value.size();
    if (length > std::numeric_limits<std::uint8_t>::max()) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidExtension, "Extension value exceeds the one-byte length limit."
        });
    }

    if (data.size() < extension.size()) [[unlikely]] {
        return std::unexpected(common::Error {
            io::IoErrorCode::BufferOverflow, "Insufficient space for extension."
        });
    }

    // Copy first so the TLV header can be prepended to a value already in data.
    if (length != 0) {
        std::memmove(data.data() + EXTENSION_HEADER_LENGTH, extension.value.data(), length);
    }

    data[0] = static_cast<std::byte>(extension.type);
    data[1] = static_cast<std::byte>(length);

    return {};
}

auto decode_extension(std::span<const std::byte> data) -> common::Result<ExtensionView>
{
    if (data.size() < EXTENSION_HEADER_LENGTH) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidExtension, "Truncated extension header."
        });
    }

    const auto length = std::to_integer<std::size_t>(data[1]);
    if (length > data.size() - EXTENSION_HEADER_LENGTH) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidExtension, "Truncated extension value."
        });
    }

    return ExtensionView {
        .type = std::to_integer<std::uint8_t>(data[0]),
        .value = data.subspan(EXTENSION_HEADER_LENGTH, length),
    };
}

auto encode_packet(const PacketView & packet, std::span<std::byte> data) -> common::Status
{
    auto validate_header_status = validate_header(packet.header);
    if (!validate_header_status) [[unlikely]] {
        return validate_header_status;
    }

    auto validate_packet_status = validate_packet(packet);
    if (!validate_packet_status) [[unlikely]] {
        return validate_packet_status;
    }

    if (data.size() < packet_size(packet.header)) [[unlikely]] {
        return std::unexpected(common::Error {
            io::IoErrorCode::BufferOverflow, "Insufficient space for packet."
        });
    }

    io::SpanByteWriter buffer(data);
    io::BigEndianBinaryWriter writer(buffer);

    auto write_header_status = write_header(packet.header, writer);
    if (!write_header_status) [[unlikely]] {
        return write_header_status;
    }

    auto write_extensions_status = writer.write_bytes(packet.extensions);
    if (!write_extensions_status) [[unlikely]] {
        return write_extensions_status;
    }

    auto write_payload_status = writer.write_bytes(packet.payload);
    if (!write_payload_status) [[unlikely]] {
        return write_payload_status;
    }

    auto write_trailer_status = writer.write_bytes(packet.trailer);
    if (!write_trailer_status) [[unlikely]] {
        return write_trailer_status;
    }

    return {};
}

auto decode_packet(std::span<const std::byte> data) -> common::Result<PacketView>
{
    auto decode_header_result = decode_header(data);
    if (!decode_header_result) [[unlikely]] {
        return std::unexpected(std::move(decode_header_result.error()));
    }
    if (data.size() != packet_size(*decode_header_result)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidPacketLength, "Datagram size does not match packet length."
        });
    }

    PacketView packet {
        .header = *decode_header_result,
        .extensions = data.subspan(
            FIXED_HEADER_LENGTH, decode_header_result->header_length - FIXED_HEADER_LENGTH
        ),
        .payload = data.subspan(
            decode_header_result->header_length, decode_header_result->payload_length
        ),
        .trailer = data.last(trailer_length(decode_header_result->type)),
    };

    auto validate_packet_status = validate_packet(packet);
    if (!validate_packet_status) [[unlikely]] {
        return std::unexpected(std::move(validate_packet_status.error()));
    }

    return packet;
}

} // namespace evorlink::protocol::wire
