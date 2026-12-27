find_package(Crc32c CONFIG REQUIRED)

add_library(evorlink-protocol STATIC)

target_sources(evorlink-protocol
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/protocol/protocol_error.hpp
            include/evorlink/protocol/checksum/crc32c.hpp
            include/evorlink/protocol/control/codec.hpp
            include/evorlink/protocol/control/message.hpp
            include/evorlink/protocol/handshake/codec.hpp
            include/evorlink/protocol/handshake/cookie.hpp
            include/evorlink/protocol/handshake/keys.hpp
            include/evorlink/protocol/handshake/proof.hpp
            include/evorlink/protocol/handshake/transcript.hpp
            include/evorlink/protocol/handshake/frame.hpp
            include/evorlink/protocol/handshake/message.hpp
            include/evorlink/protocol/wire/codec.hpp
            include/evorlink/protocol/wire/extension.hpp
            include/evorlink/protocol/wire/header.hpp
            include/evorlink/protocol/wire/packet.hpp
    PRIVATE
        src/checksum/crc32c.cpp
        src/control/codec.cpp
        src/handshake/codec.cpp
        src/handshake/cookie.cpp
        src/handshake/keys.cpp
        src/handshake/proof.cpp
        src/handshake/transcript.cpp
        src/wire/codec.cpp
)

target_link_libraries(evorlink-protocol
    PUBLIC
        evorlink::common
        evorlink::crypto
    PRIVATE
        evorlink::io
        Crc32c::crc32c
)

set_target_properties(evorlink-protocol PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::protocol ALIAS evorlink-protocol)
