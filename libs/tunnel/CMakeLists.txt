add_library(evorlink-tunnel STATIC)

target_sources(evorlink-tunnel
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/tunnel/ip_packet.hpp
            include/evorlink/tunnel/ip_prefix.hpp
            include/evorlink/tunnel/peer_table.hpp
            include/evorlink/tunnel/tunnel_error.hpp
            include/evorlink/tunnel/tunnel_options.hpp
    PRIVATE
        src/ip_packet.cpp
        src/ip_prefix.cpp
        src/peer_table.cpp
)

if(TARGET evorlink::platform)
    target_sources(evorlink-tunnel
        PUBLIC
            FILE_SET HEADERS
            FILES include/evorlink/tunnel/tunnel.hpp
        PRIVATE
            src/tunnel.cpp
    )
    target_link_libraries(evorlink-tunnel PUBLIC evorlink::platform)
endif()

target_link_libraries(evorlink-tunnel
    PUBLIC
        asio::asio
        evorlink::common
        evorlink::crypto
)

set_target_properties(evorlink-tunnel PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::tunnel ALIAS evorlink-tunnel)
