add_library(evorlink-transport STATIC)

target_sources(evorlink-transport
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/transport/udp_socket.hpp
            include/evorlink/transport/transport_error.hpp
    PRIVATE
        src/udp_socket.cpp
)

target_link_libraries(evorlink-transport
    PUBLIC
        asio::asio
        evorlink::common
)

set_target_properties(evorlink-transport PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::transport ALIAS evorlink-transport)
