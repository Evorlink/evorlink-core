add_library(evorlink-server STATIC)

target_sources(evorlink-server
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/server/server.hpp
            include/evorlink/server/server_error.hpp
    PRIVATE
        src/server.cpp
)

target_link_libraries(evorlink-server
    PUBLIC
        asio::asio
        evorlink::common
        evorlink::config
        evorlink::transport
    PRIVATE
        evorlink::logging
        evorlink::runtime
)

set_target_properties(evorlink-server PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::server ALIAS evorlink-server)
