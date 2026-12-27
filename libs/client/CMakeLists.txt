add_library(evorlink-client STATIC)

target_sources(evorlink-client
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/client/client.hpp
            include/evorlink/client/client_error.hpp
    PRIVATE
        src/client.cpp
)

target_link_libraries(evorlink-client
    PUBLIC
        asio::asio
        evorlink::common
        evorlink::config
        evorlink::transport
    PRIVATE
        evorlink::logging
        evorlink::runtime
)

set_target_properties(evorlink-client PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::client ALIAS evorlink-client)
