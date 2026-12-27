add_library(evorlink-runtime STATIC)

target_sources(evorlink-runtime
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES include/evorlink/runtime/data_plane.hpp
    PRIVATE
        src/data_plane.cpp
)

target_link_libraries(evorlink-runtime
    PUBLIC
        asio::asio
        evorlink::common
        evorlink::session
        evorlink::transport
        evorlink::tunnel
    PRIVATE
        evorlink::logging
)

set_target_properties(evorlink-runtime PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::runtime ALIAS evorlink-runtime)
