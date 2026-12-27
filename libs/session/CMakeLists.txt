add_library(evorlink-session STATIC)

target_sources(evorlink-session
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/session/client_handshake.hpp
            include/evorlink/session/server_handshake.hpp
            include/evorlink/session/session.hpp
    PRIVATE
        src/client_handshake.cpp
        src/server_handshake.cpp
        src/session.cpp
)

target_link_libraries(evorlink-session
    PUBLIC
        asio::asio
        evorlink::protocol
)

set_target_properties(evorlink-session PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::session ALIAS evorlink-session)
