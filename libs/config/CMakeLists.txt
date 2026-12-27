find_package(tomlplusplus CONFIG REQUIRED)

add_library(evorlink-config STATIC)

target_sources(evorlink-config
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/config/config.hpp
            include/evorlink/config/config_error.hpp
    PRIVATE
        src/config.cpp
        src/identity.cpp
        src/tunnel.cpp
)

target_link_libraries(evorlink-config
    PUBLIC
        evorlink::common
        evorlink::crypto
        evorlink::tunnel
    PRIVATE
        tomlplusplus::tomlplusplus
)

set_target_properties(evorlink-config PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::config ALIAS evorlink-config)
