if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(platform_sources
        src/linux/netlink.cpp
        src/linux/network_interface.cpp
        src/linux/route_manager.cpp
        src/linux/tun_device.cpp
    )
else()
    # Portable protocol and configuration libraries do not require a TUN backend.
    return()
endif()

add_library(evorlink-platform STATIC)

target_sources(evorlink-platform
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/platform/network_interface.hpp
            include/evorlink/platform/netlink.hpp
            include/evorlink/platform/platform_error.hpp
            include/evorlink/platform/route.hpp
            include/evorlink/platform/route_manager.hpp
            include/evorlink/platform/tun_device.hpp
    PRIVATE
        ${platform_sources}
)

target_link_libraries(evorlink-platform
    PUBLIC
        asio::asio
        evorlink::common
)

set_target_properties(evorlink-platform PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::platform ALIAS evorlink-platform)
