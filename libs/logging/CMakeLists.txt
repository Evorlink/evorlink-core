find_package(spdlog CONFIG REQUIRED)

add_library(evorlink-logging STATIC)

target_sources(evorlink-logging
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/logging/logging.hpp
            include/evorlink/logging/logging_error.hpp
    PRIVATE
        src/logging.cpp
)

target_link_libraries(evorlink-logging
    PUBLIC
        evorlink::common
    PRIVATE
        spdlog::spdlog
)

set_target_properties(evorlink-logging PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::logging ALIAS evorlink-logging)
