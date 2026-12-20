add_library(evorlink-common INTERFACE)

target_sources(evorlink-common INTERFACE
    FILE_SET HEADERS
    BASE_DIRS include
    FILES
        include/evorlink/common/error.hpp
        include/evorlink/common/result.hpp
)

set_target_properties(evorlink-common PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::common ALIAS evorlink-common)
