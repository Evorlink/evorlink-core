add_library(evorlink-io STATIC)

target_sources(evorlink-io
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/io/binary_io.hpp
            include/evorlink/io/byte_reader.hpp
            include/evorlink/io/byte_writer.hpp
            include/evorlink/io/buffer_byte_reader.hpp
            include/evorlink/io/buffer_byte_writer.hpp
            include/evorlink/io/io_error.hpp
            include/evorlink/io/span_byte_writer.hpp
    PRIVATE
        src/binary_io.cpp
        src/buffer_byte_reader.cpp
        src/buffer_byte_writer.cpp
        src/byte_reader.cpp
        src/span_byte_writer.cpp
)

target_link_libraries(evorlink-io
    PUBLIC
        evorlink::common
)

set_target_properties(evorlink-io PROPERTIES
    VERIFY_INTERFACE_HEADER_SETS ON
)

add_library(evorlink::io ALIAS evorlink-io)
