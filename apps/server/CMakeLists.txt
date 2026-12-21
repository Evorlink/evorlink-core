add_executable(evorlink-server-app main.cpp)

target_link_libraries(evorlink-server-app PRIVATE
    CLI11::CLI11
    asio::asio
    evorlink::common
    evorlink::config
    evorlink::logging
    evorlink::server
)

set_target_properties(evorlink-server-app PROPERTIES
    OUTPUT_NAME evorlink-server
)
