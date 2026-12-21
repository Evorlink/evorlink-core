add_executable(evorlink-client-app main.cpp)

target_link_libraries(evorlink-client-app PRIVATE
    CLI11::CLI11
    asio::asio
    evorlink::common
    evorlink::config
    evorlink::logging
    evorlink::client
)

set_target_properties(evorlink-client-app PROPERTIES
    OUTPUT_NAME evorlink-client
)
