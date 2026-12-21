add_executable(evorlink-server main.cpp)

target_link_libraries(evorlink-server PRIVATE
    CLI11::CLI11
    evorlink::config
    evorlink::logging
)
