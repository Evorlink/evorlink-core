add_executable(evorlink-client main.cpp)

target_link_libraries(evorlink-client PRIVATE
    CLI11::CLI11
    evorlink::config
    evorlink::logging
)
