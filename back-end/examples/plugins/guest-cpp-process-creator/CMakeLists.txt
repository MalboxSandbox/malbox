cmake_minimum_required(VERSION 3.20)
project(guest-cpp-process-creator LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(MalboxPluginSDK REQUIRED)
# The plugin reaps the sample process on a background thread.
find_package(Threads REQUIRED)

malbox_generate_runtime_config(
    MANIFEST ${CMAKE_CURRENT_SOURCE_DIR}/plugin.toml
    OUTPUT   ${CMAKE_CURRENT_BINARY_DIR}/generated/malbox_runtime_config.hpp
)

add_executable(guest-cpp-process-creator
    src/main.cpp
    ${MALBOX_GENERATED_HEADERS}
)
target_include_directories(guest-cpp-process-creator PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_link_libraries(guest-cpp-process-creator PRIVATE MalboxPluginSDK::MalboxPluginSDK Threads::Threads)
