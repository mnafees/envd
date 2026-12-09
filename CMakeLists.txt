cmake_minimum_required(VERSION 3.25)
project(envd CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
add_compile_options(-Wall -Wextra -Wpedantic -Werror)

# Fuzzing needs clang: cmake -DCMAKE_CXX_COMPILER=clang++ -DENVD_FUZZ=ON
option(ENVD_FUZZ "Build the libFuzzer target (clang only)" OFF)
if(ENVD_FUZZ)  # must precede the targets so envd_core is instrumented too
  add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -g)
  add_link_options(-fsanitize=address,undefined)
endif()

# Use the system nlohmann/json if there is one; otherwise (cross builds) fetch the pinned release.
find_package(nlohmann_json QUIET)
if(NOT nlohmann_json_FOUND)
  include(FetchContent)
  FetchContent_Declare(nlohmann_json SYSTEM
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    URL_HASH SHA256=d6c65aca6b1ed68e7a182f4757257b107ae403032760ed6ef121c9d55e81757d)
  FetchContent_MakeAvailable(nlohmann_json)
endif()

add_library(envd_core src/wire.cpp src/arena.cpp src/control.cpp)
target_include_directories(envd_core PUBLIC src)
target_link_libraries(envd_core PUBLIC nlohmann_json::nlohmann_json)

add_executable(envd src/main.cpp)
target_link_libraries(envd PRIVATE envd_core)

enable_testing()
add_executable(envd_test tests/test.cpp)
target_link_libraries(envd_test PRIVATE envd_core)
add_test(NAME unit COMMAND envd_test)

if(ENVD_FUZZ)
  add_executable(wire_fuzz tests/wire_fuzz.cpp)
  target_link_libraries(wire_fuzz PRIVATE envd_core)
  target_link_options(wire_fuzz PRIVATE -fsanitize=fuzzer)
endif()
