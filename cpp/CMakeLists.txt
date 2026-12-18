cmake_minimum_required(VERSION 3.20)
project(ctwarden LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

find_package(OpenSSL 3 REQUIRED)
find_package(CURL REQUIRED)
find_package(nlohmann_json 3 REQUIRED)
find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
# libunbound's pkg-config file requires libevent's, which is often not
# installed even though the shared library needs nothing extra to link.
find_path(UNBOUND_INCLUDE_DIR unbound.h REQUIRED)
find_library(UNBOUND_LIBRARY NAMES unbound REQUIRED)
pkg_check_modules(IDN2 REQUIRED IMPORTED_TARGET libidn2)
pkg_check_modules(PSL REQUIRED IMPORTED_TARGET libpsl)

add_library(ctwarden
  src/util.cpp
  src/http.cpp
  src/loglist.cpp
  src/log_reader.cpp
  src/merkle.cpp
  src/x509.cpp
  src/names.cpp
  src/watch.cpp
  src/lookalike.cpp
  src/dns.cpp
  src/caa.cpp
  src/dname.cpp
  src/monitor.cpp
  src/recording.cpp
)
target_include_directories(ctwarden PUBLIC include PRIVATE src ${UNBOUND_INCLUDE_DIR})
target_compile_options(ctwarden PRIVATE -Wall -Wextra)
# Where confusables.txt and public_suffix_list.dat are (CTWARDEN_DATA_DIR
# in the environment overrides it at run time).
target_compile_definitions(ctwarden PRIVATE CTWARDEN_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_link_libraries(ctwarden PUBLIC
  OpenSSL::SSL
  OpenSSL::Crypto
  CURL::libcurl
  nlohmann_json::nlohmann_json
  Threads::Threads
  ${UNBOUND_LIBRARY}
  PkgConfig::IDN2
  PkgConfig::PSL
)

add_executable(ctwarden-replay apps/ctwarden_replay.cpp)
target_link_libraries(ctwarden-replay PRIVATE ctwarden)
add_executable(ctwarden-monitor apps/ctwarden_monitor.cpp)
target_link_libraries(ctwarden-monitor PRIVATE ctwarden)

enable_testing()
find_package(GTest REQUIRED)
add_executable(ctwarden_tests
  tests/util_test.cpp
  tests/merkle_test.cpp
  tests/x509_test.cpp
  tests/names_test.cpp
  tests/watch_test.cpp
  tests/checks_test.cpp
  tests/log_reader_test.cpp
)
target_compile_definitions(ctwarden_tests PRIVATE CTWARDEN_TEST_DATA="${CMAKE_CURRENT_SOURCE_DIR}/../py/tests/data")
target_link_libraries(ctwarden_tests PRIVATE ctwarden GTest::gtest_main)
include(GoogleTest)
gtest_discover_tests(ctwarden_tests)
