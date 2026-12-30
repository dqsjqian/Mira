# An independent project which uses the published packages, not this source tree.
#   python -m forgerecipes.publish verify mira --packages dist --project tests/package
# Without PACKAGE_LOCK it uses the unpacked directories in CMAKE_PREFIX_PATH.
cmake_minimum_required(VERSION 3.21)
project(MiraPackageConsumer LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(PACKAGE_LOCK)
    execute_process(COMMAND "${ForgeDeps_PYTHON_EXECUTABLE}" -m forgedeps cmake-dir
        OUTPUT_VARIABLE _forgedeps OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
    include("${_forgedeps}/ForgeDeps.cmake")
    forgedeps_environment(FILE "${PACKAGE_LOCK}" CONFIGURATION Release ONLY mira
        PROJECT_CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/dependency_config.py")
endif()
find_package(Mira CONFIG REQUIRED COMPONENTS client_tls client_http2 client_http3 ws mqtt dnssec)

add_executable(package_consumer main.cpp)
target_link_libraries(package_consumer PRIVATE
    Mira::client_tls Mira::client_http2 Mira::client_http3 Mira::ws Mira::mqtt Mira::dnssec)

enable_testing()
file(WRITE "${CMAKE_BINARY_DIR}/no-anchors.pem" "")
add_test(NAME components COMMAND package_consumer)
add_test(NAME default_trust COMMAND package_consumer github.com)
# Without anchors the same host must be rejected, or the first result proves nothing.
add_test(NAME no_trust COMMAND package_consumer --expect-untrusted github.com)
set_tests_properties(no_trust PROPERTIES
    ENVIRONMENT "SSL_CERT_FILE=${CMAKE_BINARY_DIR}/no-anchors.pem;SSL_CERT_DIR=${CMAKE_BINARY_DIR}")
set_tests_properties(components default_trust no_trust PROPERTIES TIMEOUT 60)
