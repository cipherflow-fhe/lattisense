cmake_minimum_required(VERSION 3.26.4)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(mpcomm LANGUAGES C CXX)
    include(CTest)
endif()

find_program(GO_EXECUTABLE go REQUIRED)

set(MPCOMM_GO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/rpc-go")
set(MPCOMM_GO_LIBRARY "${CMAKE_CURRENT_BINARY_DIR}/libmpcomm_go${CMAKE_SHARED_LIBRARY_SUFFIX}")
set(MPCOMM_GO_HEADER "${CMAKE_CURRENT_BINARY_DIR}/libmpcomm_go.h")
file(GLOB MPCOMM_GO_SOURCES CONFIGURE_DEPENDS "${MPCOMM_GO_DIR}/src/*.go" "${MPCOMM_GO_DIR}/bridge/*.go")
list(FILTER MPCOMM_GO_SOURCES EXCLUDE REGEX "_test\\.go$")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Keep the CGo runtime symbols private when another Go library is loaded.
    set(MPCOMM_GO_EXPORTS "${CMAKE_CURRENT_BINARY_DIR}/mpcomm_go.map")
    file(GENERATE OUTPUT "${MPCOMM_GO_EXPORTS}" CONTENT "{ global: MpComm*; local: *; };\n")
    set(MPCOMM_GO_LINK_FLAGS "-ldflags=-extldflags '-Wl,--version-script=${MPCOMM_GO_EXPORTS}'")
endif()
add_custom_command(
    OUTPUT "${MPCOMM_GO_LIBRARY}" "${MPCOMM_GO_HEADER}"
    COMMAND ${CMAKE_COMMAND} -E env GOWORK=off CGO_ENABLED=1 "CC=${CMAKE_C_COMPILER}"
        ${GO_EXECUTABLE} build -mod=readonly -buildmode=c-shared ${MPCOMM_GO_LINK_FLAGS}
        -o "${MPCOMM_GO_LIBRARY}" ./bridge
    DEPENDS ${MPCOMM_GO_SOURCES} "${MPCOMM_GO_DIR}/go.mod" "${MPCOMM_GO_DIR}/go.sum" ${MPCOMM_GO_EXPORTS}
    WORKING_DIRECTORY "${MPCOMM_GO_DIR}"
    COMMENT "Building mpcomm Go runtime library and C ABI header"
    VERBATIM)
add_custom_target(mpcomm_go_build DEPENDS "${MPCOMM_GO_LIBRARY}" "${MPCOMM_GO_HEADER}")
add_library(mpcomm_go SHARED IMPORTED GLOBAL)
set_target_properties(mpcomm_go PROPERTIES
    IMPORTED_LOCATION "${MPCOMM_GO_LIBRARY}"
    IMPORTED_NO_SONAME TRUE)
add_dependencies(mpcomm_go mpcomm_go_build)

add_library(mpcomm SHARED mpcomm.cpp)
target_compile_features(mpcomm PUBLIC cxx_std_17)
target_include_directories(mpcomm PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
                                  PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(mpcomm PRIVATE mpcomm_go)
set_target_properties(mpcomm PROPERTIES INSTALL_RPATH "$ORIGIN" WINDOWS_EXPORT_ALL_SYMBOLS ON)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR AND BUILD_TESTING)
    find_package(Threads REQUIRED)
    add_executable(test_mpcomm tests/test_mpcomm.cpp)
    target_link_libraries(test_mpcomm PRIVATE mpcomm Threads::Threads)
    add_test(NAME mpcomm_exchange COMMAND test_mpcomm)
    set_tests_properties(mpcomm_exchange PROPERTIES TIMEOUT 30)
endif()
