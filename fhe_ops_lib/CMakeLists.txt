set(FHE_OPS_LIB_SRCS
    multiparty/collective_keygen.cpp
    multiparty/mpbfv/bfv.cpp
    multiparty/mpckks/ckks.cpp
    multiparty/common.cpp
    schemes/base/types.cpp
    schemes/bfv/bfv.cpp
    schemes/ckks/ckks.cpp
    schemes/ckks/bootstrapping.cpp
    utils.cpp
    schemes/ckks/precision.cpp
    bridge.c
)

add_library(fhe_ops_lib_obj OBJECT ${FHE_OPS_LIB_SRCS})
target_include_directories(fhe_ops_lib_obj PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/lattigo/go_sdk/
    ${CMAKE_SOURCE_DIR}/abi/
)
target_compile_definitions(fhe_ops_lib_obj PRIVATE CMAKE_CURRENT_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")

# The sources include the cgo-generated liblattigo_sanitized.h, so the objects must
# wait for the Go export header to be regenerated (same edge as abi_obj).
if(TARGET go_libs)
    add_dependencies(fhe_ops_lib_obj go_libs)
endif()

target_link_libraries(fhe_ops_lib_obj PRIVATE mpcomm)

add_library(fhe_ops_lib SHARED $<TARGET_OBJECTS:fhe_ops_lib_obj>)
target_link_libraries(fhe_ops_lib PUBLIC mpcomm)
target_include_directories(fhe_ops_lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/lattigo/go_sdk/
    ${CMAKE_SOURCE_DIR}/abi/
)

if(WIN32)
    # Link against static archive — Go runtime is embedded into fhe_ops_lib.dll.
    # c-shared (.dll) is not built on Windows because bridge_func is unresolved
    # during Go's link phase (it's defined in bridge.c on the C++ side).
    target_link_libraries(fhe_ops_lib PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/lattigo/go_sdk/liblattigo.a ws2_32 winmm
        PRIVATE bcrypt)
    set_target_properties(fhe_ops_lib PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
else()
    target_link_libraries(fhe_ops_lib PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/lattigo/go_sdk/liblattigo.so dl m)
    set_target_properties(fhe_ops_lib PROPERTIES
        INSTALL_RPATH "$ORIGIN"
        BUILD_WITH_INSTALL_RPATH OFF
        INSTALL_RPATH_USE_LINK_PATH FALSE
    )
endif()

if(LATTISENSE_BUILD_TESTS)
    add_subdirectory(unittests)
endif()
