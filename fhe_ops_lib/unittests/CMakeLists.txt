add_executable(test_bfv_ops test_bfv.cpp test_utils.cpp)
target_include_directories(test_bfv_ops PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${CMAKE_SOURCE_DIR}/unittests
)
target_link_libraries(test_bfv_ops PRIVATE fhe_ops_lib)

add_executable(test_ckks_ops test_ckks.cpp test_utils.cpp)
target_include_directories(test_ckks_ops PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${CMAKE_SOURCE_DIR}/unittests
)
target_link_libraries(test_ckks_ops PRIVATE fhe_ops_lib)

add_executable(test_mp_bfv_ops test_mp_bfv.cpp test_utils.cpp)
target_include_directories(test_mp_bfv_ops PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${CMAKE_SOURCE_DIR}/unittests
)
target_link_libraries(test_mp_bfv_ops PRIVATE fhe_ops_lib Threads::Threads)

add_executable(test_mp_ckks_ops test_mp_ckks.cpp test_utils.cpp)
target_include_directories(test_mp_ckks_ops PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${CMAKE_SOURCE_DIR}/unittests
)
target_link_libraries(test_mp_ckks_ops PRIVATE fhe_ops_lib Threads::Threads)
