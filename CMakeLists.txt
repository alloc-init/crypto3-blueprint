cmake_minimum_required(VERSION 3.22 FATAL_ERROR)

if(NOT COMMAND cm_workspace)
    list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake/modules/share/modules/cmake")
    include(CMConfig)
endif()

include(CMTest)
include(CMSetupVersion)

cm_workspace(crypto3)
cm_project(blueprint WORKSPACE_NAME ${CMAKE_WORKSPACE_NAME} LANGUAGES C CXX)

cm_setup_version(VERSION 0.1.0 PREFIX ${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME})

find_package(Boost REQUIRED COMPONENTS
        container random filesystem log log_setup program_options thread unit_test_framework timer)

if(NOT TARGET crypto3::algebra)
    add_subdirectory(crypto3)
endif()

add_library(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME} INTERFACE)
add_library(${CMAKE_WORKSPACE_NAME}::${CURRENT_PROJECT_NAME} ALIAS ${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME})

set_target_properties(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME} PROPERTIES
        EXPORT_NAME ${CURRENT_PROJECT_NAME})

target_include_directories(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME} INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/include>)

target_link_libraries(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME} INTERFACE
        Boost::container
        Boost::log_setup
        Boost::log
        crypto3::algebra
        crypto3::zk
        crypto3::random
        crypto3::hash
)
set(ethereum_l1_test_support test/zkevm_bbf/ethereum_l1_storage_vm)
add_executable(blueprint_ethereum_l1_block EXCLUDE_FROM_ALL ${ethereum_l1_test_support}/ethereum_l1_block.cpp)
target_compile_features(blueprint_ethereum_l1_block PRIVATE cxx_std_23)
target_link_libraries(blueprint_ethereum_l1_block PRIVATE crypto3::blueprint marshalling::crypto3_zk
        marshalling::crypto3_containers marshalling::crypto3_math)
add_executable(blueprint_ethereum_l1_execution_path EXCLUDE_FROM_ALL ${ethereum_l1_test_support}/backend.cpp)
target_compile_features(blueprint_ethereum_l1_execution_path PRIVATE cxx_std_23)
target_link_libraries(blueprint_ethereum_l1_execution_path PRIVATE crypto3::blueprint marshalling::crypto3_zk
        marshalling::crypto3_containers marshalling::crypto3_math)
add_executable(blueprint_ethereum_l1_reusable_execution EXCLUDE_FROM_ALL ${ethereum_l1_test_support}/reusable_cpu.cpp)
target_compile_features(blueprint_ethereum_l1_reusable_execution PRIVATE cxx_std_23)
target_link_libraries(blueprint_ethereum_l1_reusable_execution PRIVATE crypto3::blueprint marshalling::crypto3_zk
        marshalling::crypto3_containers marshalling::crypto3_math)
add_executable(blueprint_ethereum_l1_native_keccak EXCLUDE_FROM_ALL ${ethereum_l1_test_support}/ethereum_l1_native_keccak.cpp)
target_compile_features(blueprint_ethereum_l1_native_keccak PRIVATE cxx_std_23)
target_link_libraries(blueprint_ethereum_l1_native_keccak PRIVATE crypto3::blueprint marshalling::crypto3_zk
        marshalling::crypto3_containers marshalling::crypto3_math)

add_tests(test)

if(BUILD_EXAMPLES)
    add_subdirectory(example)
endif()

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
