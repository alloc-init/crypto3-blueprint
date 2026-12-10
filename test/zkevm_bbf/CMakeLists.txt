set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")

include(zkevm_bbf_tests_list.cmake)

include(CMTest)

cm_test_link_libraries(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME}
        crypto3::blueprint
        crypto3::algebra
        crypto3::zk
        crypto3::random
        crypto3::hash
        marshalling::crypto3_multiprecision
        marshalling::crypto3_algebra
        marshalling::crypto3_zk
        marshalling::core
        Boost::unit_test_framework)

foreach(TEST_FILE ${ZKEVM_BBF_TESTS_FILES})
    define_custom_blueprint_test(${TEST_FILE} "blueprint")
endforeach()
target_link_libraries(blueprint_zkevm_bbf_ethereum_l1_block_test
        marshalling::crypto3_containers marshalling::crypto3_math)
add_dependencies(blueprint_zkevm_bbf_ethereum_l1_block_test blueprint_ethereum_l1_block)
# Verify a new proof in a fresh process, and the published proof against the same
# independently fixed mainnet identities. The fresh verifier reconstructs its setup.
set(ethereum_transfer_fixture "${CMAKE_CURRENT_SOURCE_DIR}/data/ethereum_l1_transfer")
set(ethereum_mainnet_args "${ethereum_transfer_fixture}/mainnet.json"
    f0e97e1cf7a7d7935d24be7746918ce2751ea81f7cd93c939ed482ece5f5091b
    2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3)
set(ethereum_fresh_proof "${CMAKE_CURRENT_BINARY_DIR}/ethereum_l1_mainnet.proof")
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_cli_prove
    COMMAND blueprint_ethereum_l1_block prove ${ethereum_mainnet_args} "${ethereum_fresh_proof}")
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_cli_verify
    COMMAND blueprint_ethereum_l1_block verify ${ethereum_mainnet_args} "${ethereum_fresh_proof}")
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_delivered_proof
    COMMAND blueprint_ethereum_l1_block verify ${ethereum_mainnet_args} "${ethereum_transfer_fixture}/mainnet.proof")
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_cli_prove PROPERTIES FIXTURES_SETUP ethereum_l1_proof)
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_cli_verify PROPERTIES FIXTURES_REQUIRED ethereum_l1_proof)
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_cli_prove blueprint_zkevm_bbf_ethereum_l1_cli_verify
    blueprint_zkevm_bbf_ethereum_l1_delivered_proof PROPERTIES LABELS crypto3-blueprint)

set(ethereum_storage_fixture "${CMAKE_CURRENT_SOURCE_DIR}/data/ethereum_l1_storage")
set(ethereum_storage_args "${ethereum_storage_fixture}/mainnet.json"
    d6a87cc498b4e664d4405e402ea8fc47f08dca643c9a1a7203281688728255d3
    293ef33062b33d4cee85734059c883d35e1c06e2a05de63720bbf967fb987edf)
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_call_settlement
    COMMAND blueprint_ethereum_l1_block verify-call-settlement ${ethereum_storage_args} "${ethereum_storage_fixture}/settlement.proof")
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_call_settlement PROPERTIES LABELS crypto3-blueprint)

find_package(Python3 3.9 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_dependencies(blueprint_zkevm_bbf_ethereum_l1_block_test
        blueprint_ethereum_l1_reusable_execution blueprint_ethereum_l1_native_keccak blueprint_ethereum_l1_execution_path)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_reusable_blocks
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_reusable_block.py"
                --bin-dir "$<TARGET_FILE_DIR:blueprint_ethereum_l1_reusable_execution>" --jobs 3)
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_reusable_blocks PROPERTIES
        LABELS crypto3-blueprint PROCESSORS 3 SKIP_RETURN_CODE 77)
endif()

# Exercise the generated accessors of the pinned node wire schema when its
# protobuf compiler/runtime are available. The witness adapter is header-only.
find_package(Protobuf QUIET MODULE)
if(Protobuf_FOUND AND Protobuf_PROTOC_EXECUTABLE)
    protobuf_generate_cpp(NIL_MPT_PROTO_SRCS NIL_MPT_PROTO_HEADERS
        "${CMAKE_CURRENT_SOURCE_DIR}/data/nil_mpt_trace/traces.proto")
    define_custom_blueprint_test("${BLUEPRINT_TEST_ROOT}/zkevm_bbf/nil_mpt_trace" "blueprint")
    target_sources(blueprint_zkevm_bbf_nil_mpt_trace_test PRIVATE ${NIL_MPT_PROTO_SRCS} ${NIL_MPT_PROTO_HEADERS})
    target_include_directories(blueprint_zkevm_bbf_nil_mpt_trace_test PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(blueprint_zkevm_bbf_nil_mpt_trace_test protobuf::libprotobuf)
endif()
