#define BOOST_TEST_MODULE blueprint_zkevm_bbf_keccak

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/bytecode_with_keccak.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/keccak.hpp>

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;

using field_type = nil::crypto3::algebra::fields::babybear;
template<typename FieldType, GenerationStage stage>
using standalone_keccak = zkevm_small_field::zkevm_keccak<FieldType, stage>;
using keccak = standalone_keccak<field_type, GenerationStage::ASSIGNMENT>;
using builder_type = circuit_builder<field_type, standalone_keccak, std::size_t>;

BOOST_AUTO_TEST_CASE(keccak_256_handles_an_empty_message_and_a_full_rate_block) {
    builder_type builder(3);
    keccak::input_type input;
    input.rlc_challenge = 7;
    input.private_input.new_buffer(std::vector<std::uint8_t>{});

    std::vector<std::uint8_t> message(136);
    for (std::size_t i = 0; i < message.size(); ++i) {
        message[i] = static_cast<std::uint8_t>(i);
    }
    input.private_input.new_buffer(message);

    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

    input.private_input.input.back().second ^= 1;
    auto [incorrect_assignment, incorrect_component, incorrect_description] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(incorrect_assignment, {.thread_pool_size = 2}));
}

BOOST_AUTO_TEST_CASE(keccak_256_pads_the_last_byte_of_the_rate_block) {
    builder_type builder(1);
    keccak::input_type input;
    input.rlc_challenge = 11;
    input.private_input.new_buffer(std::vector<std::uint8_t>(135, 0x7d));
    auto [assignment, component, description] = builder.assign(input);
    BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

    input.private_input.new_buffer(std::vector<std::uint8_t>{});
    BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(bytecode_and_keccak_check_the_same_bytes) {
    using bytecode = zkevm_small_field::bytecode_with_keccak<field_type, GenerationStage::ASSIGNMENT>;
    circuit_builder<field_type, zkevm_small_field::bytecode_with_keccak,
                    std::size_t, std::size_t, std::size_t> builder(32, 2, 3);
    bytecode::input_type input;
    input.rlc_challenge = 0;
    input.bytecodes.new_buffer(std::vector<std::uint8_t>{});
    input.bytecodes.new_buffer(std::vector<std::uint8_t>{0x60, 0x42, 0x00});
    input.keccak_buffers = input.bytecodes;

    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

    // Both message rows and the neutral row are in the published table. The
    // sponge reuses these columns on later rows, outside its lookup selector.
    const auto &summary = builder.get_circuit().get_reserved_dynamic_tables()
                              .at("keccak_bytecode_hashes")->lookup_table;
    constexpr std::size_t padding_row = 2;
    for (std::size_t row = 0; row <= padding_row; ++row) {
        BOOST_CHECK(assignment.selector(summary.tag_index, row) == 1);
    }
    BOOST_CHECK(assignment.selector(summary.tag_index, padding_row + 1) == 0);
    const auto &columns = summary.lookup_options.at(0);
    const auto empty_digest = w_to_16(nil::blueprint::bbf::zkevm_keccak_hash({}));
    BOOST_REQUIRE_EQUAL(columns.size(), 3 + empty_digest.size());
    for (std::size_t i = 0; i < empty_digest.size(); ++i) {
        BOOST_CHECK(assignment.witness(columns[3 + i].index, padding_row) == empty_digest[i]);
    }

    input.bytecodes.input.back().first[1] = 0x43;
    auto [incorrect_assignment, incorrect_component, incorrect_description] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(incorrect_assignment, {.thread_pool_size = 2}));
}
