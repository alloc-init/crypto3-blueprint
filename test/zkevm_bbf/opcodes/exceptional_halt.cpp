#define BOOST_TEST_MODULE blueprint_zkevm_bbf_opcodes_exceptional_halt

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/state.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>

namespace {
    using nil::blueprint::zkevm_word_type;
    using namespace nil::blueprint::bbf;
    using field_type = nil::crypto3::algebra::fields::babybear;
    using zkevm_circuit = zkevm_small_field::zkevm<field_type, GenerationStage::ASSIGNMENT>;

    struct child_program {
        std::vector<std::uint8_t> bytecode;
        std::size_t gas;
        zkevm_word_type slot_zero = 0;
    };

    class nested_call_loader : public abstract_block_loader {
        std::map<zkevm_word_type, zkevm_account> accounts;
        std::set<zkevm_word_type> existing;
        bool pending_block = true;
        std::size_t tx_gas = 500000;
        static constexpr std::size_t sender = 0x100;
        static constexpr std::size_t caller = 0x101;

        void add_account(std::size_t address, const std::vector<std::uint8_t> &bytecode) {
            auto &account = accounts[address];
            account.address = address;
            account.bytecode = bytecode;
            account.code_hash = zkevm_keccak_hash(bytecode);
            existing.insert(address);
        }

    public:
        explicit nested_call_loader(const std::vector<child_program> &children) {
            add_account(sender, {});
            accounts.at(sender).balance = 1u << 25;

            zkevm_opcode_tester parent;
            for (std::size_t i = 0; i < children.size(); ++i) {
                const std::size_t child = 0x200 + i;
                add_account(child, children[i].bytecode);
                if (children[i].slot_zero != 0) {
                    accounts.at(child).storage[0] = children[i].slot_zero;
                }
                for (std::size_t j = 0; j < 5; ++j) {
                    parent.push_opcode(zkevm_opcode::PUSH0);
                }
                parent.push_opcode(zkevm_opcode::PUSH2, child);
                parent.push_opcode(zkevm_opcode::PUSH2, children[i].gas);
                parent.push_opcode(zkevm_opcode::CALL);
            }
            parent.push_opcode(zkevm_opcode::STOP);
            add_account(caller, parent.get_bytecode());
        }

        nested_call_loader(const std::vector<std::uint8_t> &root_code, std::size_t gas)
            : nested_call_loader(std::vector<child_program>{}) {
            add_account(caller, root_code);
            tx_gas = gas;
        }

        zkevm_block load_block() override {
            pending_block = false;
            zkevm_block block{};
            block.number = 1;
            block.tx_amount = 1;
            return block;
        }

        auto load_transaction(std::size_t) -> std::tuple<
            zkevm_transaction, std::map<zkevm_word_type, zkevm_account>, std::set<zkevm_word_type>> override {
            zkevm_transaction tx{};
            tx.from = sender;
            tx.to = caller;
            tx.gas = tx_gas;
            return {tx, accounts, existing};
        }

        bool are_there_more_blocks() override { return pending_block; }

        auto compute_precompile(zkevm_word_type, std::vector<std::uint8_t>) ->
            std::tuple<zkevm_word_type, std::size_t, std::vector<std::uint8_t>> override {
            throw std::logic_error("Unexpected precompile in exceptional halt fixture");
        }
    };

    zkevm_circuit::input_type circuit_input(const zkevm_basic_input_generator &trace) {
        zkevm_circuit::input_type input{};
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = trace.short_rw_operations();
        input.copy_events = trace.copy_events();
        input.timeline = trace.timeline();
        input.zkevm_states = trace.zkevm_states();
        input.state_operations = trace.state_operations();
        return input;
    }
}

BOOST_AUTO_TEST_CASE(nested_exceptional_halts_bind_their_bytecode_and_outcome) {
    nested_call_loader loader({
        {{0x60, 0x2a, 0x00}, 2}, // PUSH1 is one gas short.
        {{0x60, 0x2a, 0xfe}, 20}, // INVALID after a successful PUSH1.
        {{0x5f, 0x01}, 10}, // ADD has only one stack item.
        {{0x60, 0x2a, 0x00}, 3}, // Exact gas for PUSH1 and STOP.
    });
    zkevm_basic_input_generator trace(&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    auto input = circuit_input(trace);

    const std::array expected_faults = {zkevm_opcode::error_gas, zkevm_opcode::INVALID, zkevm_opcode::error_stack};
    const std::array<std::size_t, 3> expected_pc = {0, 2, 1};
    const std::array<std::size_t, 3> expected_stack = {0, 1, 1};
    const std::array<std::size_t, 3> expected_gas = {2, 17, 8};
    std::size_t fault_count = 0;
    std::size_t child_count = 0;
    std::size_t gas_fault = input.zkevm_states.size();
    for (std::size_t i = 0; i < input.zkevm_states.size(); ++i) {
        const auto &step = input.zkevm_states[i];
        const auto opcode = opcode_from_number(step.opcode());
        if (opcode == zkevm_opcode::error_gas || opcode == zkevm_opcode::error_stack || opcode == zkevm_opcode::INVALID) {
            BOOST_REQUIRE_LT(fault_count, expected_faults.size());
            BOOST_CHECK_EQUAL(opcode, expected_faults[fault_count]);
            BOOST_CHECK_EQUAL(step.pc(), expected_pc[fault_count]);
            BOOST_CHECK_EQUAL(step.stack_size(), expected_stack[fault_count]);
            BOOST_CHECK_EQUAL(step.gas(), expected_gas[fault_count]);
            const auto &successor = input.zkevm_states.at(i + 1);
            BOOST_CHECK_EQUAL(successor.opcode(), opcode_to_number(zkevm_opcode::end_call));
            BOOST_CHECK_EQUAL(successor.call_id(), step.call_id());
            BOOST_CHECK_EQUAL(successor.pc(), step.pc());
            BOOST_CHECK_EQUAL(successor.stack_size(), step.stack_size());
            BOOST_CHECK_EQUAL(successor.memory_size(), step.memory_size());
            BOOST_CHECK_EQUAL(successor.gas(), 0);
            BOOST_CHECK_EQUAL(successor.rw_counter(), step.rw_counter());
            if (opcode == zkevm_opcode::error_gas) {
                gas_fault = i;
            }
            ++fault_count;
        }
        if (opcode == zkevm_opcode::end_call) {
            const auto status = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &rw) {
                return rw.op == rw_operation_type::call_context && rw.id == step.call_id() && !rw.is_write &&
                    rw.address == std::size_t(call_context_field::call_status);
            });
            BOOST_REQUIRE(status != input.rw_operations.end());
            const bool succeeds = child_count == expected_faults.size();
            BOOST_CHECK_EQUAL(status->value, zkevm_word_type(succeeds));
            ++child_count;
        }
    }
    BOOST_REQUIRE_EQUAL(fault_count, 3);
    BOOST_REQUIRE_EQUAL(child_count, 4);
    BOOST_REQUIRE_LT(gas_fault, input.zkevm_states.size());

    using size = std::size_t;
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size,
                    size, zkevm_small_field::call_frame_limits>
        builder(320, 32, 3, 2, 0, 128, 128, 0, 512, {.frames = 4});
    const auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment));

    const auto &honest = input.zkevm_states[gas_fault];
    zkevm_state wrong_byte(honest.call_id(), honest.bytecode_hash(), honest.pc(), honest.opcode(),
                         honest.stack_size(), honest.memory_size(), honest.gas(), honest.rw_counter());
    wrong_byte.load_size_t_field(zkevm_state_size_t_field::depth, honest.depth());
    wrong_byte.load_word_field(zkevm_state_word_field::additional_input, opcode_to_number(zkevm_opcode::PUSH2));
    input.zkevm_states[gas_fault] = std::move(wrong_byte);
    const auto [invalid_assignment, invalid_component, invalid_description] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(invalid_assignment));
}

BOOST_AUTO_TEST_CASE(root_exceptional_halts_end_the_transaction) {
    using size = std::size_t;
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size>
        builder(40, 4, 3, 2, 0, 16, 24, 0, 40);
    for (const auto &[code, gas, reason] : std::vector<std::tuple<std::vector<std::uint8_t>, size, zkevm_opcode>>{
        {{0x60, 0x2a}, 21002, zkevm_opcode::error_gas},
        {{0x5f, 0x01}, 21020, zkevm_opcode::error_stack},
        {{0x60, 0x2a, 0xfe}, 21020, zkevm_opcode::INVALID}
    }) {
        nested_call_loader loader(code, gas);
        zkevm_basic_input_generator trace(&loader);
        BOOST_REQUIRE(trace.get_execution_status());
        const auto input = circuit_input(trace);
        const auto fault = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [&](const auto &step) {
            return step.opcode() == opcode_to_number(reason);
        });
        BOOST_REQUIRE(fault != input.zkevm_states.end());
        BOOST_REQUIRE(std::next(fault) != input.zkevm_states.end());
        const auto &end = *std::next(fault);
        BOOST_REQUIRE_EQUAL(fault->depth(), 2u);
        BOOST_CHECK_EQUAL(end.opcode(), opcode_to_number(zkevm_opcode::end_transaction));
        BOOST_CHECK_EQUAL(end.call_id(), fault->call_id());
        BOOST_CHECK_EQUAL(end.rw_counter(), fault->rw_counter());
        BOOST_CHECK_EQUAL(end.gas(), 0u);
        BOOST_CHECK_EQUAL(end.stack_size(), 0u);
        BOOST_CHECK_EQUAL(end.pc(), 0u);
        auto [assignment, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    }
}

BOOST_AUTO_TEST_CASE(unsupported_exceptional_halts_fail_closed) {
    nested_call_loader dynamic_gas({{{0x60, 0x01, 0x60, 0x01, 0x0a}, 6}});
    zkevm_basic_input_generator exp_trace(&dynamic_gas);
    BOOST_CHECK(!exp_trace.get_execution_status());

    nested_call_loader modified_state({{{0x5f, 0x54, 0xfe}, 3000}});
    zkevm_basic_input_generator modified_trace(&modified_state);
    BOOST_CHECK(!modified_trace.get_execution_status());
}

BOOST_AUTO_TEST_CASE(state_transition_accepts_empty_and_nonempty_rollback) {
    nested_call_loader loader({
        {{0xfe}, 20},
        {{0x60, 0x01, 0x5f, 0x55, 0x5f, 0x5f, 0xfd}, 50000, 9},
    });
    zkevm_basic_input_generator trace(&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    using state_circuit = zkevm_small_field::state_transition<field_type, GenerationStage::ASSIGNMENT>;
    const state_circuit::input_type input{trace.state_operations(), trace.call_state_data()};
    BOOST_CHECK(std::any_of(input.state_trace.begin(), input.state_trace.end(), [](const auto &row) {
        return row.op == rw_operation_type::state && row.address == 0x201 && row.storage_key == 0 &&
               row.is_original && row.is_write && row.previous_value == 1 && row.value == 9;
    }));

    circuit_builder<field_type, zkevm_small_field::state_transition, std::size_t> builder(input.state_trace.size());
    const auto [assignment, component, description] = builder.assign(input);
    BOOST_CHECK(builder.is_satisfied(assignment));
}
