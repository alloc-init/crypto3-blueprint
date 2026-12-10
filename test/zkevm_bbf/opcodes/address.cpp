#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_address

#include <algorithm>
#include <array>
#include <cstddef>
#include <iterator>
#include <tuple>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/address.hpp>

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;
using namespace nil::crypto3;

BOOST_AUTO_TEST_CASE(address_matches_the_current_call_context) {
    using field_type = algebra::fields::babybear;
    using value_type = field_type::value_type;
    using variable = zk::snark::plonk_variable<value_type>;
    using state_type = zkevm_small_field::state_vars<field_type, GenerationStage::CONSTRAINTS>;

    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::ADDRESS);
    program.push_opcode(zkevm_opcode::STOP);
    opcode_tester_block_loader loader(program);
    const auto expected_address = std::get<0>(loader.load_transaction(0)).to;
    zkevm_basic_input_generator trace((abstract_block_loader *) &loader);
    BOOST_REQUIRE(trace.get_execution_status());

    const auto states = trace.zkevm_states();
    const auto step = std::find_if(states.begin(), states.end(), [](const auto &state) {
        return state.opcode() == opcode_to_number(zkevm_opcode::ADDRESS);
    });
    BOOST_REQUIRE(step != states.end());
    BOOST_REQUIRE(std::next(step) != states.end());
    BOOST_CHECK_EQUAL(step->call_context_address(), expected_address);
    BOOST_CHECK((expected_address >> 144) != 0);
    BOOST_CHECK((expected_address >> 160) == 0);

    const auto rw_operations = trace.short_rw_operations();
    const auto address_field = std::size_t(call_context_field::call_context_address);
    const auto header = std::find_if(rw_operations.begin(), rw_operations.end(), [&](const auto &row) {
        return row.op == rw_operation_type::call_context && row.id == step->call_id() &&
               row.address == address_field && row.rw_counter == step->call_id() + address_field && !row.is_write;
    });
    const auto stack = std::find_if(rw_operations.begin(), rw_operations.end(), [&](const auto &row) {
        return row.op == rw_operation_type::stack && row.id == step->call_id() &&
               row.address == step->stack_size() && row.rw_counter == step->rw_counter() && row.is_write;
    });
    BOOST_REQUIRE(header != rw_operations.end());
    BOOST_REQUIRE(stack != rw_operations.end());
    BOOST_CHECK_EQUAL(header->value, expected_address);
    BOOST_CHECK_EQUAL(stack->value, expected_address);

    const auto lookup_row = [](const short_rw_operation &row) {
        std::vector<value_type> result = {std::size_t(row.op), row.id, row.address, row.rw_counter, row.is_write};
        for (auto limb : w_to_16(row.value)) {
            result.emplace_back(limb);
        }
        return result;
    };

    const std::vector<std::size_t> opcode_columns = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14};
    zk::snark::plonk_assignment_table<field_type> assignment(opcode_columns.size() + 8, 0, 0, 0);
    context<field_type, GenerationStage::ASSIGNMENT> assignment_context(assignment, 3);
    auto opcode_assignment = assignment_context.subcontext(opcode_columns, 1, 1);
    zkevm_small_field::zkevm_address_operation<field_type> opcode;
    opcode.fill_context(opcode_assignment, *step);

    auto write_state = [&](std::size_t row, const zkevm_state &state) {
        const std::array<value_type, 8> values = {
            state.call_id(), 1, state.pc(), state.opcode(), state.gas(), state.stack_size(),
            (state.memory_size() + 31) / 32, state.rw_counter()
        };
        std::array<state_type::TYPE, 8> cells;
        for (std::size_t i = 0; i < values.size(); ++i) {
            const auto column = opcode_columns.size() + i;
            assignment.witness(column, row) = values[i];
            cells[i] = variable(column, row, false, variable::column_type::witness);
        }
        return state_type{cells[0], cells[1], cells[2], cells[3], cells[4], cells[5], cells[6], cells[7]};
    };
    const std::vector<state_type> constraint_states = {{}, write_state(1, *step), write_state(2, *std::next(step))};
    context<field_type, GenerationStage::CONSTRAINTS> constraint_context(assignment.get_description(), 3);
    auto opcode_constraints = constraint_context.subcontext(opcode_columns, 1, 1);
    opcode.fill_context(opcode_constraints, zkevm_small_field::zkevm_state_vars<field_type>(constraint_states, 1));

    const auto gates_hold = [&]() {
        const auto constraints = opcode_constraints.get_constraints();
        for (const auto &[rows, expressions] : constraints) {
            for (auto row : rows) {
                for (const auto &[expression, name] : expressions) {
                    if (!expression.evaluate(row, assignment).is_zero()) {
                        return false;
                    }
                }
            }
        }
        return !constraints.empty();
    };
    const auto lookup_matches = [&](const std::vector<value_type> &expected) {
        for (const auto &[rows, entries] : opcode_constraints.get_lookup_constraints()) {
            for (const auto &[table, columns] : entries) {
                if (table != "zkevm_rw_256") {
                    continue;
                }
                for (auto row : rows) {
                    std::vector<value_type> values;
                    for (const auto &column : columns) {
                        values.push_back(column.evaluate(row, assignment));
                    }
                    if (values == expected) {
                        return true;
                    }
                }
            }
        }
        return false;
    };

    BOOST_CHECK(gates_hold());
    BOOST_CHECK(lookup_matches(lookup_row(*header)));
    BOOST_CHECK(lookup_matches(lookup_row(*stack)));

    auto wide_stack = *stack;
    wide_stack.value |= zkevm_word_type(1) << 160;
    BOOST_CHECK(!lookup_matches(lookup_row(wide_stack)));

    // Alter the most significant address limb and the stack write while keeping the header fixed.
    assignment.witness(0, 1) += 1;
    auto forged_stack = *stack;
    forged_stack.value += zkevm_word_type(1) << 144;
    BOOST_CHECK(gates_hold());
    BOOST_CHECK(lookup_matches(lookup_row(forged_stack)));
    BOOST_CHECK(!lookup_matches(lookup_row(*header)));
}
