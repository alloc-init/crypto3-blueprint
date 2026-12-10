#pragma once

#include <array>
#include <cstddef>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_base_cost_stack_push : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

    public:
        zkevm_base_cost_stack_push(context_type &context, const opcode_input_type<FieldType, stage> &state,
                                   const std::array<TYPE, 16> &value, std::size_t preceding_rw = 0)
            : generic_component<FieldType, stage>(context, false) {
            constexpr std::size_t gas_cost = 2;
            constexpr std::size_t limb_base = 1 << 16;
            constexpr std::size_t max_gas_high = (MAX_ZKEVM_GAS_BOUND - 1) / limb_base;
            constexpr std::size_t max_stack_index = 1023;
            static_assert(FieldType::modulus > MAX_ZKEVM_GAS_BOUND + gas_cost);

            TYPE gas_low, gas_high, gas_high_remaining, stack_index, stack_remaining;
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                const auto gas = state.gas();
                if (gas < gas_cost || gas >= MAX_ZKEVM_GAS_BOUND) {
                    throw std::out_of_range("Stack push requires at least two gas within the zkEVM gas bound");
                }
                const auto stack_size = state.stack_size();
                if (stack_size > max_stack_index) {
                    throw std::out_of_range("Stack push requires an available stack slot");
                }

                const auto remaining_gas = gas - gas_cost;
                gas_low = remaining_gas % limb_base;
                gas_high = remaining_gas / limb_base;
                gas_high_remaining = max_gas_high - remaining_gas / limb_base;
                stack_index = stack_size;
                stack_remaining = max_stack_index - stack_size;
            }

            // Callers place these cells in globally range-checked opcode columns.
            allocate(gas_low, 0, 0);
            allocate(gas_high, 1, 0);
            allocate(gas_high_remaining, 2, 0);
            allocate(stack_index, 3, 0);
            allocate(stack_remaining, 4, 0);

            constrain(gas_high + gas_high_remaining - max_gas_high);
            constrain(stack_index + stack_remaining - max_stack_index);

            if constexpr (stage == GenerationStage::CONSTRAINTS) {
                constrain(state.gas_next() - gas_low - gas_high * limb_base);
                constrain(state.gas(0) - state.gas_next() - gas_cost);
                constrain(state.pc_next() - state.pc(0) - 1);
                constrain(state.stack_size(0) - stack_index);
                constrain(state.stack_size_next() - stack_index - 1);
                constrain(state.memory_size_next() - state.memory_size(0));
                constrain(state.rw_counter_next() - state.rw_counter(0) - preceding_rw - 1);
                constrain(state.call_id_next() - state.call_id(0));
                constrain(state.bytecode_id_next() - state.bytecode_id(0));

                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(
                           state.call_id(0), stack_index, state.rw_counter(0) + preceding_rw, TYPE(1), value
                       ), "zkevm_rw_256");
            }
        }
    };
}
