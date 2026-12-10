#pragma once

#include <array>
#include <cstddef>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_gas_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

    public:
        zkevm_gas_bbf(context_type &context, const opcode_input_type<FieldType, stage> &current_state)
            : generic_component<FieldType, stage>(context, false) {
            constexpr std::size_t gas_cost = 2;
            constexpr std::size_t limb_base = 1 << 16;
            constexpr std::size_t max_gas_high = (MAX_ZKEVM_GAS_BOUND - 1) / limb_base;
            constexpr std::size_t max_stack_index = 1023;
            static_assert(FieldType::modulus > MAX_ZKEVM_GAS_BOUND + gas_cost);

            TYPE gas_low, gas_high, gas_high_remaining, stack_index, stack_remaining;
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                const auto gas = current_state.gas();
                if (gas < gas_cost || gas >= MAX_ZKEVM_GAS_BOUND) {
                    throw std::out_of_range("GAS requires at least two gas within the zkEVM gas bound");
                }
                const auto stack_size = current_state.stack_size();
                if (stack_size > max_stack_index) {
                    throw std::out_of_range("GAS requires an available stack slot");
                }

                const auto remaining_gas = gas - gas_cost;
                gas_low = remaining_gas % limb_base;
                gas_high = remaining_gas / limb_base;
                gas_high_remaining = max_gas_high - remaining_gas / limb_base;
                stack_index = stack_size;
                stack_remaining = max_stack_index - stack_size;
            }

            // The zkEVM range-checks these columns as 16-bit integers.
            allocate(gas_low, 0, 0);
            allocate(gas_high, 1, 0);
            allocate(gas_high_remaining, 2, 0);
            allocate(stack_index, 3, 0);
            allocate(stack_remaining, 4, 0);

            constrain(gas_high + gas_high_remaining - max_gas_high);
            constrain(stack_index + stack_remaining - max_stack_index);

            if constexpr (stage == GenerationStage::CONSTRAINTS) {
                constrain(current_state.gas_next() - gas_low - gas_high * limb_base);
                constrain(current_state.gas(0) - current_state.gas_next() - gas_cost);
                constrain(current_state.pc_next() - current_state.pc(0) - 1);
                constrain(current_state.stack_size(0) - stack_index);
                constrain(current_state.stack_size_next() - stack_index - 1);
                constrain(current_state.memory_size_next() - current_state.memory_size(0));
                constrain(current_state.rw_counter_next() - current_state.rw_counter(0) - 1);
                constrain(current_state.call_id_next() - current_state.call_id(0));
                constrain(current_state.bytecode_id_next() - current_state.bytecode_id(0));

                std::array<TYPE, 16> value{};
                value[14] = gas_high;
                value[15] = gas_low;
                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(
                           current_state.call_id(0),
                           stack_index,
                           current_state.rw_counter(0),
                           TYPE(1),
                           value
                       ), "zkevm_rw_256");
            }
        }
    };

    template<typename FieldType>
    class zkevm_gas_operation : public opcode_abstract<FieldType> {
    public:
        std::size_t rows_amount() override {
            return 1;
        }

        void fill_context(
            typename generic_component<FieldType, GenerationStage::ASSIGNMENT>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::ASSIGNMENT> &current_state
        ) override {
            zkevm_gas_bbf<FieldType, GenerationStage::ASSIGNMENT> opcode(context, current_state);
        }

        void fill_context(
            typename generic_component<FieldType, GenerationStage::CONSTRAINTS>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::CONSTRAINTS> &current_state
        ) override {
            zkevm_gas_bbf<FieldType, GenerationStage::CONSTRAINTS> opcode(context, current_state);
        }
    };
}
