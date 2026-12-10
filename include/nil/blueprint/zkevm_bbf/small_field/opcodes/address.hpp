#pragma once

#include <array>
#include <cstddef>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/base_cost_stack_push.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_address_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::lookup;

    public:
        zkevm_address_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state)
            : generic_component<FieldType, stage>(context, false) {
            // A 160-bit address occupies the last ten big-endian limbs of the word.
            constexpr std::size_t high_zero_limbs = 6;
            std::array<TYPE, 16> address_word{};
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                const auto address = state.call_context_address();
                if ((address >> 160) != 0) {
                    throw std::out_of_range("Call context address must fit in 160 bits");
                }
                const auto limbs = w_to_16(address);
                for (std::size_t i = high_zero_limbs; i < address_word.size(); ++i) {
                    address_word[i] = limbs[i];
                }
            }
            for (std::size_t i = high_zero_limbs; i < address_word.size(); ++i) {
                allocate(address_word[i], i - high_zero_limbs, 0);
            }

            if constexpr (stage == GenerationStage::CONSTRAINTS) {
                lookup(rw_256_table<FieldType, stage>::call_context_read_only_16_bit_lookup(
                           state.call_id(0), std::size_t(call_context_field::call_context_address), address_word
                       ), "zkevm_rw_256");
            }

            auto push_context = context.subcontext({10, 11, 12, 13, 14}, 0, 1);
            zkevm_base_cost_stack_push<FieldType, stage> push(push_context, state, address_word);
        }
    };

    template<typename FieldType>
    class zkevm_address_operation : public opcode_abstract<FieldType> {
    public:
        std::size_t rows_amount() override {
            return 1;
        }

        void fill_context(
            typename generic_component<FieldType, GenerationStage::ASSIGNMENT>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::ASSIGNMENT> &current_state
        ) override {
            zkevm_address_bbf<FieldType, GenerationStage::ASSIGNMENT> opcode(context, current_state);
        }

        void fill_context(
            typename generic_component<FieldType, GenerationStage::CONSTRAINTS>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::CONSTRAINTS> &current_state
        ) override {
            zkevm_address_bbf<FieldType, GenerationStage::CONSTRAINTS> opcode(context, current_state);
        }
    };
}
