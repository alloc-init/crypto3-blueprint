#pragma once

#include <array>
#include <cstddef>

#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/keccak.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_expansion.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/return_data.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_keccak_bbf : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;
        using base::allocate;
        using base::constrain;
        using base::lookup;

    public:
        using typename base::TYPE;

        zkevm_keccak_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state)
            : base(context, false) {
            using Range = bounded_memory_range<FieldType, stage, MAX_ZKEVM_MEMORY_SIZE>;
            using RW = rw_256_table<FieldType, stage>;
            using RuntimeKeccak = zkevm_keccak<FieldType, stage, false, true>;

            typename Range::input_type input{};
            std::array<TYPE, 16> digest{};
            TYPE current_words{}, stack_after_pop{};
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                const auto offset_limbs = w_to_16(state.stack_top());
                const auto length_limbs = w_to_16(state.stack_top(1));
                const auto digest_limbs = w_to_16(state.keccak_result());
                for (std::size_t i = 0; i < digest.size(); ++i) {
                    input.stack_offset[i] = offset_limbs[i];
                    input.stack_length[i] = length_limbs[i];
                    digest[i] = digest_limbs[i];
                }
                current_words = (state.memory_size() + 31) / 32;
                stack_after_pop = state.stack_size() - 2;
            }
            for (std::size_t i = 0; i < digest.size(); ++i) {
                allocate(input.stack_offset[i], i, 0);
                allocate(input.stack_length[i], i, 1);
                allocate(digest[i], 16 + i, 0);
            }
            allocate(current_words, 32, 0);
            allocate(stack_after_pop, 33, 0);
            lookup(stack_after_pop, "chunk_16_bits/full");
            lookup(TYPE(1022) - stack_after_pop, "chunk_16_bits/full");

            auto range_context = context.subcontext({16, 17, 18, 19, 20, 21, 22}, 1, 1);
            const Range memory_range(range_context, input);
            auto expansion_context = context.subcontext({
                23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
                39, 40, 41, 42, 43, 44, 45, 46, 49, 50, 51, 52, 53, 54, 55
            }, 1, 1);
            const memory_expansion<FieldType, stage> expansion(
                expansion_context, current_words, memory_range.memory_offset + memory_range.length, memory_range.length);
            TYPE gas_cost = 30 + 6 * expansion.length_words + expansion.cost;
            allocate(gas_cost, 56, 1);

            if constexpr (stage == GenerationStage::CONSTRAINTS) {
                const TYPE call_id = state.call_id(1);
                const TYPE rw_counter = state.rw_counter(1);
                lookup(RW::stack_16_bit_lookup(call_id, stack_after_pop + 1, rw_counter, TYPE(0), input.stack_offset),
                       "zkevm_rw_256");
                lookup(RW::stack_16_bit_lookup(call_id, stack_after_pop, rw_counter + 1, TYPE(0), input.stack_length),
                       "zkevm_rw_256");
                lookup(RW::stack_16_bit_lookup(call_id, stack_after_pop, rw_counter + 2 + memory_range.length,
                                              TYPE(1), digest), "zkevm_rw_256");
                lookup(RuntimeKeccak::memory_hash_lookup(memory_range.has_data, call_id, memory_range.memory_offset,
                                                        rw_counter + 2, memory_range.length, digest),
                       "zkevm_keccak_memory");
                const auto empty_digest = w_to_16(zkevm_keccak_hash({}));
                for (std::size_t i = 0; i < digest.size(); ++i) {
                    constrain((1 - memory_range.has_data) * (digest[i] - empty_digest[i]));
                }

                constrain(state.memory_size(1) - current_words);
                constrain(state.stack_size(1) - stack_after_pop - 2);
                constrain(state.pc_next() - state.pc(1) - 1);
                constrain(state.stack_size_next() - stack_after_pop - 1);
                constrain(state.memory_size_next() - expansion.next_words);
                constrain(state.rw_counter_next() - rw_counter - 3 - memory_range.length);
                constrain(state.gas(1) - state.gas_next() - gas_cost);
            }
        }

    };

    template<typename FieldType>
    class zkevm_keccak_operation : public opcode_abstract<FieldType> {
    public:
        std::size_t rows_amount() override { return 2; }

        void fill_context(context<FieldType, GenerationStage::ASSIGNMENT> &context,
                          const opcode_input_type<FieldType, GenerationStage::ASSIGNMENT> &state) override {
            zkevm_keccak_bbf<FieldType, GenerationStage::ASSIGNMENT> component(context, state);
        }

        void fill_context(context<FieldType, GenerationStage::CONSTRAINTS> &context,
                          const opcode_input_type<FieldType, GenerationStage::CONSTRAINTS> &state) override {
            zkevm_keccak_bbf<FieldType, GenerationStage::CONSTRAINTS> component(context, state);
        }
    };
}
