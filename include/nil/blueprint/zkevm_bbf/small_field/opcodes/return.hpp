//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#pragma once

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/max_30.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_cost.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/return_data.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/word_size.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage, bool Reverted>
    class zkevm_return_bbf : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;
        using base::allocate;
        using base::constrain;
        using base::lookup;

        static constexpr std::size_t limb_base = 1u << 16;
        static constexpr std::size_t max_memory_words = MAX_ZKEVM_MEMORY_SIZE / 32;

    public:
        using typename base::TYPE;

        zkevm_return_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state,
                         const std::string &copy_table_name)
            : base(context, false) {
            using ReturnData = return_data<FieldType, stage, MAX_ZKEVM_MEMORY_SIZE>;
            using MemoryCost = memory_cost<FieldType, stage>;
            using RWTable = rw_256_table<FieldType, stage>;

            typename ReturnData::input_type data_input{};
            TYPE current_words, current_words_gap_low, current_words_gap_high, stack_after_pop;
            TYPE depth_from_root, depth_inverse, is_nested;
            TYPE rollback_count = 0;
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                const auto offset_limbs = w_to_16(state.stack_top());
                const auto length_limbs = w_to_16(state.stack_top(1));
                for (std::size_t i = 0; i < offset_limbs.size(); ++i) {
                    data_input.stack_offset[i] = offset_limbs[i];
                    data_input.stack_length[i] = length_limbs[i];
                }
                current_words = (state.memory_size() + 31) / 32;
                const TYPE current_words_gap = max_memory_words - current_words;
                current_words_gap_low = current_words_gap.to_integral() % limb_base;
                current_words_gap_high = current_words_gap.to_integral() / limb_base;
                stack_after_pop = TYPE(state.stack_size()) - 2;
                depth_from_root = TYPE(state.depth()) - 2;
                is_nested = !depth_from_root.is_zero();
                depth_inverse = depth_from_root.is_zero() ? TYPE(0) : depth_from_root.inversed();
            }
            for (std::size_t i = 0; i < data_input.stack_offset.size(); ++i) {
                allocate(data_input.stack_offset[i], i, 0);
                allocate(data_input.stack_length[i], i, 1);
            }
            allocate(current_words, 16, 0);
            allocate(current_words_gap_low, 17, 0);
            allocate(current_words_gap_high, 18, 0);
            allocate(stack_after_pop, 25, 0);
            allocate(depth_from_root, 26, 0);
            allocate(depth_inverse, 27, 0);
            allocate(is_nested, 28, 0);

            lookup(current_words_gap_low, "chunk_16_bits/full");
            lookup(current_words_gap_high, "chunk_16_bits/full");
            lookup(TYPE(max_memory_words / limb_base) - current_words_gap_high, "chunk_16_bits/full");
            constrain(current_words + current_words_gap_low + limb_base * current_words_gap_high - max_memory_words);
            lookup(stack_after_pop, "chunk_16_bits/full");
            lookup(TYPE(1022) - stack_after_pop, "chunk_16_bits/full");
            lookup(depth_from_root, "chunk_16_bits/full");
            constrain(depth_from_root * (1 - is_nested));
            constrain(depth_from_root * depth_inverse - is_nested);

            TYPE rw_before;
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                data_input.call_id = state.call_id();
                rw_before = state.rw_counter();
            } else {
                data_input.call_id = state.call_id(1);
                rw_before = state.rw_counter(1);
            }

            if constexpr (Reverted) {
                TYPE count_low, count_high, count_inverse, has_rollback, last_low, last_high;
                if constexpr (stage == GenerationStage::ASSIGNMENT) {
                    const auto count = state.modified_items_amount();
                    count_low = count % limb_base;
                    count_high = count / limb_base;
                    has_rollback = count != 0;
                    count_inverse = count == 0 ? TYPE(0) : TYPE(count).inversed();
                    const auto last = count == 0 ? 0 : state.rw_counter() + 1 + count;
                    last_low = last % limb_base;
                    last_high = last / limb_base;
                }
                allocate(count_low, 29, 0);
                allocate(count_high, 30, 0);
                allocate(count_inverse, 31, 0);
                allocate(has_rollback, 32, 0);
                allocate(last_low, 33, 0);
                allocate(last_high, 34, 0);
                for (const auto &limb : {count_low, count_high, last_low, last_high}) {
                    lookup(limb, "chunk_16_bits/full");
                }
                lookup(TYPE(0x3fff) - count_high, "chunk_16_bits/full");
                lookup(TYPE(0x3fff) - last_high, "chunk_16_bits/full");
                rollback_count = count_low + limb_base * count_high;
                constrain(rollback_count * count_inverse - has_rollback);
                constrain(rollback_count * (1 - has_rollback));
                constrain(last_low + limb_base * last_high - has_rollback * (rw_before + 1 + rollback_count));

                lookup(state_header_lookup(data_input.call_id, state_call_context_fields::modified_items,
                                           count_high, count_low), "zkevm_state_opcode");
                lookup(state_header_lookup(data_input.call_id, state_call_context_fields::end_call_rw_id,
                                           last_high, last_low), "zkevm_state_opcode");
            }

            data_input.memory_rw_counter = rw_before + 2 + rollback_count;
            auto data_context = context.subcontext({16, 17, 18, 19, 20, 21, 22}, 1, 1);
            const ReturnData data(data_context, data_input, copy_table_name);

            auto words_context = context.subcontext({23, 24, 25}, 1, 1);
            const word_size<FieldType, stage> required_words(words_context, data.memory_offset + data.length);
            range_check_chip_columns(words_context, 1, 2);
            TYPE required_words_low, required_words_high;
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                required_words_low = required_words.size.to_integral() % limb_base;
                required_words_high = required_words.size.to_integral() / limb_base;
            }
            allocate(required_words_low, 35, 0);
            allocate(required_words_high, 36, 0);
            lookup(required_words_low, "chunk_16_bits/full");
            lookup(required_words_high, "chunk_16_bits/full");
            lookup(TYPE(max_memory_words / limb_base) - required_words_high, "chunk_16_bits/full");
            constrain(required_words.size - required_words_low - limb_base * required_words_high);

            auto max_context = context.subcontext({26, 27, 28, 29, 30, 31}, 1, 1);
            const max_30<FieldType, stage> expanded_words(max_context, current_words, required_words.size);
            range_check_chip_columns(max_context, 0, 3);
            TYPE next_words = expanded_words.max;
            allocate(next_words, 32, 1);
            constrain(next_words - expanded_words.max);

            auto old_cost_context = context.subcontext({19, 20, 21, 22, 23, 24}, 0, 1);
            const MemoryCost old_cost(old_cost_context, current_words);
            range_check_chip_columns(old_cost_context, 0, MemoryCost::range_checked_witness_amount());

            auto new_cost_context = context.subcontext({33, 34, 35, 36, 37, 38}, 1, 1);
            const MemoryCost new_cost(new_cost_context, next_words);
            range_check_chip_columns(new_cost_context, 0, MemoryCost::range_checked_witness_amount());

            TYPE gas_left_low, gas_left_high;
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                const TYPE gas_left = TYPE(state.gas()) + old_cost.cost - new_cost.cost;
                gas_left_low = gas_left.to_integral() % limb_base;
                gas_left_high = gas_left.to_integral() / limb_base;
            }
            allocate(gas_left_low, 39, 1);
            allocate(gas_left_high, 40, 1);
            lookup(gas_left_low, "chunk_16_bits/full");
            lookup(gas_left_high, "chunk_16_bits/full");
            constexpr std::size_t max_gas_high = (MAX_ZKEVM_GAS_BOUND - 1) / limb_base;
            lookup(TYPE(max_gas_high) - gas_left_high, "chunk_16_bits/full");

            if constexpr (stage == GenerationStage::CONSTRAINTS) {
                const auto &call_id = data_input.call_id;
                lookup(RWTable::stack_16_bit_lookup(call_id, stack_after_pop + 1, rw_before,
                           TYPE(0), data_input.stack_offset), "zkevm_rw_256");
                lookup(RWTable::stack_16_bit_lookup(call_id, stack_after_pop, rw_before + 1,
                           TYPE(0), data_input.stack_length), "zkevm_rw_256");
                lookup(RWTable::call_context_read_only_one_chunk_lookup(
                           call_id, std::size_t(call_context_field::depth), depth_from_root + 2), "zkevm_rw_256");
                lookup(RWTable::call_context_read_only_one_chunk_lookup(
                           call_id, std::size_t(call_context_field::call_status), TYPE(!Reverted)), "zkevm_rw_256");
                lookup(RWTable::call_context_read_only_16_bit_lookup(
                           call_id, std::size_t(call_context_field::returndata_size), data_input.stack_length),
                       "zkevm_rw_256");
                lookup(state_header_lookup(call_id, state_call_context_fields::is_reverted,
                           TYPE(0), TYPE(Reverted)), "zkevm_state_opcode");

                const TYPE end_tx = opcode_to_number(zkevm_opcode::end_transaction);
                const TYPE end_call = opcode_to_number(zkevm_opcode::end_call);
                constrain(state.call_id(0) - call_id);
                constrain(state.memory_size(1) - current_words);
                constrain(state.stack_size(1) - stack_after_pop - 2);
                constrain(state.opcode_next() - end_tx - is_nested * (end_call - end_tx));
                constrain(state.call_id_next() - call_id);
                constrain(state.bytecode_id_next() - state.bytecode_id(1));
                constrain(state.gas_next() - gas_left_low - limb_base * gas_left_high);
                constrain(state.gas(1) - state.gas_next() - new_cost.cost + old_cost.cost);
                constrain(state.rw_counter_next() - data_input.memory_rw_counter - 2 * data.length);
                // END_CALL sees the callee before restoration. END_TRANSACTION resets these fields.
                constrain(state.pc_next() - is_nested * state.pc(1));
                constrain(state.stack_size_next() - is_nested * stack_after_pop);
                constrain(state.memory_size_next() - is_nested * next_words);
            }
        }

    private:
        void range_check_chip_columns(context_type &chip, std::size_t start, std::size_t count) {
            if constexpr (stage == GenerationStage::CONSTRAINTS) {
                using var = typename context_type::var;
                for (std::size_t i = start; i < start + count; ++i) {
                    const auto column = chip.get_col(i, column_type::witness);
                    lookup(TYPE(var(column, chip.get_row(0), false, var::column_type::witness)), "chunk_16_bits/full");
                }
            }
        }

        static std::vector<TYPE> state_header_lookup(
            const TYPE &call_id, state_call_context_fields field, const TYPE &high, const TYPE &low
        ) {
            std::vector<TYPE> row{
                TYPE(1), TYPE(std::size_t(rw_operation_type::state_call_context)), call_id
            };
            row.resize(row.size() + 9);
            row.emplace_back(std::size_t(field)); // address
            row.resize(row.size() + 17); // field type and storage key
            row.emplace_back(call_id + std::size_t(field));
            row.emplace_back(0); // is_write
            for (std::size_t i = 0; i < 3; ++i) { // value, previous value and initial value
                row.resize(row.size() + 14);
                row.push_back(high);
                row.push_back(low);
            }
            return row;
        }
    };

    template<typename FieldType, bool Reverted = false>
    class zkevm_return_operation : public opcode_abstract<FieldType> {
    public:
        explicit zkevm_return_operation(std::string copy_table_name = "zkevm_call_copy")
            : copy_table_name(std::move(copy_table_name)) {}

        void fill_context(
            typename generic_component<FieldType, GenerationStage::ASSIGNMENT>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::ASSIGNMENT> &state
        ) override {
            zkevm_return_bbf<FieldType, GenerationStage::ASSIGNMENT, Reverted> opcode(context, state, copy_table_name);
        }

        void fill_context(
            typename generic_component<FieldType, GenerationStage::CONSTRAINTS>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::CONSTRAINTS> &state
        ) override {
            zkevm_return_bbf<FieldType, GenerationStage::CONSTRAINTS, Reverted> opcode(context, state, copy_table_name);
        }

        std::size_t rows_amount() override {
            return 2;
        }

    private:
        std::string copy_table_name;
    };
}
