//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
// Copyright (c) 2025 Alexander Vasilyev <mizabrik@nil.foundation>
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

#include <array>
#include <cstddef>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/util.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_exp_bbf : public generic_component<FieldType, stage> {
        using component = generic_component<FieldType, stage>;
        using typename component::context_type;
        using typename component::TYPE;
        using component::allocate;
        using component::constrain;
        using component::lookup;
        using RW = rw_256_table<FieldType, stage>;

        static constexpr std::size_t limbs = 16;
        static constexpr std::size_t result_row = 2;
        static constexpr std::size_t byte_radix = 256;
        static constexpr std::size_t limb_radix = byte_radix * byte_radix;
        static constexpr std::size_t base_gas = 10;
        static constexpr std::size_t gas_per_exponent_byte = 50;
        static constexpr std::size_t max_gas_high = (MAX_ZKEVM_GAS_BOUND - 1) / limb_radix;
        static constexpr std::size_t max_stack_index = 1022;

    public:
        zkevm_exp_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state)
            : component(context, false) {
            std::array<TYPE, limbs> base{}, exponent{}, result{}, low{}, high{}, high_inv{}, limb_inv{};
            TYPE gas_low{}, gas_high{}, gas_high_slack{}, stack_index{}, stack_slack{};
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                if (state.stack_size() < 2 || state.stack_size() > max_stack_index + 2) {
                    throw std::invalid_argument("EXP requires two operands within the stack limit");
                }
                const auto gas_cost = base_gas + gas_per_exponent_byte * count_significant_bytes(state.stack_top(1));
                if (state.gas() < gas_cost || state.gas() >= MAX_ZKEVM_GAS_BOUND) {
                    throw std::invalid_argument("Successful EXP requires enough gas within the zkEVM gas bound");
                }
                const auto remaining_gas = state.gas() - gas_cost;
                gas_low = remaining_gas % limb_radix;
                gas_high = remaining_gas / limb_radix;
                gas_high_slack = max_gas_high - remaining_gas / limb_radix;
                stack_index = state.stack_size() - 2;
                stack_slack = max_stack_index - (state.stack_size() - 2);

                const auto a = zkevm_word_to_field_element<FieldType>(state.stack_top());
                const auto b = zkevm_word_to_field_element<FieldType>(state.stack_top(1));
                const auto r = zkevm_word_to_field_element<FieldType>(
                    exp_by_squaring(state.stack_top(), state.stack_top(1)));
                for (std::size_t i = 0; i < limbs; ++i) {
                    base[i] = a[i];
                    exponent[i] = b[i];
                    result[i] = r[i];
                    const auto limb = static_cast<std::size_t>(exponent[i].to_integral());
                    low[i] = limb % byte_radix;
                    high[i] = limb / byte_radix;
                    if (high[i] != 0) {
                        high_inv[i] = high[i].inversed();
                    }
                    if (exponent[i] != 0) {
                        limb_inv[i] = exponent[i].inversed();
                    }
                }
            }

            for (std::size_t i = 0; i < limbs; ++i) {
                allocate(base[i], i, 0);
                allocate(exponent[i], i, 1);
                allocate(result[i], i, result_row);
                allocate(low[i], limbs + i, 0);
                allocate(high[i], 2 * limbs + i, 0);
                allocate(high_inv[i], 3 * limbs + i, 0);
                allocate(limb_inv[i], limbs + i, 1);
                lookup(low[i], "byte_range_table/full");
                lookup(high[i], "byte_range_table/full");
                constrain(exponent[i] - low[i] - byte_radix * high[i]);
            }

            TYPE has_higher_limb = 0;
            TYPE length = 0;
            for (std::size_t i = limbs; i-- != 0;) {
                TYPE high_nonzero = high[i] * high_inv[i];
                allocate(high_nonzero, 3 * limbs + i, 1);
                constrain(high[i] * (1 - high_nonzero));
                const TYPE limb_nonzero = exponent[i] * limb_inv[i];
                constrain(exponent[i] * (1 - limb_nonzero));

                length += (1 - has_higher_limb) * ((2 * i + 1) * limb_nonzero + high_nonzero);
                has_higher_limb += (1 - has_higher_limb) * limb_nonzero;
                allocate(has_higher_limb, 2 * limbs + i, 1);
            }
            allocate(length, limbs, result_row);
            allocate(gas_low, limbs + 1, result_row);
            allocate(gas_high, limbs + 2, result_row);
            allocate(gas_high_slack, limbs + 3, result_row);
            allocate(stack_index, limbs + 4, result_row);
            allocate(stack_slack, limbs + 5, result_row);
            for (const auto &chunk : {gas_low, gas_high, gas_high_slack, stack_index, stack_slack}) {
                lookup(chunk, "chunk_16_bits/full");
            }
            constrain(gas_high + gas_high_slack - max_gas_high);
            constrain(stack_index + stack_slack - max_stack_index);

            if constexpr (stage == GenerationStage::CONSTRAINTS) {
                constrain(state.pc_next() - state.pc(result_row) - 1);
                constrain(state.gas_next() - gas_low - gas_high * limb_radix);
                constrain(state.gas(result_row) - state.gas_next() - base_gas - gas_per_exponent_byte * length);
                constrain(state.stack_size(result_row) - stack_index - 2);
                constrain(state.stack_size_next() - stack_index - 1);
                constrain(state.memory_size_next() - state.memory_size(result_row));
                constrain(state.rw_counter_next() - state.rw_counter(result_row) - 3);
                constrain(state.call_id_next() - state.call_id(result_row));
                constrain(state.bytecode_id_next() - state.bytecode_id(result_row));

                lookup(RW::stack_16_bit_lookup_reversed(state.call_id(0), state.stack_size(0) - 1,
                                                        state.rw_counter(0), TYPE(0), base), "zkevm_rw_256");
                lookup(RW::stack_16_bit_lookup_reversed(state.call_id(1), state.stack_size(1) - 2,
                                                        state.rw_counter(1) + 1, TYPE(0), exponent), "zkevm_rw_256");
                lookup(RW::stack_16_bit_lookup_reversed(state.call_id(result_row), state.stack_size(result_row) - 2,
                                                        state.rw_counter(result_row) + 2, TYPE(1), result),
                       "zkevm_rw_256");

                std::vector<TYPE> operation{TYPE(1)};
                operation.insert(operation.end(), base.begin(), base.end());
                operation.insert(operation.end(), exponent.begin(), exponent.end());
                operation.insert(operation.end(), result.begin(), result.end());
                lookup(operation, "zkevm_exp_small");
            }
        }
    };

    template<typename FieldType>
    class zkevm_exp_operation : public opcode_abstract<FieldType> {
    public:
        std::size_t rows_amount() override {
            return 3;
        }

        void fill_context(
            typename generic_component<FieldType, GenerationStage::ASSIGNMENT>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::ASSIGNMENT> &state
        ) override {
            zkevm_exp_bbf<FieldType, GenerationStage::ASSIGNMENT> opcode(context, state);
        }

        void fill_context(
            typename generic_component<FieldType, GenerationStage::CONSTRAINTS>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::CONSTRAINTS> &state
        ) override {
            zkevm_exp_bbf<FieldType, GenerationStage::CONSTRAINTS> opcode(context, state);
        }
    };
}
