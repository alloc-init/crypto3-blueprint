#pragma once

#include <span>
#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_8.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    // Public suffix for a native EVM++ message call with fixed calldata length and
    // zero access-list charges. Its destination is the selected root code account.
    template<typename Value>
    std::vector<Value> root_call_entry_fields(std::uint64_t gas_limit, std::span<const std::uint8_t> calldata) {
        if (gas_limit >= MAX_ZKEVM_GAS_BOUND)
            throw std::invalid_argument("Root gas limit exceeds the small-field execution range");
        std::vector<Value> fields{gas_limit >> 16, gas_limit & 0xffff};
        fields.insert(fields.end(), calldata.begin(), calldata.end());
        return fields;
    }

    template<typename Field, GenerationStage stage>
    class root_call_entry : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
    public:
        using typename base::TYPE;
        using typename base::context_type;

        root_call_entry(context_type &ctx, const std::vector<TYPE> &fields,
                        const TYPE &root_id, const TYPE &opcode_gas, const TYPE &opcode_rw,
                        const std::array<TYPE, 116> &storage) : base(ctx, false) {
            const auto size = fields.size() - 2;
            auto cell = [&](const TYPE &source, std::size_t column, std::size_t row) {
                TYPE result{};
                if constexpr (stage == GenerationStage::ASSIGNMENT) result = source;
                this->allocate(result, column, row);
                this->copy_constrain(result, source);
                return result;
            };
            auto fixed = [&](std::size_t value, std::size_t column, std::size_t row) {
                TYPE result{};
                if constexpr (stage == GenerationStage::ASSIGNMENT) result = value;
                this->allocate(result, column, row);
                this->constrain(result - value);
                return result;
            };
            // Row zero is the disabled lookup tuple (also supports empty calldata).
            for (std::size_t column = 0; column < 4; ++column) fixed(0, column, 0);
            TYPE gas = fixed(evmpp_message_call_base_gas, 4, 0);
            const auto id = cell(root_id, 7, 0);
            const auto initial_rw = cell(opcode_rw, 8, 0);
            constexpr auto readonly_fields = call_context_readonly_field_amount + tx_context_fields_amount;
            this->constrain(initial_rw - id - readonly_fields - size);
            this->lookup(rw_256_table<Field, stage>::call_context_read_only_one_chunk_lookup(
                id, std::size_t(call_context_field::calldata_size), TYPE(size)), "zkevm_rw_256");
            TYPE address_sum{};
            for (std::size_t i = 0; i < 20; ++i) address_sum += cell(storage[i], 11 + i, 0);
            TYPE address_inverse{};
            if constexpr (stage == GenerationStage::ASSIGNMENT)
                if (address_sum != 0) address_inverse = address_sum.inversed();
            this->allocate(address_inverse, 31, 0);
            this->constrain(address_sum * address_inverse - 1);

            TYPE previous_offset{};
            constexpr auto data_surcharge = evmpp_nonzero_data_gas - evmpp_zero_data_gas;
            for (std::size_t i = 0; i < size; ++i) {
                const auto row = i + 1;
                fixed(1, 0, row);
                const auto call = cell(root_id, 1, row);
                TYPE offset{};
                if constexpr (stage == GenerationStage::ASSIGNMENT) offset = i;
                this->allocate(offset, 2, row);
                if (i == 0) this->constrain(offset);
                else this->constrain(offset - previous_offset - 1);
                previous_offset = offset;
                const auto byte = cell(fields[2 + i], 3, row);
                this->lookup(byte, "byte_range_table/full");
                this->lookup(rw_8_table<Field, stage>::calldata_lookup(
                    call, offset, call + readonly_fields + offset, TYPE(1), byte), "zkevm_rw_8");
                TYPE nonzero{}, inverse{}, next{};
                if constexpr (stage == GenerationStage::ASSIGNMENT) {
                    if (byte != 0) {
                        nonzero = 1;
                        inverse = byte.inversed();
                    }
                    next = gas + evmpp_zero_data_gas + data_surcharge * nonzero;
                }
                this->allocate(next, 4, row);
                this->allocate(nonzero, 5, row);
                this->allocate(inverse, 6, row);
                this->constrain(byte * inverse - nonzero);
                this->constrain(byte * (1 - nonzero));
                this->constrain(next - gas - evmpp_zero_data_gas - data_surcharge * nonzero);
                gas = next;
            }
            this->lookup_table("zkevm_root_calldata", {0, 1, 2, 3}, 0, size + 1);
            const auto hi = cell(fields[0], 32, size);
            const auto lo = cell(fields[1], 33, size);
            const auto remaining = cell(opcode_gas, 34, size);
            this->lookup(hi, "chunk_16_bits/full");
            this->lookup((MAX_ZKEVM_GAS_BOUND >> 16) - 1 - hi, "chunk_16_bits/full");
            this->lookup(lo, "chunk_16_bits/full");
            this->constrain(hi * 65536 + lo - gas - remaining, "First opcode receives gas after intrinsic charges");
        }
    };
}
