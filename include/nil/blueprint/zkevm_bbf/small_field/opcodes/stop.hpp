#pragma once

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_stop_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

    public:
        using typename generic_component<FieldType, stage>::TYPE;

        zkevm_stop_bbf(context_type &context, const opcode_input_type<FieldType, stage> &current_state)
            : generic_component<FieldType, stage>(context, false) {
            TYPE bytecode_size, is_explicit, past_end, depth_from_root, depth_inverse, is_nested;
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                const std::size_t size = current_state.bytecode_size();
                const std::size_t pc = current_state.pc();
                bytecode_size = size;
                is_explicit = pc < size;
                past_end = pc < size ? 0 : pc - size;

                // The input generator counts both the block and the transaction frame.
                depth_from_root = TYPE(current_state.depth()) - 2;
                is_nested = !depth_from_root.is_zero();
                depth_inverse = depth_from_root.is_zero() ? TYPE(0) : depth_from_root.inversed();
            }
            allocate(bytecode_size, 32, 0);
            allocate(is_explicit, 33, 0);
            allocate(past_end, 34, 0);
            allocate(depth_from_root, 35, 0);
            allocate(depth_inverse, 36, 0);
            allocate(is_nested, 37, 0);

            constrain(is_explicit * (is_explicit - 1));
            constrain(is_explicit * past_end);
            constrain(depth_from_root * (1 - is_nested));
            constrain(depth_from_root * depth_inverse - is_nested);

            if constexpr (stage == GenerationStage::CONSTRAINTS) {
                using RW256Table = rw_256_table<FieldType, stage>;
                const TYPE pc = current_state.pc(0);
                const TYPE bytecode_id = current_state.bytecode_id(0);
                constrain((1 - is_explicit) * (pc - bytecode_size - past_end));
                lookup({pc}, "chunk_16_bits/full");
                lookup({bytecode_size}, "chunk_16_bits/full");
                lookup({past_end}, "chunk_16_bits/full");
                lookup({depth_from_root}, "chunk_16_bits/full");

                lookup({TYPE(1), TYPE(0), bytecode_size, TYPE(0), bytecode_id}, "zkevm_bytecode");
                lookup({
                           2 * is_explicit, is_explicit * pc, TYPE(0), is_explicit,
                           is_explicit * bytecode_id
                       }, "zkevm_bytecode");

                const TYPE call_id = current_state.call_id(0);
                lookup(RW256Table::call_context_read_only_one_chunk_lookup(
                           call_id, std::size_t(call_context_field::depth), depth_from_root + 2),
                       "zkevm_rw_256");
                lookup(RW256Table::call_context_read_only_one_chunk_lookup(
                           call_id, std::size_t(call_context_field::call_status), TYPE(1)),
                       "zkevm_rw_256");
                lookup(RW256Table::call_context_read_only_one_chunk_lookup(
                           call_id, std::size_t(call_context_field::returndata_size), TYPE(0)),
                       "zkevm_rw_256");

                const TYPE end_tx = opcode_to_number(zkevm_opcode::end_transaction);
                const TYPE end_call = opcode_to_number(zkevm_opcode::end_call);
                constrain(current_state.opcode_next() - end_tx - is_nested * (end_call - end_tx));
                constrain(current_state.call_id_next() - call_id);
                constrain(current_state.bytecode_id_next() - bytecode_id);
                constrain(current_state.gas_next() - current_state.gas(0));
                constrain(current_state.rw_counter_next() - current_state.rw_counter(0));
                // END_CALL snapshots the callee. END_TRANSACTION clears these fields first.
                constrain(current_state.pc_next() - is_nested * pc);
                constrain(current_state.stack_size_next() - is_nested * current_state.stack_size(0));
                constrain(current_state.memory_size_next() - is_nested * current_state.memory_size(0));
            }
        }
    };

    template<typename FieldType>
    class zkevm_stop_operation : public opcode_abstract<FieldType> {
    public:
        virtual void fill_context(
            typename generic_component<FieldType, GenerationStage::ASSIGNMENT>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::ASSIGNMENT> &current_state
        ) override {
            zkevm_stop_bbf<FieldType, GenerationStage::ASSIGNMENT> bbf_obj(context, current_state);
        }

        virtual void fill_context(
            typename generic_component<FieldType, GenerationStage::CONSTRAINTS>::context_type &context,
            const opcode_input_type<FieldType, GenerationStage::CONSTRAINTS> &current_state
        ) override {
            zkevm_stop_bbf<FieldType, GenerationStage::CONSTRAINTS> bbf_obj(context, current_state);
        }

        virtual std::size_t rows_amount() override {
            return 1;
        }
    };
}
