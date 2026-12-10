#pragma once

#include <algorithm>
#include <array>
#include <numeric>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_body_roots.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_execution_headers.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    // Strict EVM++/Nil comparison. The supported transition has zero local
    // transactions. Every outbound transaction is an input from the proposal.
    struct nil_execution_block_shape {
        nil_execution_header_shape headers;
        std::vector<nil_transaction_shape> forwarded;

        nil_body_shape body() const {
            if (forwarded.size() > 4096) throw std::invalid_argument("Nil proposal exceeds its forwarding limit");
            return {{}, forwarded, {}, forwarded.size()};
        }
    };

    template<typename FieldType, GenerationStage stage>
    class nil_execution_block : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;
        using headers = nil_execution_headers<FieldType, stage>;
        using body = nil_body_roots<FieldType, stage>;
        using layout = typename body::layout;

    public:
        using typename base::TYPE;
        using typename base::table_params;
        using digest = typename headers::digest;
        static constexpr std::size_t public_prefix_size = 136;
        struct input_type {
            digest parent_hash, block_hash, main_chain_hash, child_blocks_root;
            std::array<TYPE, 8> parent_height;
            typename body::records proposal_forwarded;
            std::vector<TYPE> parent_header;
            typename body::input_type block;
        };

        static table_params get_minimal_requirements(const nil_execution_block_shape &shape) {
            shape.headers.gas_increase();
            auto params = body::get_minimal_requirements(shape.body());
            std::size_t public_size = public_prefix_size;
            for (const auto &tx : shape.forwarded) public_size += tx.size();
            params.rows = std::max(params.rows + headers::get_rows(), public_size);
            return params;
        }

        static void allocate_public_inputs(context_type &ctx, input_type &input, const nil_execution_block_shape &shape) {
            std::size_t row = 0;
            auto append = [&](auto &bytes) {
                for (auto &byte : bytes) ctx.allocate(byte, 0, row++, column_type::public_input);
            };
            append(input.parent_hash);
            append(input.block_hash);
            append(input.main_chain_hash);
            append(input.child_blocks_root);
            append(input.parent_height);
            if constexpr (stage == GenerationStage::CONSTRAINTS) input.proposal_forwarded.resize(shape.forwarded.size());
            if (input.proposal_forwarded.size() != shape.forwarded.size()) {
                throw std::invalid_argument("Incorrect public forwarding count");
            }
            for (std::size_t i = 0; i < shape.forwarded.size(); ++i) {
                auto &record = input.proposal_forwarded[i];
                if constexpr (stage == GenerationStage::CONSTRAINTS) record.resize(shape.forwarded[i].size());
                if (record.size() != shape.forwarded[i].size()) throw std::invalid_argument("Incorrect public forwarding size");
                append(record);
            }
        }

        nil_execution_block(context_type &ctx, input_type input, const nil_execution_block_shape &shape)
            : base(ctx, false) {
            const auto body_shape = shape.body();
            const auto params = body::get_minimal_requirements(body_shape);
            std::vector<std::size_t> columns(params.witnesses);
            std::iota(columns.begin(), columns.end(), 0);
            auto head_ctx = ctx.subcontext(columns, 0, headers::get_rows());
            headers pair(head_ctx, std::move(input.parent_header), std::move(input.block.block_data),
                         input.parent_hash, input.block_hash, shape.headers);
            for (std::size_t i = 0; i < 32; ++i) {
                this->copy_constrain(pair.parent[layout::smart_contracts_offset + i],
                                     pair.current[layout::smart_contracts_offset + i]);
                this->copy_constrain(pair.current[layout::receipts_offset + 32 + i], input.child_blocks_root[i]);
                this->copy_constrain(pair.current[layout::receipts_offset + 64 + i], input.main_chain_hash[i]);
            }
            for (std::size_t i = 0; i < 8; ++i) this->copy_constrain(pair.parent[i], input.parent_height[i]);
            input.block.block_data = pair.current;
            auto body_ctx = ctx.subcontext(columns, headers::get_rows(), params.rows);
            body records(body_ctx, std::move(input.block), body_shape);
            for (std::size_t i = 0; i < records.outbound.size(); ++i) {
                for (std::size_t j = 0; j < records.outbound[i].size(); ++j) {
                    this->copy_constrain(records.outbound[i][j], input.proposal_forwarded[i][j]);
                }
            }
        }
    };
}
