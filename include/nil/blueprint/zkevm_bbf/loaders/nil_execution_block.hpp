#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_execution_block.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_evmpp_entry.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_child_blocks.hpp>

namespace nil::blueprint::bbf {
    struct nil_execution_proposal {
        std::uint64_t parent_height;
        std::array<std::uint8_t, 32> parent_hash, main_chain_hash;
        std::vector<std::array<std::uint8_t, 32>> shard_hashes;
        std::vector<std::vector<std::uint8_t>> inbound, forwarded;
    };

    struct nil_execution_block_data {
        using bytes = std::vector<std::uint8_t>;
        bytes parent_header, header;
        std::vector<bytes> inbound, outbound, receipts;
    };

    struct nil_unverified_block_transaction : std::invalid_argument {
        std::size_t index;
        nil_evmpp_entry_report comparison;
        nil_unverified_block_transaction(std::size_t i, nil_evmpp_entry_report entry)
            : std::invalid_argument("Cannot verify Nil inbound transaction " + std::to_string(i) +
                                    " under EVM++ rules (gas limit " + std::to_string(entry.gas_limit) +
                                    ", intrinsic gas " + std::to_string(entry.intrinsic_gas) +
                                    ", receipt gas " + std::to_string(entry.receipt_gas_used) + ")"),
              index(i), comparison(std::move(entry)) {}
    };

    // The verifier supplies the expected identities and its own copy of the
    // proposal, and selects a trusted key matching shape and chain configuration.
    template<typename Field>
    std::vector<std::vector<typename Field::value_type>> nil_execution_block_public_inputs(
        const zkevm_big_field::nil_execution_block_shape &shape, std::span<const std::uint8_t> parent_hash,
        std::span<const std::uint8_t> block_hash, const nil_execution_proposal &proposal) {
        shape.headers.gas_increase();
        const auto shard = shape.headers.shard_id;
        auto valid = [shard](auto hash) {
            return hash.size() == 32 && hash[0] == (shard >> 8) && hash[1] == (shard & 255);
        };
        if (!valid(parent_hash) || !valid(block_hash)) {
            throw std::invalid_argument("Expected two block identities on the configured regular shard");
        }
        if (!std::ranges::equal(proposal.parent_hash, parent_hash)) {
            throw std::invalid_argument("Nil proposal names a different parent block");
        }
        if (!proposal.inbound.empty()) {
            throw std::invalid_argument("The strict forwarding circuit requires an empty proposal inbound list");
        }
        if (proposal.forwarded.size() != shape.forwarded.size() || proposal.forwarded.size() > 4096 ||
            proposal.shard_hashes.size() > 4096) {
            throw std::invalid_argument("Invalid forwarding or child-shard count for Nil proposal");
        }
        const auto child_root = nil_child_blocks_root(proposal.shard_hashes);
        std::vector<typename Field::value_type> column;
        auto append = [&](const auto &bytes) { column.insert(column.end(), bytes.begin(), bytes.end()); };
        append(parent_hash);
        append(block_hash);
        append(proposal.main_chain_hash);
        append(child_root);
        for (std::size_t i = 0; i < 8; ++i) column.emplace_back((proposal.parent_height >> (8 * i)) & 255);
        for (std::size_t i = 0; i < shape.forwarded.size(); ++i) {
            const auto &bytes = proposal.forwarded[i];
            const auto &tx = shape.forwarded[i];
            if (bytes.size() != tx.size()) throw std::invalid_argument("Forwarded transaction size differs from setup");
            tx.for_fixed_bytes([&](std::size_t pos, std::uint8_t value) {
                if (bytes[pos] != value) throw std::invalid_argument("Forwarded transaction encoding differs from setup");
            });
            append(bytes);
        }
        return {std::move(column)};
    }

    inline auto prepare_nil_execution_block(const nil_execution_block_data &data, const nil_execution_proposal &proposal,
        std::span<const std::uint8_t> parent_hash, std::span<const std::uint8_t> block_hash,
        std::uint32_t shard_id, double gas_price_scale) {
        using namespace zkevm_big_field;
        using field = nil_poseidon::field_type;
        using circuit = nil_execution_block<field, GenerationStage::ASSIGNMENT>;
        using layout = nil_block_data_roots<std::uint8_t>;
        nil_verified_header_pair(data.parent_header, parent_hash, data.header, block_hash, shard_id);
        if (data.receipts.size() != data.inbound.size()) throw std::invalid_argument("Incomplete Nil receipt list");
        if (!data.inbound.empty()) {
            // Return the first incompatible entry, including gas diagnostics. The
            // circuit independently commits to an empty inbound and receipt trie.
            throw nil_unverified_block_transaction(0, inspect_nil_evmpp_entry(data.header, data.inbound[0], data.receipts[0]));
        }
        nil_execution_block_shape shape{};
        std::uint64_t parent_count = 0;
        for (std::size_t i = 0; i < 8; ++i) {
            parent_count |= std::uint64_t(data.parent_header[layout::receipts_offset - 8 + i]) << (8 * i);
        }
        shape.headers = {shard_id, parent_count, gas_price_scale};
        if (proposal.forwarded.size() > 4096) throw std::invalid_argument("Nil proposal exceeds its forwarding limit");
        for (const auto &tx : proposal.forwarded) shape.forwarded.push_back(nil_transaction_shape::parse(tx));
        if (data.outbound != proposal.forwarded) {
            throw std::invalid_argument("Outbound transactions differ from the ordered proposal forwarding list");
        }
        const auto statement = nil_execution_block_public_inputs<field>(shape, parent_hash, block_hash, proposal);
        circuit::input_type input{};
        auto next = statement.front().begin();
        auto take = [&](auto &value) { std::copy_n(next, value.size(), value.begin()); next += value.size(); };
        take(input.parent_hash);
        take(input.block_hash);
        take(input.main_chain_hash);
        take(input.child_blocks_root);
        take(input.parent_height);
        input.parent_header.assign(data.parent_header.begin(), data.parent_header.end());
        input.block.block_data.assign(data.header.begin(), data.header.end());
        for (const auto &tx : data.outbound) input.block.outbound.emplace_back(tx.begin(), tx.end());
        for (const auto &tx : proposal.forwarded) input.proposal_forwarded.emplace_back(tx.begin(), tx.end());
        return std::pair{std::move(shape), std::move(input)};
    }
}
