#define BOOST_TEST_MODULE blueprint_nil_execution_block

#include <algorithm>
#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_execution_block.hpp>
#include "circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint::bbf;
    using namespace nil::blueprint::bbf::zkevm_big_field;
    using field = nil_poseidon::field_type;
    using builder = circuit_builder<field, nil_execution_block, nil_execution_block_shape>;
    using bytes = nil_execution_block_data::bytes;
    using layout = nil_block_data_roots<std::uint8_t>;

    bytes decode(const std::string &text) {
        bytes result;
        boost::algorithm::unhex(text, std::back_inserter(result));
        return result;
    }

    struct fixture_block {
        std::uint32_t shard;
        bytes parent_hash, hash;
        nil_execution_block_data data;
        nil_execution_proposal proposal{};

        explicit fixture_block(const std::string &name) {
            boost::property_tree::ptree json;
            boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_execution_block/" + name + ".json", json);
            BOOST_REQUIRE_EQUAL(json.get<std::string>("revision"), "d67cbbe8e86d8703f29f2bdb26e106912ae78c01");
            shard = json.get<std::uint32_t>("shard_id");
            parent_hash = decode(json.get<std::string>("parent_hash"));
            hash = decode(json.get<std::string>("block_hash"));
            data.parent_header = decode(json.get<std::string>("parent_header"));
            data.header = decode(json.get<std::string>("header"));
            auto load = [&](const std::string &name, auto &out) {
                for (const auto &row : json.get_child(name)) out.push_back(decode(row.second.data()));
            };
            load("inbound", data.inbound);
            load("outbound", data.outbound);
            load("receipts", data.receipts);
            proposal.parent_height = json.get<std::uint64_t>("proposal_parent_height");
            auto word = [&](const std::string &text) {
                auto bytes = decode(text);
                std::array<std::uint8_t, 32> digest;
                BOOST_REQUIRE_EQUAL(bytes.size(), digest.size());
                std::copy(bytes.begin(), bytes.end(), digest.begin());
                return digest;
            };
            proposal.parent_hash = word(json.get<std::string>("proposal_parent_hash"));
            proposal.main_chain_hash = word(json.get<std::string>("proposal_main_chain_hash"));
            for (const auto &item : json.get_child("shard_hashes")) proposal.shard_hashes.push_back(word(item.second.data()));
            if (json.get_child_optional("proposal_inbound")) load("proposal_inbound", proposal.inbound);
            if (json.get_child_optional("forwarded")) load("forwarded", proposal.forwarded);
        }

        bytes block_hash(const bytes &header) const {
            auto digest = nil_poseidon_hash(header);
            digest[0] = shard >> 8;
            digest[1] = shard & 255;
            return {digest.begin(), digest.end()};
        }
        auto prepare() const {
            return prepare_nil_execution_block(data, proposal, parent_hash, hash, shard, 0.5);
        }
    };

    bool satisfied(const fixture_block &block) {
        auto [shape, input] = block.prepare();
        builder b(shape);
        auto [assignment, component, desc] = b.assign(input);
        return b.is_satisfied(assignment, {.thread_pool_size = 1});
    }
}

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(block_execution, CircuitTestFixture)

BOOST_AUTO_TEST_CASE(whole_node_blocks) {
    for (const auto *name : {"forward_only_block", "empty_block"}) {
        BOOST_TEST_CONTEXT(name) {
            fixture_block block(name);
            auto [shape, input] = block.prepare();
            builder b(shape);
            auto [assignment, component, desc] = b.assign(input);
            BOOST_REQUIRE(b.is_satisfied(assignment, {.thread_pool_size = 1}));
            if (generate_proof) {
                auto statement = nil_execution_block_public_inputs<field>(shape, block.parent_hash, block.hash, block.proposal);
                auto wrong_parent = statement, wrong_child = statement, wrong_proposal = statement;
                wrong_parent[0][31] += 1;
                wrong_child[0][63] += 1;
                wrong_proposal[0].back() += 1;
                BOOST_REQUIRE(check_proof<field>(b.get_circuit(), assignment, desc,
                    {{statement, true}, {wrong_parent, false}, {wrong_child, false}, {wrong_proposal, false}}));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(node_deliveries_must_agree_at_entry) {
    for (const auto *name : {"block", "out_of_gas_block", "failed_block", "outbound_block", "storage_block", "external_block"}) {
        BOOST_TEST_CONTEXT(name) {
            fixture_block block(name);
            BOOST_CHECK_THROW(block.prepare(), nil_unverified_block_transaction);
            BOOST_REQUIRE_EQUAL(block.data.inbound.size(), block.data.receipts.size());
            for (std::size_t i = 0; i < block.data.inbound.size(); ++i) {
                const auto report = inspect_nil_evmpp_entry(block.data.header, block.data.inbound[i], block.data.receipts[i]);
                const auto entry_type = nil_transaction_shape::parse(block.data.inbound[i]).is_internal() ?
                    nil_evmpp_entry_issue::internal_delivery : nil_evmpp_entry_issue::external_authorization_and_nonce;
                BOOST_CHECK(report.issues.contains(entry_type));
            }
        }
    }
    fixture_block ordinary("block");
    const auto entry = inspect_nil_evmpp_entry(ordinary.data.header, ordinary.data.inbound[0], ordinary.data.receipts[0]);
    BOOST_CHECK_EQUAL(entry.gas_limit, 30000u);
    BOOST_CHECK_GE(entry.gas_limit, entry.intrinsic_gas);
    BOOST_CHECK_EQUAL(entry.receipt_gas_used, 11u);
    BOOST_CHECK(entry.issues.contains(nil_evmpp_entry_issue::incompatible_receipt_gas));

    // Bypass the admission check by withholding an entire genuine body. The
    // trusted circuit still checks its roots against the same node-produced header.
    ordinary.data.inbound.clear();
    ordinary.data.receipts.clear();
    BOOST_CHECK_THROW(ordinary.prepare(), std::invalid_argument);
    ordinary.proposal.inbound.clear();
    BOOST_CHECK(!satisfied(ordinary));
}

BOOST_AUTO_TEST_CASE(authenticated_header_and_proposal) {
    fixture_block honest("empty_block");
    fixture_block dropped("dropped_external_block");
    BOOST_REQUIRE(dropped.hash == honest.hash && dropped.data.header == honest.data.header);
    BOOST_REQUIRE(dropped.data.inbound.empty() && dropped.proposal.inbound.size() == 1);
    BOOST_CHECK_THROW(dropped.prepare(), std::invalid_argument);
    BOOST_CHECK_THROW(nil_execution_block_public_inputs<field>(honest.prepare().first,
        honest.parent_hash, honest.hash, dropped.proposal), std::invalid_argument);
    for (auto offset : {layout::smart_contracts_offset, layout::in_transactions_offset,
                        layout::receipts_offset, layout::timestamp_offset, layout::gas_price_start}) {
        auto altered = honest;
        altered.data.header[offset] ^= 1;
        altered.hash = altered.block_hash(altered.data.header);
        BOOST_CHECK(!satisfied(altered));
    }
    auto different_parent = honest;
    different_parent.data.header[layout::previous_block_offset + 4] ^= 1;
    different_parent.hash = different_parent.block_hash(different_parent.data.header);
    BOOST_CHECK_THROW(different_parent.prepare(), std::invalid_argument);
    // Test the linkage gates even if a caller bypasses the native loader.
    auto [honest_shape, disconnected] = honest.prepare();
    disconnected.block.block_data.assign(different_parent.data.header.begin(), different_parent.data.header.end());
    std::copy(different_parent.hash.begin(), different_parent.hash.end(), disconnected.block_hash.begin());
    builder direct(honest_shape);
    auto [bad_link, ignored, info] = direct.assign(disconnected);
    BOOST_CHECK(!direct.is_satisfied(bad_link, {.thread_pool_size = 1}));

    auto altered = honest;
    altered.proposal.parent_hash[31] ^= 1;
    BOOST_CHECK_THROW(altered.prepare(), std::invalid_argument);
    altered = honest;
    ++altered.proposal.parent_height;
    BOOST_CHECK(!satisfied(altered));
    altered = honest;
    altered.proposal.main_chain_hash.front() ^= 1;
    BOOST_CHECK(!satisfied(altered));
    altered = honest;
    BOOST_REQUIRE_EQUAL(altered.proposal.shard_hashes.size(), 2u);
    std::swap(altered.proposal.shard_hashes[0], altered.proposal.shard_hashes[1]);
    BOOST_CHECK(!satisfied(altered));

    fixture_block forward("forward_only_block");
    BOOST_REQUIRE_GE(forward.proposal.forwarded.size(), 2u);
    const auto shape = forward.prepare().first;
    auto missing = forward.proposal;
    missing.forwarded.pop_back();
    BOOST_CHECK_THROW(nil_execution_block_public_inputs<field>(shape, forward.parent_hash, forward.hash, missing), std::invalid_argument);
    std::swap(forward.proposal.forwarded[0], forward.proposal.forwarded[1]);
    BOOST_CHECK_THROW(forward.prepare(), std::invalid_argument);
    forward.data.outbound = forward.proposal.forwarded;
    BOOST_CHECK(!satisfied(forward));
}

BOOST_AUTO_TEST_CASE(regular_shard_gas_price_limits) {
    // Isolate the header transition using an empty Go-built block. Rehash both
    // endpoints after editing the parent price and advertised child price.
    for (auto [old_price, new_price] : {std::pair{0u, 100u}, {102u, 101u}, {999u, 998u},
                                         {1000u, 999u}, {65536u, 999u}}) {
        fixture_block block("empty_block");
        auto &parent = block.data.parent_header;
        std::fill_n(parent.begin() + layout::receipts_offset - 8, 8, 0);
        std::fill_n(parent.begin() + layout::gas_price_start, 32, 0);
        for (std::size_t i = 0; i < 4; ++i) parent[layout::gas_price_start + i] = (old_price >> (8 * i)) & 255;
        block.parent_hash = block.block_hash(parent);
        std::copy(block.parent_hash.begin(), block.parent_hash.end(), block.proposal.parent_hash.begin());
        std::copy(block.parent_hash.begin(), block.parent_hash.end(), block.data.header.begin() + layout::previous_block_offset);
        block.data.header[layout::gas_price_start] = new_price & 255;
        block.data.header[layout::gas_price_start + 1] = new_price >> 8;
        block.hash = block.block_hash(block.data.header);
        BOOST_CHECK(satisfied(block));
        block.data.header[layout::gas_price_start] ^= 1;
        block.hash = block.block_hash(block.data.header);
        BOOST_CHECK(!satisfied(block));
    }
}
BOOST_AUTO_TEST_SUITE_END()
