#define BOOST_TEST_MODULE blueprint_ethereum_l1_headers

#include <string>

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    using namespace ethereum_rlp;

    bytes hex(const std::string &text) {
        bytes out;
        boost::algorithm::unhex(text, std::back_inserter(out));
        return out;
    }

    digest hash_from(const bytes &b) {
        if (b.size() != 32) throw std::invalid_argument("Expected fixture digest");
        digest out;
        std::copy(b.begin(), b.end(), out.begin());
        return out;
    }

    bytes replace_field(view encoded, std::size_t n, bytes replacement) {
        const auto fields = split_list(encoded);
        std::vector<bytes> out;
        for (auto item : fields) out.emplace_back(item.begin(), item.end());
        out.at(n) = std::move(replacement);
        return encode_list(out);
    }
}

BOOST_AUTO_TEST_CASE(typed_signature_vectors) {
    // Produced by Geth v1.14.12 crypto.Sign, rlp.EncodeToBytes, private key 1.
    const std::string access = "01f8610101148275309400112233445566778899001122334455667788992c80c080a06e4946ec1ad9204c7aca891c240d2ad857ece16652a1cf36b7fe7809858fdfd7a03f84fc59ae7bd4c13affb163655f52f5043e761e5b1d148dfa7f3100d367b9c4";
    const std::string dynamic = "02f862010103148275309400112233445566778899001122334455667788992c80c080a0836066d1b3f4be051c668c183320e81e4349e9bb321e7632992d6786add34388a01c0c8f92903cb0d7b2001348f7be1c95dde8cd5ef66f6594f6ae6cd57cc0ecf9";
    for (const auto &encoded : {access, dynamic}) {
        auto tx = hex(encoded);
        ethereum_paris_transfer transfer{};
        transfer.base_fee = 10;
        ethereum_paris_detail::authenticate_transfer(tx, 1, tx.front(), transfer);
        BOOST_CHECK(std::ranges::equal(transfer.sender, hex("7e5f4552091a69125d5dfcb7b8c2659029395bdf")));
        BOOST_CHECK_EQUAL(transfer.max_fee_per_gas, 20);
        BOOST_CHECK_EQUAL(transfer.effective_gas_price, tx.front() == 1 ? 20 : 13);
        BOOST_CHECK_EQUAL(transfer.gas_limit, 30000u);
        BOOST_CHECK_THROW(ethereum_paris_detail::authenticate_transfer(tx, 2, tx.front(), transfer), std::invalid_argument);
        auto replace = [&](std::size_t index, bytes field) {
            return ethereum_paris_detail::typed_payload(tx.front(), replace_field(view(tx).subspan(1), index, field));
        };
        const auto count = split_list(view(tx).subspan(1)).size();
        for (const auto &bad : {replace(count - 1, encode_uint(0)),
                                replace(count - 1, encode_uint(integer(1) << 255)),
                                replace(count - 3, encode_uint(2)),
                                replace(count - 4, encode_list({encode_bytes({})})),
                                replace(count - 6, encode_bytes(bytes{0x00, 0x02})),
                                replace(count - 7, encode_bytes(bytes(1, 0)))}) {
            BOOST_CHECK_THROW(ethereum_paris_detail::authenticate_transfer(bad, 1, bad.front(), transfer), std::invalid_argument);
        }
    }
}

BOOST_AUTO_TEST_CASE(canonical_wire_encodings) {
    BOOST_CHECK_THROW(exact(bytes{}), std::invalid_argument);
    BOOST_CHECK_THROW(string_value(bytes{0x81, 0x01}), std::invalid_argument);
    BOOST_CHECK_THROW(uint_value(bytes{0}), std::invalid_argument);
    BOOST_CHECK_THROW(split_list(bytes{0xc2, 0x80}), std::invalid_argument);
    BOOST_CHECK_THROW(split_list(bytes{0xf8, 0x01, 0x80}), std::invalid_argument);
    BOOST_CHECK_THROW(split_list(bytes{0xc0, 0x80}), std::invalid_argument);
    BOOST_CHECK_THROW(string_value(bytes{0xb9, 0, 0x80}), std::invalid_argument);
    BOOST_CHECK_THROW(string_value(bytes{0xbf, 255, 255, 255, 255, 255, 255, 255, 255}), std::invalid_argument);
    for (std::size_t size : {0, 1, 55, 56, 255, 256, 511}) {
        bytes original(size, 0x80);
        const auto encoded = encode_bytes(original);
        BOOST_CHECK(std::ranges::equal(string_value(encoded), original));
    }
}

BOOST_AUTO_TEST_CASE(london_base_fee_transition) {
    ethereum_paris_detail::header parent{};
    parent.gas_limit = 30000001; // The target uses integer division by two.
    parent.base_fee = 1000000000;
    for (auto [used, expected] : {std::pair{0u, 875000000u}, {14999999u, 999999992u},
                                 {15000000u, 1000000000u}, {15000001u, 1000000008u},
                                 {30000000u, 1125000000u}}) {
        parent.gas_used = used;
        BOOST_CHECK_EQUAL(ethereum_paris_detail::child_base_fee(parent), expected);
    }
    parent.base_fee = 1;
    parent.gas_used = 15000001;
    BOOST_CHECK_EQUAL(ethereum_paris_detail::child_base_fee(parent), 2u);
    parent.gas_used = 14999999;
    BOOST_CHECK_EQUAL(ethereum_paris_detail::child_base_fee(parent), 1u);
}

BOOST_AUTO_TEST_CASE(fixture_header_link_signed_transaction_and_receipt) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/block.json", fixture);
    auto field = [&](const char *key) { return hex(fixture.get<std::string>(key)); };
    const auto parent = field("parent_header"), block = field("header");
    const auto parent_hash = hash_from(field("parent_hash")), block_hash = hash_from(field("block_hash"));
    const auto tx = field("transaction"), receipt = field("receipt");
    const auto chain = fixture.get<std::uint64_t>("chain_id");
    const auto checked = validate_ethereum_paris_transfer(parent, block, tx, receipt, parent_hash, block_hash, chain);
    BOOST_CHECK(checked.parent_state_root == hash_from(field("parent_state_root")));
    BOOST_CHECK(checked.state_root == hash_from(field("state_root")));
    BOOST_CHECK(std::ranges::equal(checked.sender, field("sender")));
    BOOST_CHECK(std::ranges::equal(checked.recipient, field("recipient")));
    BOOST_CHECK(std::ranges::equal(checked.beneficiary, field("beneficiary")));
    BOOST_CHECK_THROW(validate_ethereum_paris_transfer(parent, block, tx, receipt, block_hash, parent_hash, chain), std::invalid_argument);
    BOOST_CHECK_THROW(validate_ethereum_paris_transfer(parent, block, tx, receipt, parent_hash, block_hash, chain+1), std::invalid_argument);

    const auto fields = split_list(block);
    for (const auto &changed : {
        replace_field(block, 0, encode_bytes(bytes(32, 0))), replace_field(block, 1, encode_bytes(bytes(32, 0))),
        replace_field(block, 4, encode_bytes(bytes(32, 1))), replace_field(block, 5, encode_bytes(bytes(32, 1))),
        replace_field(block, 6, encode_bytes(bytes(256, 1))), replace_field(block, 7, encode_uint(1)),
        replace_field(block, 8, encode_uint(uint_value(fields[8]) + 1)), replace_field(block, 9, encode_uint(5000)),
        replace_field(block, 10, encode_uint(42000)), replace_field(block, 11, encode_uint(1)),
        replace_field(block, 11, encode_uint(1681338455)),
        replace_field(block, 12, encode_bytes(bytes(33, 1))), replace_field(block, 14, encode_bytes(bytes(8, 1))),
        replace_field(block, 15, encode_uint(uint_value(fields[15]) + 1))}) {
        BOOST_CHECK_THROW(validate_ethereum_paris_transfer(parent, changed, tx, receipt, parent_hash, keccak(changed), chain), std::invalid_argument);
    }
    const auto bad_receipt = replace_field(receipt, 0, encode_uint(0));
    const auto failed = replace_field(block, 5, encode_bytes(ethereum_paris_detail::singleton_trie_root(bad_receipt)));
    BOOST_CHECK_THROW(validate_ethereum_paris_transfer(parent, failed, tx, bad_receipt, parent_hash, keccak(failed), chain), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(ethereum_mainnet_block_16899880) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/mainnet.json", fixture);
    auto field = [&](const char *key) { return hex(fixture.get<std::string>(key)); };
    // Execution block 16,899,880 on the canonical Ethereum chain, 2023-03-24.
    const auto expected = hash_from(hex("2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3"));
    const auto checked = validate_ethereum_paris_transfer(field("parent_header"), field("header"),
        field("transaction"), field("receipt"), hash_from(field("parent_hash")), expected, 1);
    BOOST_CHECK(checked.state_root == hash_from(field("state_root")));
    BOOST_CHECK(checked.parent_state_root == hash_from(field("parent_state_root")));
    BOOST_CHECK(std::ranges::equal(checked.sender, field("sender")));
    BOOST_CHECK(std::ranges::equal(checked.recipient, field("recipient")));
    BOOST_CHECK(std::ranges::equal(checked.beneficiary, hex("9dfd5b34f66f2121725953e92c2b5d192931cf6d")));
    BOOST_CHECK_EQUAL(checked.gas_limit, 60000u);
    BOOST_CHECK_EQUAL(checked.base_fee, 24615953854uLL);
    BOOST_CHECK_EQUAL(checked.value, 5040000000000000uLL);
}
