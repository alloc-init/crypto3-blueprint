#define BOOST_TEST_MODULE blueprint_zkevm_selected_storage

#include <algorithm>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_replay_context.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_account_code.hpp>
#include "../circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    using namespace nil::blueprint::bbf::zkevm_small_field;
    using field = nil::crypto3::algebra::fields::babybear;
    using evm = zkevm_with_authenticated_bytecode<field, GenerationStage::ASSIGNMENT>;

    template<std::size_t N>
    std::array<std::uint8_t, N> hex_bytes(const std::string &encoded) {
        BOOST_REQUIRE_EQUAL(encoded.size(), 2 * N);
        std::array<std::uint8_t, N> result;
        for (std::size_t i = 0; i < N; ++i) result[i] = std::stoul(encoded.substr(2 * i, 2), nullptr, 16);
        return result;
    }

    class storage_loader : public opcode_tester_block_loader {
        zkevm_word_type account, slot, before;
        execution_block_context block;
        std::vector<std::uint8_t> calldata;
    public:
        storage_loader(const zkevm_opcode_tester &code, const nil_storage_change &change, execution_block_context block,
                       std::vector<std::uint8_t> data = {})
            : opcode_tester_block_loader(code),
              account(zkevm_word_from_bytes({change.address.begin(), change.address.end()})),
              slot(zkevm_word_from_bytes({change.slot.begin(), change.slot.end()})),
              before(zkevm_word_from_bytes({change.before.rbegin(), change.before.rend()})), block(block), calldata(std::move(data)) {}
        zkevm_block load_block() override {
            auto result = opcode_tester_block_loader::load_block();
            result.number = block.number;
            result.timestamp = block.timestamp;
            return result;
        }
        std::tuple<zkevm_transaction, std::map<zkevm_word_type, zkevm_account>, std::set<zkevm_word_type>>
        load_transaction(std::size_t index) override {
            auto [tx, accounts, existing] = opcode_tester_block_loader::load_transaction(index);
            auto contract = accounts.at(tx.to);
            accounts.erase(tx.to);
            existing.erase(tx.to);
            contract.address = account;
            contract.storage[slot] = before;
            accounts[account] = std::move(contract);
            existing.insert(account);
            tx.to = account;
            tx.calldata = calldata;
            return {tx, accounts, existing};
        }
    };
}

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
static void check_selected_root(bool generate_proof, bool bind_code,
                                std::optional<std::vector<std::uint8_t>> public_calldata = std::nullopt) {
    const bool bind_entry = public_calldata.has_value();
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_state_proofs.json", fixture);
    const auto &cases = fixture.get_child("replacements");
    const auto found = std::find_if(cases.begin(), cases.end(), [](const auto &row) {
        return row.second.template get<std::string>("name") == "singleton";
    });
    BOOST_REQUIRE(found != cases.end());
    const auto &replacement = found->second;
    nil_storage_change change{hex_bytes<20>(replacement.get<std::string>("before.address")),
                              hex_bytes<32>(replacement.get<std::string>("before.storage_key")),
                              hex_bytes<32>(replacement.get<std::string>("before.storage_value")),
                              hex_bytes<32>(replacement.get<std::string>("after.storage_value"))};
    std::vector<std::uint8_t> key(change.slot.begin(), change.slot.end());
    zkevm_opcode_tester code;
    if (bind_entry) {
        code.push_opcode(zkevm_opcode::PUSH0);
        code.push_opcode(zkevm_opcode::CALLDATALOAD);
        code.push_opcode(zkevm_opcode::POP);
        code.push_opcode(zkevm_opcode::PUSH4, zkevm_word_type(1) << 25);
        code.push_opcode(zkevm_opcode::CALLDATALOAD);
        code.push_opcode(zkevm_opcode::POP);
    }
    code.push_opcode(zkevm_opcode::PUSH0);
    code.push_opcode(zkevm_opcode::PUSH32, key);
    code.push_opcode(zkevm_opcode::SSTORE);
    code.push_opcode(zkevm_opcode::PUSH32, key);
    code.push_opcode(zkevm_opcode::SLOAD);
    code.push_opcode(zkevm_opcode::STOP);
    const auto previous_header = hex_bytes<572>(replacement.get<std::string>("before.block_data"));
    const auto current_header = hex_bytes<572>(replacement.get<std::string>("after.block_data"));
    const auto previous_hash = hex_bytes<32>(replacement.get<std::string>("before.block_hash"));
    const auto current_hash = hex_bytes<32>(replacement.get<std::string>("after.block_hash"));
    const auto shard = replacement.get<std::uint32_t>("shard_id");
    const auto block = nil_verified_replay_block_context(previous_header, previous_hash, current_header,
                                                         current_hash, shard);
    BOOST_REQUIRE_EQUAL(block.number, 41u);
    BOOST_REQUIRE_EQUAL(block.timestamp, 1700000123u);
    const auto calldata = public_calldata.value_or(std::vector<std::uint8_t>{});
    storage_loader loader(code, change, block, calldata);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    evm::input_type input{};
    input.rlc_challenge = 7;
    input.block_context = block.limbs<field::value_type>();
    const auto bytes = change.bytes();
    input.storage_change.emplace();
    std::copy(bytes.begin(), bytes.end(), input.storage_change->begin());
    input.bytecodes = trace.bytecodes();
    input.rw_operations = trace.short_rw_operations();
    input.state_operations = trace.state_operations();
    input.copy_events = trace.copy_events();
    input.zkevm_states = trace.zkevm_states();
    input.timeline = trace.timeline();
    input.call_state_data = trace.call_state_data();
    constexpr std::size_t gas_limit = 30000000;
    if (bind_entry) input.root_entry = root_call_entry_fields<field::value_type>(gas_limit, calldata);

    execution_code_identity identity{}, decoy{};
    if (bind_entry) {
        const auto program = code.get_bytecode();
        using hash = nil::crypto3::hashes::keccak_1600<256>;
        const typename hash::digest_type digest = nil::crypto3::hash<hash>(program);
        identity.length = program.size();
        std::copy(digest.begin(), digest.end(), identity.keccak.begin());
        input.root_code = identity.fields<field::value_type>();
    } else if (bind_code) {
        const auto record = hex_bytes<205>(replacement.get<std::string>("before.account_value"));
        const auto program = hex_bytes<70>(replacement.get<std::string>("code"));
        BOOST_REQUIRE(std::ranges::equal(program, code.get_bytecode()));
        const auto verified = nil_account_code_inputs<nil_poseidon::field_type>(
            previous_header, previous_hash, shard, change.address, record, program.size(), program);
        identity = verified.execution_code;
        BOOST_REQUIRE(identity.keccak == hex_bytes<32>(replacement.get<std::string>("code_keccak")));
        input.root_code = identity.fields<field::value_type>();

    }
    const bool include_decoy = bind_code && !bind_entry;
    if (include_decoy) {
        // An equally long, correctly hashed program is available as code ID 1.
        // Execute code ID 2 so a prover cannot select an unrelated valid summary.
        auto other = code.get_bytecode();
        other.back() = static_cast<std::uint8_t>(opcode_to_number(zkevm_opcode::INVALID));
        using hash = nil::crypto3::hashes::keccak_1600<256>;
        const typename hash::digest_type digest = nil::crypto3::hash<hash>(other);
        decoy.length = other.size();
        std::copy(digest.begin(), digest.end(), decoy.keccak.begin());
        input.bytecodes = {};
        input.bytecodes.new_buffer(other);
        input.bytecodes.new_buffer(code.get_bytecode());
    }

    using n = std::size_t;
    circuit_builder<field, zkevm_with_authenticated_bytecode, n,n,n,n,n,n,n,n,n,n,n,
                    call_frame_limits,n,block_context_mode,storage_proof_mode,std::optional<n>>
        builder(bind_entry ? 48 : 32, 2, 1, 1, 0, include_decoy ? 144 : bind_entry ? 83 : 72, 20, include_decoy ? 2 : 1, include_decoy ? 3 : 2,
                0, bind_entry ? 64 : 40, {}, 0, block_context_mode::public_input, bind_code ?
                storage_proof_mode::selected_slot_with_root_code : storage_proof_mode::selected_slot,
                bind_entry ? std::optional<n>{calldata.size()} : std::nullopt);
    {
        auto [assignment, component, desc] = builder.assign(input);
        auto expected = bind_code ? selected_storage_code_public_inputs<field>(input.rlc_challenge, change, identity, block) :
                                          selected_storage_public_inputs<field>(input.rlc_challenge, change, block);
        if (bind_entry) expected[0].insert(expected[0].end(), input.root_entry->begin(), input.root_entry->end());
        BOOST_REQUIRE_EQUAL(expected[0].size(), bind_entry ? 156 + calldata.size() : bind_code ? 154 : 137);
        const auto replacement_inputs = nil_verified_storage_replacement_inputs<field>(
            previous_header, previous_hash, current_header, current_hash, shard, change);
        BOOST_REQUIRE_EQUAL(replacement_inputs[0].size(), 180);
        BOOST_CHECK(std::equal(replacement_inputs[0].begin() + 64, replacement_inputs[0].end(),
                               expected[0].begin() + 21));
        BOOST_CHECK(std::equal(expected[0].begin(), expected[0].end(), assignment.public_input(0).begin()));
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
        if (generate_proof) {
            using proof_field = nil::crypto3::algebra::fields::babybear_fp4;
            auto statement = bind_code ? selected_storage_code_public_inputs<proof_field>(7, change, identity, block) :
                                               selected_storage_public_inputs<proof_field>(7, change, block);
            if (bind_entry) {
                const auto suffix = root_call_entry_fields<proof_field::value_type>(gas_limit, calldata);
                statement[0].insert(statement[0].end(), suffix.begin(), suffix.end());
            }
            auto altered = statement;
            altered[0].back() += 1;
            std::cout << "Selected storage proof witnesses=" << desc.witness_columns
                      << " rows=" << desc.rows_amount << " public_fields=" << statement[0].size() << std::endl;
            BOOST_REQUIRE(check_proof<proof_field>(builder.get_circuit(), assignment, desc,
                                                  {{statement, true}, {altered, false}}));
        }
    }
    if (bind_entry) {
        // A nonzero byte substitution has exactly the same intrinsic gas cost.
        std::vector<std::size_t> indices{1};
        if (calldata.size() >= 2) indices.push_back(3);
        for (auto index : indices) {
            input.root_entry->at(index) += 1;
            auto [altered, component, desc] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(altered, {.thread_pool_size = 2}));
            input.root_entry->at(index) -= 1;
        }
        // A genuine CALLDATALOAD reads all 32 offsets, padding the suffix with zeros.
        auto tail = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [](const auto &op) {
            return op.op == rw_operation_type::calldata && !op.is_write && op.address == 31;
        });
        BOOST_REQUIRE(tail != input.rw_operations.end());
        BOOST_REQUIRE(tail->value == 0);
        tail->value = 1;
        auto [padded, component, desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(padded, {.thread_pool_size = 2}));
        tail->value = 0;
        input.root_entry->pop_back();
        BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
        return;
    }
    if (bind_code) {
        input.root_code = decoy.fields<field::value_type>();
        auto [different, c1, d1] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(different, {.thread_pool_size = 2}));
        input.root_code = identity.fields<field::value_type>();
        input.root_code->at(0) += 1;
        auto [longer, c2, d2] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(longer, {.thread_pool_size = 2}));
        return;
    }
    for (auto offset : {20, 52, 84}) {
        input.storage_change->at(offset) += 1;
        auto [assignment, component, desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
        input.storage_change->at(offset) -= 1;
    }

    // A genuine reverted SSTORE restores the prior slot value. This profile requires success.
    zkevm_opcode_tester reverted;
    reverted.push_opcode(zkevm_opcode::PUSH0);
    reverted.push_opcode(zkevm_opcode::PUSH32, key);
    reverted.push_opcode(zkevm_opcode::SSTORE);
    reverted.push_opcode(zkevm_opcode::PUSH0);
    reverted.push_opcode(zkevm_opcode::PUSH0);
    reverted.push_opcode(zkevm_opcode::REVERT);
    storage_loader reverting_loader(reverted, change, block);
    zkevm_basic_input_generator reverting_trace((abstract_block_loader *)&reverting_loader);
    BOOST_REQUIRE(reverting_trace.get_execution_status());
    change.after = change.before;
    const auto restored = change.bytes();
    std::copy(restored.begin(), restored.end(), input.storage_change->begin());
    input.bytecodes = reverting_trace.bytecodes();
    input.rw_operations = reverting_trace.short_rw_operations();
    input.copy_events = reverting_trace.copy_events();
    input.state_operations = reverting_trace.state_operations();
    input.zkevm_states = reverting_trace.zkevm_states();
    input.timeline = reverting_trace.timeline();
    input.call_state_data = reverting_trace.call_state_data();
    auto [assignment, component, desc] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
}


BOOST_FIXTURE_TEST_CASE(singleton_existing_slot_matches_sstore_and_sload, CircuitTestFixture) {
    check_selected_root(generate_proof, false);
}

BOOST_FIXTURE_TEST_CASE(singleton_root_account_executes_its_public_code, CircuitTestFixture) {
    check_selected_root(generate_proof, true);
}

BOOST_FIXTURE_TEST_CASE(public_root_message_call_gas_and_calldata, CircuitTestFixture) {
    check_selected_root(generate_proof, true, std::vector<std::uint8_t>{0, 0xab, 0, 0xcd});
}

BOOST_FIXTURE_TEST_CASE(public_root_message_call_empty_calldata, CircuitTestFixture) {
    check_selected_root(generate_proof, true, std::vector<std::uint8_t>{});
}
