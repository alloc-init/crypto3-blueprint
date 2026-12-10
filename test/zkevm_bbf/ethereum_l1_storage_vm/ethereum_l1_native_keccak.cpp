#include <bit>
#include <charconv>
#include <fstream>
#include <iostream>
#include <string_view>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof_shape.hpp>
#include <nil/crypto3/marshalling/zk/types/commitments/lpc.hpp>
#include <nil/crypto3/marshalling/zk/types/placeholder/proof.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/preprocessor.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/prover.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/verifier.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_native_keccak.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_keccak_pair.hpp>

namespace {
using namespace nil::blueprint::bbf;
using namespace zkevm_small_field;
namespace zk = nil::crypto3::zk;
namespace snark = zk::snark;
namespace commit = zk::commitments;
namespace wire = nil::crypto3::marshalling::types;
using field = nil::crypto3::algebra::fields::babybear;
using extension = nil::crypto3::algebra::fields::babybear_fp4;
using builder = circuit_builder<field, ethereum_l1_native_keccak, native_keccak_shape>;
using input = ethereum_l1_native_keccak<field, GenerationStage::ASSIGNMENT>::input_type;
using hash = nil::crypto3::hashes::keccak_1600<256>;
using lpc = commit::list_polynomial_commitment<extension, commit::list_polynomial_commitment_params<hash, hash, 2>>;
using scheme = commit::lpc_commitment_scheme<lpc, nil::crypto3::math::polymorphic_polynomial_dfs<extension>>;
using params = snark::placeholder_params<snark::placeholder_circuit_params<field>, scheme>;
using preproc = snark::placeholder_public_preprocessor<field, params>;
using proof_type = snark::placeholder_proof<extension, params>;
using endian = nil::marshalling::option::big_endian;
using encoded = wire::placeholder_proof<nil::marshalling::field_type<endian>, proof_type>;
using bytes = std::vector<std::uint8_t>;

std::size_t number(std::string_view s, int base = 10) {
    std::size_t out{};
    auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), out, base);
    if (err != std::errc{} || end != s.data() + s.size()) throw std::invalid_argument("Invalid integer in hash shard");
    return out;
}

native_keccak_shape read_shape(const char *file) {
    native_keccak_shape shape;
    std::ifstream in(file);
    std::size_t messages{};
    if (!(in >> shape.public_bytes >> shape.private_bytes >> messages) || !messages || messages > 32 ||
        shape.public_bytes > 32768 || shape.private_bytes > 32768)
        throw std::invalid_argument("Invalid Keccak circuit shape");
    std::vector<keccak_message_shape> specifications(messages);
    std::size_t total_bytes = 0;
    for (auto &spec : specifications) {
        std::size_t length{};
        if (!(in >> spec.digest_start >> length) || length > 24576 || total_bytes + length > 32768)
            throw std::invalid_argument("Invalid message length");
        total_bytes += length;
        for (std::size_t i = 0; i < length; ++i) {
            std::string source;
            if (!(in >> source) || source.size() < 2) throw std::invalid_argument("Missing message source");
            const auto digits = std::string_view(source).substr(1);
            if (source[0] == 'c' && digits.size() == 2) {
                spec.message.push_back({keccak_source::literal, number(digits, 16)});
            } else if (source[0] == 'p' && number(digits) < shape.public_bytes) {
                spec.message.push_back({keccak_source::instance, number(digits)});
            } else if (source[0] == 'w' && number(digits) < shape.private_bytes) {
                spec.message.push_back({keccak_source::witness, number(digits)});
            } else throw std::invalid_argument("Invalid message source");
        }
    }
    std::string extra;
    if (in >> extra) throw std::invalid_argument("Trailing tokens in Keccak circuit shape");
    shape.set_messages(specifications);
    return shape;
}

std::vector<field::value_type> read_hex(const char *file, std::size_t size) {
    std::ifstream in(file);
    if (!in) throw std::invalid_argument("Unable to open Keccak input");
    std::vector<field::value_type> out;
    char a, b;
    while (in >> a) {
        if (out.size() == size || !(in >> b)) throw std::invalid_argument("Incorrect Keccak input length");
        const char pair[] = {a, b};
        out.emplace_back(number(std::string_view(pair, 2), 16));
    }
    if (out.size() != size) throw std::invalid_argument("Truncated Keccak input");
    return out;
}

auto protocol(std::size_t rows) {
    return lpc::fri_type::params_type(1, std::bit_width(rows) - 1, 64, 2, false, 0);
}

// A Placeholder verification key consists of the constraint-system/parameter
// digest and fixed-column commitment. Both are independent of public inputs.
void print_key(const auto &key) {
    constexpr char digits[] = "0123456789abcdef";
    auto print_digest = [&](const auto &digest) {
        for (auto v : digest) std::cout << digits[v >> 4] << digits[v & 15];
    };
    std::cout << "Blueprint Keccak VK ";
    print_digest(key.constraint_system_with_params_hash);
    std::cout << ' ';
    print_digest(key.fixed_values_commitment);
    std::cout << '\n';
}

template<typename Builder, typename Input>
bytes prove(Builder &b, const Input &data) {
    auto [a, component, d] = b.assign(data);
    if (!b.is_satisfied(a, {.thread_pool_size = 2})) throw std::invalid_argument("Unsatisfied native Keccak circuit");
    auto fri = protocol(d.rows_amount);
    scheme pcs(fri);
    const auto &cs = b.get_circuit();
    auto pub = preproc::process(cs, a.public_table(), d, pcs, 10);
    print_key(pub.common_data->vk);
    auto priv = snark::placeholder_private_preprocessor<field, params>::process(cs, a.private_table(), d);
    auto p = snark::placeholder_prover<extension, params>::process(pub, std::move(priv), d, cs, pcs);
    auto packed = wire::fill_placeholder_proof<endian, proof_type>(p, fri);
    bytes out(packed.length());
    auto it = out.begin();
    if (packed.write(it, out.size()) != nil::marshalling::status_type::success || it != out.end())
        throw std::runtime_error("Failed to encode proof");
    return out;
}

template<typename Builder, typename Input>
bool verify(Builder &b, const Input &data, const bytes &proof) {
    auto a = b.get_presets();
    std::vector<std::vector<extension::value_type>> pi(1);
    for (std::size_t i = 0; i < data.instance.size(); ++i) {
        a.public_input(0, i) = data.instance[i];
        pi[0].emplace_back(data.instance[i]);
    }
    auto d = a.get_description();
    d.usable_rows_amount = a.rows_amount();
    d.rows_amount = snark::basic_padding(a);
    const auto fri = protocol(d.rows_amount);
    scheme setup(fri), pcs(fri);
    const auto &cs = b.get_circuit();
    auto pub = preproc::process(cs, a.public_table(), d, setup, 10);
    print_key(pub.common_data->vk);
    encoded packed;
    auto it = proof.begin();
    if (packed.read(it, proof.size()) != nil::marshalling::status_type::success || it != proof.end() ||
        !valid_ethereum_l1_proof_shape(packed, *pub.common_data, cs, fri)) return false;
    auto p = wire::make_placeholder_proof<endian, proof_type>(packed);
    return snark::placeholder_verifier<extension, params>::process(*pub.common_data, p, d, cs, pcs, pi);
}
template<typename Builder, typename Input, typename Shape>
void process(bool prove_mode, char **argv, const Shape &shape, std::size_t npublic, std::size_t nprivate) {
    Input data;
    data.instance = read_hex(argv[3], npublic);
    Builder b(shape);
    if (prove_mode) {
        data.secret = read_hex(argv[4], nprivate);
        const auto bytes = prove(b, data);
        std::ofstream out(argv[5], std::ios::binary);
        if (!out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()) || !out.flush())
            throw std::runtime_error("Unable to write proof");
    } else {
        std::ifstream in(argv[4], std::ios::binary | std::ios::ate);
        const auto n = in.tellg();
        if (n <= 0 || n > std::streamoff(32 * 1024 * 1024)) throw std::runtime_error("Invalid proof length");
        bytes proof(static_cast<std::size_t>(n));
        in.seekg(0);
        if (!in.read(reinterpret_cast<char*>(proof.data()), n) || !verify(b, data, proof))
            throw std::runtime_error("Invalid native Keccak proof");
    }
}
}

int main(int argc, char **argv) {
    try {
        const bool prove_mode = argc == 6 && std::string_view(argv[1]) == "prove";
        if (!prove_mode && !(argc == 5 && std::string_view(argv[1]) == "verify"))
            throw std::invalid_argument("Usage: blueprint_ethereum_l1_native_keccak prove PLAN PUBLIC.hex WITNESS.hex PROOF | verify PLAN PUBLIC.hex PROOF");
        std::ifstream plan(argv[2]);
        std::string kind;
        if (!(plan >> kind)) throw std::invalid_argument("Missing Keccak circuit specification");
        if (kind == "pair") {
            using pair_builder = circuit_builder<field, ethereum_l1_keccak_pair, ethereum_keccak_pair_size>;
            using pair_input = ethereum_l1_keccak_pair<field, GenerationStage::ASSIGNMENT>::input_type;
            std::size_t capacity;
            std::string extra;
            if (!(plan >> capacity) || (plan >> extra)) throw std::invalid_argument("Invalid paired Keccak plan");
            ethereum_keccak_pair_size s(capacity);
            process<pair_builder, pair_input>(prove_mode, argv, s, 2 * s.stride(), s.bank());
        } else {
            const auto shape = read_shape(argv[2]);
            process<builder, input>(prove_mode, argv, shape, shape.public_bytes, shape.private_bytes);
        }
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
