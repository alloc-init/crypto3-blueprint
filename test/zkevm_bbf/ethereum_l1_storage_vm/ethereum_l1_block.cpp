#include <fstream>
#include <iostream>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>

int main(int argc, char **argv) {
    using namespace nil::blueprint::bbf;
    const std::string_view mode = argc > 1 ? argv[1] : "";
    const bool prove = mode == "prove" || mode == "prove-call-settlement";
    const bool call = mode == "prove-call-settlement" || mode == "verify-call-settlement";
    if (argc != 6 || (!prove && !call && mode != "verify")) {
        std::cerr << "Usage: blueprint_ethereum_l1_block {prove|verify|prove-call-settlement|verify-call-settlement}"
                     " BLOCK.json PARENT_HASH BLOCK_HASH PROOF.bin\n";
        return 2;
    }
    try {
        std::ifstream input(argv[2]);
        if (!input) throw std::runtime_error("Unable to open the public block data");
        const auto data = read_ethereum_l1_block(input);
        const auto parent = ethereum_block_identity(argv[3]), child = ethereum_block_identity(argv[4]);
        constexpr std::uint64_t ethereum_mainnet_chain_id = 1;
        const auto verify = call ? verify_ethereum_l1_call_settlement : verify_ethereum_l1_block;
        if (prove) {
            const auto generate = call ? prove_ethereum_l1_call_settlement : prove_ethereum_l1_block;
            const auto proof = generate(data, parent, child, ethereum_mainnet_chain_id);
            if (!verify(data, parent, child, ethereum_mainnet_chain_id, proof))
                throw std::runtime_error("Generated proof failed verification");
            std::ofstream out(argv[5], std::ios::binary);
            if (!out.write(reinterpret_cast<const char *>(proof.data()), proof.size()) || !out.flush())
                throw std::runtime_error("Unable to write the proof");
            std::cout << "Wrote and verified " << proof.size() << " proof bytes\n";
        } else {
            std::ifstream in(argv[5], std::ios::binary | std::ios::ate);
            if (!in) throw std::runtime_error("Unable to open the proof");
            const auto length = in.tellg();
            if (length <= 0 || length > std::streamoff(ethereum_l1_proof_detail::max_proof_bytes))
                throw std::runtime_error("Invalid Ethereum L1 proof length");
            ethereum_rlp::bytes proof(static_cast<std::size_t>(length));
            in.seekg(0);
            if (!in.read(reinterpret_cast<char *>(proof.data()), length))
                throw std::runtime_error("Unable to read the proof");
            if (!verify(data, parent, child, ethereum_mainnet_chain_id, proof))
                throw std::runtime_error("Ethereum L1 block verification failed");
            std::cout << (call ? "Verified Ethereum L1 call settlement " : "Verified Ethereum L1 block ") << argv[4] << '\n';
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
