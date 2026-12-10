#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <vector>

#include <nil/crypto3/algebra/curves/secp_k1.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_rlp.hpp>

namespace nil::blueprint::bbf {
    using ethereum_address = std::array<std::uint8_t, 20>;

    enum class ethereum_paris_profile { eth_transfer, erc20_approve };

    struct ethereum_paris_transfer {
        ethereum_rlp::digest parent_hash, block_hash, parent_state_root, state_root;
        ethereum_address sender, recipient, beneficiary;
        std::uint64_t nonce, gas_limit;
        ethereum_rlp::integer value, effective_gas_price, base_fee, max_fee_per_gas;
        std::uint64_t gas_used;
        ethereum_rlp::bytes calldata;
    };

    namespace ethereum_paris_detail {
        using namespace ethereum_rlp;

        template<std::size_t N>
        std::array<std::uint8_t, N> fixed_string(view encoded) {
            const auto payload = string_value(encoded);
            if (payload.size() != N) throw std::invalid_argument("Invalid width in Ethereum block or transaction");
            std::array<std::uint8_t, N> out{};
            std::copy(payload.begin(), payload.end(), out.begin());
            return out;
        }

        inline std::uint64_t uint64(view encoded) {
            return static_cast<std::uint64_t>(uint_value(encoded, 8));
        }

        struct header {
            digest previous, state, transactions, receipts;
            ethereum_address beneficiary;
            std::array<std::uint8_t, 256> bloom;
            std::uint64_t number, gas_limit, gas_used, timestamp;
            integer base_fee;
        };

        // This profile takes a post-Merge Paris parent as its trusted anchor.
        inline header parse_header(view encoded) {
            const auto fields = split_list(encoded);
            if (fields.size() != 16) throw std::invalid_argument("Expected a 16-field Paris execution header");
            static const auto empty_ommers = keccak(bytes{0xc0});
            if (fixed_string<32>(fields[1]) != empty_ommers || uint_value(fields[7]) != 0 ||
                fixed_string<8>(fields[14]) != std::array<std::uint8_t, 8>{} ||
                string_value(fields[12]).size() > 32)
                throw std::invalid_argument("Invalid Paris ommers, difficulty, nonce or extra data");
            fixed_string<32>(fields[13]); // prevRandao is supplied by consensus.
            const auto bloom = fixed_string<256>(fields[6]);
            header out{fixed_string<32>(fields[0]), fixed_string<32>(fields[3]), fixed_string<32>(fields[4]),
                       fixed_string<32>(fields[5]), fixed_string<20>(fields[2]),
                       bloom,
                       uint64(fields[8]), uint64(fields[9]), uint64(fields[10]), uint64(fields[11]),
                       uint_value(fields[15])};
            if (out.gas_limit < 5000 || out.gas_limit > std::numeric_limits<std::int64_t>::max() ||
                out.gas_used > out.gas_limit)
                throw std::invalid_argument("Invalid Ethereum header gas limits");
            return out;
        }

        inline integer child_base_fee(const header &parent) {
            const auto target = parent.gas_limit / 2;
            if (parent.gas_used == target) return parent.base_fee;
            if (parent.gas_used > target) {
                const integer delta = parent.base_fee * (parent.gas_used - target) / target / 8;
                return parent.base_fee + std::max(integer(1), delta);
            }
            return parent.base_fee - parent.base_fee * (target - parent.gas_used) / target / 8;
        }

        // RLP(0) = 0x80. The single leaf's even-length compact path is 0x20,0x80.
        inline digest singleton_trie_root(view value) {
            return keccak(encode_list({encode_bytes(bytes{0x20, 0x80}), encode_bytes(value)}));
        }

        inline bytes typed_payload(unsigned type, bytes payload) {
            if (type) payload.insert(payload.begin(), static_cast<std::uint8_t>(type));
            return payload;
        }

        inline bytes successful_transfer_receipt(unsigned type) {
            return typed_payload(type, encode_list({encode_uint(1), encode_uint(21000),
                                                    encode_bytes(bytes(256, 0)), encode_list({})}));
        }

        inline ethereum_address recover(const digest &message, const integer &r, const integer &s, unsigned parity) {
            using curve = nil::crypto3::algebra::curves::secp256k1;
            using fp = curve::base_field_type::value_type;
            using fr = curve::scalar_field_type::value_type;
            using point = curve::g1_type<>::value_type;
            using word = curve::scalar_field_type::integral_type;
            static const integer n("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
            if (parity > 1 || r <= 0 || r >= n || s <= 0 || s > n / 2)
                throw std::invalid_argument("Invalid Ethereum secp256k1 signature scalars");
            // Ethereum yParity selects one of the two points with x = r. The
            // secp256k1 group has cofactor one, so every finite point is in G1.
            auto to_word = [](view data) {
                word result = 0;
                for (auto byte : data) result = (result << 8) | byte;
                return result;
            };
            const auto signature_r = to_word(big_endian(r));
            const fp x{signature_r};
            const auto square = x * x * x + 7;
            if (!square.is_square()) throw std::invalid_argument("Signature r has no secp256k1 point");
            auto y = square.sqrt();
            if (static_cast<unsigned>(y.to_integral() & 1) != parity) y = -y;
            const auto inverse = fr(signature_r).inversed();
            const auto z = fr(to_word(message));
            const auto recovered = point(x, y) * (fr(to_word(big_endian(s))) * inverse) - point::one() * (z * inverse);
            if (recovered.is_zero()) throw std::invalid_argument("Signature recovered the point at infinity");
            const auto pub = recovered.to_affine();
            std::array<std::uint8_t, 64> uncompressed{};
            for (std::size_t i = 0; i < 32; ++i) {
                uncompressed[31-i] = static_cast<std::uint8_t>((pub.X.to_integral() >> (8*i)) & 255);
                uncompressed[63-i] = static_cast<std::uint8_t>((pub.Y.to_integral() >> (8*i)) & 255);
            }
            const auto hashed = keccak(uncompressed);
            ethereum_address sender;
            std::copy_n(hashed.begin() + 12, sender.size(), sender.begin());
            return sender;
        }

        inline void authenticate_transfer(view raw, std::uint64_t chain_id, unsigned type, ethereum_paris_transfer &out,
                                          ethereum_paris_profile profile = ethereum_paris_profile::eth_transfer) {
            const auto fields = split_list(type ? raw.subspan(1) : raw);
            const std::size_t arity = type == 2 ? 12 : (type == 1 ? 11 : 9);
            if (fields.size() != arity) throw std::invalid_argument("Unexpected signed Ethereum transaction field count");
            std::size_t pos = 0;
            if (type && uint_value(fields[pos++]) != chain_id)
                throw std::invalid_argument("Ethereum transaction belongs to a different chain");
            out.nonce = uint64(fields[pos++]);
            if (out.nonce == std::numeric_limits<std::uint64_t>::max())
                throw std::invalid_argument("Sender nonce cannot increment under EIP-2681");
            const integer priority = type == 2 ? uint_value(fields[pos++]) : integer(0);
            out.max_fee_per_gas = uint_value(fields[pos++]);
            if (out.max_fee_per_gas < priority || out.max_fee_per_gas < out.base_fee)
                throw std::invalid_argument("Ethereum transaction cannot cover the required fees");
            out.effective_gas_price = out.max_fee_per_gas;
            if (type == 2) out.effective_gas_price = std::min(out.max_fee_per_gas, integer(out.base_fee + priority));
            out.gas_limit = uint64(fields[pos++]);
            out.recipient = fixed_string<20>(fields[pos++]);
            out.value = uint_value(fields[pos++]);
            const auto calldata = string_value(fields[pos++]);
            out.calldata.assign(calldata.begin(), calldata.end());
            if (out.gas_limit < 21000 || (profile == ethereum_paris_profile::eth_transfer && !calldata.empty()))
                throw std::invalid_argument("Expected an Ethereum transfer with empty calldata and sufficient gas");
            if (type && !split_list(fields[pos++]).empty())
                throw std::invalid_argument("This transfer profile requires an empty access list");
            const auto destination = from_big_endian(out.recipient);
            if (destination >= 1 && destination <= 9)
                throw std::invalid_argument("Destination is a Paris precompile");
            std::vector<bytes> unsigned_fields;
            for (std::size_t i = 0; i < pos; ++i)
                unsigned_fields.emplace_back(fields[i].begin(), fields[i].end());
            integer v = uint_value(fields[pos++]);
            if (type == 0 && (v == 27 || v == 28)) {
                v -= 27;
            } else if (type == 0) {
                v -= integer(chain_id) * 2 + 35;
                unsigned_fields.push_back(encode_uint(chain_id));
                unsigned_fields.push_back(encode_uint(0));
                unsigned_fields.push_back(encode_uint(0));
            }
            if (v != 0 && v != 1) throw std::invalid_argument("Invalid Ethereum signature chain ID or y parity");
            const auto hash = keccak(typed_payload(type, encode_list(unsigned_fields)));
            out.sender = recover(hash, uint_value(fields[pos]), uint_value(fields[pos+1]), static_cast<unsigned>(v));
        }

        // The supported contract call emits Approval(owner, spender, amount).
        // Recreate its log and bloom from the signed ABI call and recovered sender.
        inline bytes approval_receipt(const ethereum_paris_transfer &tx, unsigned type, const header &child) {
            static constexpr std::array<std::uint8_t, 4> selector{0x09, 0x5e, 0xa7, 0xb3};
            const view calldata = tx.calldata;
            if (tx.value != 0 || calldata.size() != 68 || !std::ranges::equal(calldata.first(4), selector) ||
                !std::ranges::all_of(calldata.subspan(4, 12), [](auto b) { return b == 0; }))
                throw std::invalid_argument("Expected a nonpayable ERC20 approve(address,uint256) call");
            std::uint64_t intrinsic = 21000;
            for (auto byte : calldata) intrinsic += byte == 0 ? 4 : 16;
            if (child.gas_used < intrinsic || child.gas_used > tx.gas_limit)
                throw std::invalid_argument("Gas used is outside the signed transaction budget");
            constexpr std::string_view event = "Approval(address,address,uint256)";
            const auto signature = keccak(view(reinterpret_cast<const std::uint8_t *>(event.data()), event.size()));
            digest owner{};
            std::copy(tx.sender.begin(), tx.sender.end(), owner.begin() + 12);
            const view spender = calldata.subspan(4, 32);
            std::array<std::uint8_t, 256> bloom{};
            for (view element : {view(tx.recipient), view(signature), view(owner), spender}) {
                auto hash = keccak(element);
                for (std::size_t i = 0; i < 6; i += 2) {
                    const auto bit = ((std::size_t(hash[i]) << 8) | hash[i + 1]) & 2047;
                    bloom[255 - bit / 8] |= std::uint8_t(1u << (bit % 8));
                }
            }
            if (bloom != child.bloom) throw std::invalid_argument("Approval log bloom differs from the block");
            auto topics = encode_list({encode_bytes(signature), encode_bytes(owner), encode_bytes(spender)});
            auto log = encode_list({encode_bytes(tx.recipient), topics, encode_bytes(calldata.last(32))});
            return typed_payload(type, encode_list({encode_uint(1), encode_uint(child.gas_used),
                                                    encode_bytes(bloom), encode_list({log})}));
        }
    }

    // Public verification: trusted chain/fork context and expected block identities
    // are supplied by the verifier. Return only authenticated inputs to the state proof.
    inline ethereum_paris_transfer validate_ethereum_paris_transfer(
        ethereum_rlp::view parent_rlp, ethereum_rlp::view child_rlp,
        ethereum_rlp::view signed_tx, ethereum_rlp::view receipt,
        const ethereum_rlp::digest &expected_parent_hash, const ethereum_rlp::digest &expected_child_hash,
        std::uint64_t chain_id, ethereum_paris_profile profile = ethereum_paris_profile::eth_transfer) {
        using namespace ethereum_paris_detail;
        if (keccak(parent_rlp) != expected_parent_hash || keccak(child_rlp) != expected_child_hash)
            throw std::invalid_argument("Ethereum header hash disagrees with the expected block identity");
        const auto parent = parse_header(parent_rlp);
        const auto child = parse_header(child_rlp);
        // On mainnet the terminal PoW block was 15,537,393. Shanghai introduced
        // withdrawals (and their state effects) at timestamp 1,681,338,455.
        if (chain_id == 1 && (parent.number < 15537394 || child.timestamp >= 1681338455))
            throw std::invalid_argument("Ethereum mainnet block is outside this Paris execution profile");
        const auto gas_delta = std::max(parent.gas_limit, child.gas_limit) - std::min(parent.gas_limit, child.gas_limit);
        if (child.previous != expected_parent_hash || parent.number == std::numeric_limits<std::uint64_t>::max() ||
            child.number != parent.number + 1 || child.timestamp <= parent.timestamp ||
            gas_delta >= parent.gas_limit / 1024 || child.base_fee != child_base_fee(parent))
            throw std::invalid_argument("Invalid Ethereum Paris parent/child transition");
        if (signed_tx.empty()) throw std::invalid_argument("Missing signed Ethereum transaction");
        const unsigned type = signed_tx.front() >= 0xc0 ? 0u : unsigned(signed_tx.front());
        if (signed_tx.front() < 0xc0 && type != 1 && type != 2)
            throw std::invalid_argument("Unsupported Ethereum transaction envelope");
        if (child.transactions != singleton_trie_root(signed_tx) || child.receipts != singleton_trie_root(receipt))
            throw std::invalid_argument("Ethereum block does not commit to this one successful transfer and receipt");
        ethereum_paris_transfer out{};
        out.parent_hash = expected_parent_hash;
        out.block_hash = expected_child_hash;
        out.parent_state_root = parent.state;
        out.state_root = child.state;
        out.beneficiary = child.beneficiary;
        out.base_fee = child.base_fee;
        out.gas_used = child.gas_used;
        authenticate_transfer(signed_tx, chain_id, type, out, profile);
        if (profile == ethereum_paris_profile::eth_transfer) {
            if (child.bloom != std::array<std::uint8_t, 256>{} || child.gas_used != 21000 ||
                !std::ranges::equal(receipt, successful_transfer_receipt(type)))
                throw std::invalid_argument("Invalid transfer gas, bloom or receipt");
        } else if (!std::ranges::equal(receipt, approval_receipt(out, type, child))) {
            throw std::invalid_argument("ERC20 approval receipt differs from the authenticated call");
        }
        if (out.gas_limit > child.gas_limit)
            throw std::invalid_argument("Ethereum transaction gas limit exceeds the block gas pool");
        return out;
    }
}
