#pragma once

#include <array>
#include <cstddef>
#include <span>
#include <type_traits>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_trie_hash.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    // All input cells must already be constrained to bytes. Fixed framing bytes
    // can also be supplied as constants. The output is a canonical big-endian digest.
    template<typename FieldType, GenerationStage stage>
    class nil_poseidon_bytes : public generic_component<FieldType, stage> {
        static_assert(std::is_same_v<FieldType, nil_poseidon::field_type>);
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;

    public:
        using typename base::TYPE;
        static constexpr std::size_t width = nil_poseidon::width;
        static constexpr std::size_t witness_columns = 2 * width;
        static constexpr std::size_t constant_columns = width;
        using digest_type = std::array<TYPE, 32>;
        digest_type digest;

    private:
        std::size_t row = 0;
        using state_type = std::array<TYPE, width>;
        // Node framing mixes fixed SSZ bytes with previously allocated byte cells.
        // Copy witness cells locally so the hash gates only use adjacent rows.
        TYPE local(const TYPE &source, std::size_t col, std::size_t target_row) {
            TYPE cell;
            if constexpr (stage == GenerationStage::ASSIGNMENT) {
                cell = source;
            }
            this->allocate(cell, col, target_row);
            if constexpr (stage == GenerationStage::CONSTRAINTS) {
                using var = typename TYPE::variable_type;
                if (crypto3::zk::snark::expression_is_variable_visitor<var>::is_var(source)) {
                    this->copy_constrain(cell, source);
                } else {
                    this->constrain(cell - source);
                }
            }
            return cell;
        }

        TYPE compress(const std::array<TYPE, nil_poseidon::rate> &frame) {
            const auto &parameters = nil_poseidon::constants();
            state_type state;
            state[0] = local(TYPE(0), 0, row);
            for (std::size_t i = 1; i < width; ++i) {
                state[i] = local(frame[i - 1], i, row);
            }
            for (std::size_t round = 0; round < nil_poseidon::rounds; ++round) {
                state_type nonlinear;
                for (std::size_t i = 0; i < width; ++i) {
                    TYPE constant = parameters.round_constants[round][i];
                    this->allocate(constant, i, row, column_type::constant);
                    TYPE x = state[i] + constant;
                    if (nil_poseidon::is_full_round(round) || i == 0) {
                        TYPE square = x * x;
                        nonlinear[i] = square * square * x;
                    } else {
                        nonlinear[i] = x;
                    }
                    this->allocate(nonlinear[i], width + i, row);
                }
                ++row;
                for (std::size_t i = 0; i < width; ++i) {
                    TYPE mixed = TYPE(0);
                    for (std::size_t j = 0; j < width; ++j) {
                        mixed += nonlinear[j] * parameters.mds_matrix[i][j];
                    }
                    this->allocate(mixed, i, row);
                    state[i] = mixed;
                }
            }
            ++row;
            return state[0];
        }

        // Prove the unique canonical 32-byte big-endian representation in Fr.
        // The bytewise subtraction enforces digest <= p-1 even when the packed
        // witness would otherwise reduce to the same field element modulo p.
        digest_type digest_bytes(const TYPE &word) {
            digest_type result;
            TYPE previous_borrow = TYPE(0), sum = TYPE(0);
            typename FieldType::value_type weight = 1;
            const auto limit = FieldType::modulus - 1;
            for (std::size_t i = 0; i < result.size(); ++i, ++row) {
                const auto max_byte = static_cast<unsigned>((limit >> (8 * i)) & 255);
                TYPE byte, gap, borrow;
                if constexpr (stage == GenerationStage::ASSIGNMENT) {
                    const auto value = static_cast<int>((word.to_integral() >> (8 * i)) & 255);
                    const int difference = static_cast<int>(max_byte) - value - (previous_borrow == 1 ? 1 : 0);
                    byte = value;
                    borrow = difference < 0 ? 1 : 0;
                    gap = difference < 0 ? difference + 256 : difference;
                }
                this->allocate(byte, 0, row);
                this->allocate(gap, 1, row);
                this->allocate(borrow, 2, row);
                this->lookup(byte, "byte_range_table/full");
                this->lookup(gap, "byte_range_table/full");
                this->constrain(borrow * (borrow - 1));
                this->constrain(TYPE(max_byte) - byte - previous_borrow + 256 * borrow - gap);
                previous_borrow = borrow;
                sum += byte * weight;
                this->allocate(sum, 3, row);
                weight *= 256;
                result[31 - i] = byte;
            }
            this->constrain(previous_borrow);
            this->copy_constrain(sum, word);
            return result;
        }

        digest_type hash_bytes(std::span<const TYPE> encoded) {
            auto pack = [&](std::size_t start, std::size_t count) {
                TYPE packed = TYPE(0);
                for (std::size_t j = 0; j < nil_poseidon::chunk_bytes; ++j) {
                    packed *= 256;
                    if (j < count) {
                        packed += local(encoded[start + j], j, row);
                    }
                }
                this->allocate(packed, nil_poseidon::chunk_bytes, row++);
                return packed;
            };
            auto word = nil_poseidon::hash_frames<TYPE>(encoded.size(), pack,
                [&](const auto &frame) { return compress(frame); });
            return digest_bytes(word);
        }

    public:
        nil_poseidon_bytes(context_type &context, std::span<const TYPE> encoded) : base(context, false) {
            if (encoded.empty()) {
                for (std::size_t i = 0; i < digest.size(); ++i) {
                    digest[i] = local(TYPE(0), i, 0);
                }
            } else {
                digest = hash_bytes(encoded);
            }
        }

        static std::size_t get_rows(std::size_t byte_length) {
            if (byte_length == 0) {
                return 1;
            }
            const auto words = (byte_length + nil_poseidon::chunk_bytes - 1) / nil_poseidon::chunk_bytes;
            // The first frame holds 16 words. Subsequent frames carry the previous digest and 15 words.
            const auto extra = words > nil_poseidon::rate ? words - nil_poseidon::rate : 0;
            const auto frames = (words != 0) + (extra + nil_poseidon::rate - 2) / (nil_poseidon::rate - 1);
            return words + frames * (nil_poseidon::rounds + 1) + 32;
        }
    };
}
