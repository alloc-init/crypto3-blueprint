#define BOOST_TEST_MODULE blueprint_zkevm_keccak_f1600

#include <cstddef>
#include <cstdint>
#include <numeric>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/keccak_f1600.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    using field = nil::crypto3::algebra::fields::babybear;
    using value_type = field::value_type;
    using policy = nil::crypto3::hashes::detail::keccak_1600_policy<256>;
    using reference = nil::crypto3::hashes::detail::keccak_1600_impl<policy>;
    using assignment_table = nil::crypto3::zk::snark::plonk_assignment_table<field>;
    using permutation_layout = zkevm_small_field::keccak_f1600<field, GenerationStage::CONSTRAINTS>;
    using permutation_witness = zkevm_small_field::keccak_f1600<field, GenerationStage::ASSIGNMENT>;

    constexpr std::size_t input_rows = policy::word_bits;
    constexpr std::size_t total_rows = input_rows + permutation_layout::rows;

    template<GenerationStage stage>
    auto allocate_input(context<field, stage> &context, const policy::state_type &lanes) {
        using permutation = zkevm_small_field::keccak_f1600<field, stage>;
        typename permutation::input_type input;
        for (std::size_t lane = 0; lane < lanes.size(); ++lane) {
            for (std::size_t bit = 0; bit < policy::word_bits; ++bit) {
                typename permutation::TYPE cell{};
                if constexpr (stage == GenerationStage::ASSIGNMENT) {
                    cell = (lanes[lane] >> bit) & 1u;
                }
                context.allocate(cell, lane, bit, column_type::witness);
                input[lane][bit] = cell;
            }
        }
        return input;
    }
}

BOOST_AUTO_TEST_CASE(keccak_f1600_matches_reference_and_constrains_output) {
    std::vector<std::size_t> columns(permutation_layout::witness_columns);
    std::iota(columns.begin(), columns.end(), 0);

    assignment_table assignment(permutation_layout::witness_columns, 0, 0, 0);
    context<field, GenerationStage::CONSTRAINTS> layout(assignment.get_description(), total_rows);
    auto permutation_context = layout.subcontext(columns, input_rows, permutation_layout::rows);
    const permutation_layout permutation(permutation_context, allocate_input(layout, {}));
    const auto constraints = layout.get_constraints();
    const auto copies = layout.get_copy_constraints();

    auto satisfies = [&] {
        for (const auto &[rows, expressions] : constraints) {
            for (auto row : rows) {
                for (const auto &[expression, name] : expressions) {
                    if (!expression.evaluate(row, assignment).is_zero()) {
                        return false;
                    }
                }
            }
        }
        for (const auto &copy : copies) {
            if (assignment.witness(copy.first.index, copy.first.rotation) !=
                assignment.witness(copy.second.index, copy.second.rotation)) {
                return false;
            }
        }
        return true;
    };

    policy::state_type patterned{};
    for (std::size_t lane = 0; lane < patterned.size(); ++lane) {
        patterned[lane] = UINT64_C(0x9e3779b97f4a7c15) * (lane + 1);
    }
    for (auto input : {policy::state_type{}, patterned}) {
        context<field, GenerationStage::ASSIGNMENT> witness(assignment, total_rows);
        auto witness_context = witness.subcontext(columns, input_rows, permutation_witness::rows);
        const permutation_witness witness_permutation(witness_context, allocate_input(witness, input));
        reference::permute(input);

        for (std::size_t lane = 0; lane < input.size(); ++lane) {
            std::uint64_t result = 0;
            for (std::size_t bit = 0; bit < policy::word_bits; ++bit) {
                const auto actual = permutation.output[lane][bit].evaluate(0, assignment);
                BOOST_REQUIRE(actual == value_type(0) || actual == value_type(1));
                result |= static_cast<std::uint64_t>(actual == value_type(1)) << bit;
            }
            BOOST_CHECK_EQUAL(result, input[lane]);
        }
        BOOST_REQUIRE(satisfies());
    }

    // Bit 0's final round result sits at the end of the first 25-row group.
    auto &output_zero = assignment.witness(0, input_rows + policy::rounds);
    output_zero = 1 - output_zero;
    BOOST_CHECK(!satisfies());
}
