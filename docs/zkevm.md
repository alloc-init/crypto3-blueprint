# EVM++ execution, Ethereum L1 and Nil block proofs

Blueprint proves EVM++ instructions over BabyBear and Nil SSZ block bodies and state paths over BN254 Fr. The Nil replay interfaces use Go node revision `d67cbbe`. Bytecode IDs are local to an execution witness. A full block proof also needs to bind the code hash of each executed account, the execution inputs and outcomes, and the complete state transition to the claimed block.

## Reusable native verifier for Ethereum L1 storage writes

The same native Blueprint interpreter checks two Ethereum mainnet Paris blocks. Each contains one type-2 ERC-20 approval that changes an allowance from zero to `2²⁵⁶ − 1`. The two contracts have different runtime bytecode, instruction paths and storage tries.

| Block | Runtime bytes | Executed instructions | Receipt gas | Storage insertion | Files |
|---|---:|---:|---:|---|---|
| 15,761,305 | 2,183 | 208 | 46,568 | Split a leaf belonging to another key | [Statement](../test/zkevm_bbf/data/ethereum_l1_storage/statement.json) · [Proof](../test/zkevm_bbf/data/ethereum_l1_storage/mainnet.reusable.proof) |
| 15,762,523 | 6,531 | 211 | 46,581 | Insert under an empty branch child | [Statement](../test/zkevm_bbf/data/ethereum_l1_storage/15762523/statement.json) · [Proof](../test/zkevm_bbf/data/ethereum_l1_storage/15762523/mainnet.reusable.proof) |

| Saved proof | Components | Bytes | SHA-256 |
|---|---:|---:|---|
| 15,761,305 | 30 | 42,324,832 | `c1eb8b722288f6051ea3069abc7ee6092c2fc3f3ac41d06961bcedb5a87f5047` |
| 15,762,523 | 29 | 41,063,459 | `f61cffbb711464d6e8db6077195de1b628ef9d43f1fd2ed08e531ec0718c3431` |

Supply the expected statement and proof bundle to the verifier. The statement binds the parent and child block hashes, both state roots, contract, slot and old and new storage values. The proof bundle carries the public headers, signed transaction, receipt, runtime bytecode, node digests, branch geometry and three account summaries. The verifier hashes and checks the public block data, recovers the signer and disassembles the whole contract into an instruction table. The program counter, stack, memory and sequence of executed instructions are private circuit assignments. Unopened trie children are also prover inputs. [Public block checks](../test/zkevm_bbf/ethereum_l1_storage_vm/paris_block.py) · [Disassembler and public tables](../test/zkevm_bbf/ethereum_l1_storage_vm/reusable_catalogue.py)

The execution circuit fetches each instruction from that table at its private program counter. Its gates constrain stack and memory transitions, branches, gas, the two mapping hashes, the single storage write and the receipt log. A native Keccak proof checks both 64-byte mapping preimages and the digest values that the interpreter reads. A second fixed arithmetic circuit checks nonce, affordability and fee settlement against the authenticated account balances. Fixed-capacity native Keccak circuits hash the old and new RLP trie nodes, sharing private bytes for unchanged children. The verifier links the resulting digests up to the two state roots. [Interpreter](../test/zkevm_bbf/ethereum_l1_storage_vm/reusable_execution.py) · [Settlement](../test/zkevm_bbf/ethereum_l1_storage_vm/paris_settlement.py) · [Trie constraints](../test/zkevm_bbf/ethereum_l1_storage_vm/native_state.py)

The supported class is a successful, single-frame Paris approval with an empty access list, two mapping hashes, one cold zero-to-nonzero write and one `LOG3`. The mainnet block height and timestamp delimit the Paris fork. The interpreter has 256 instruction rows, 24 stack entries, eight aligned memory words and an 8,192-entry public lookup table. The verifier rejects executions outside the implemented instruction and operand ranges. Keccak uses three circuit sizes for pairs of trie messages of up to one, two or four rate blocks each. Both block statements use this same circuit family. [Ethereum fork history](https://ethereum.org/ethereum-forks/) · [Shanghai activation](https://eips.ethereum.org/EIPS/eip-6953)

The Placeholder execution verification key is identical for the two proofs. Its constraint-system and parameter hash is `e225bd5044e5497a288a9f740693b2a3abcdd76b9710bd221df994721a3785a1`, and its fixed-column commitment is `e054a9d22cc8306b31bc93fbbe8ab1bf84181fb34daf64c7b703509419309385`. The native verifier prints both values.

From the Core repository root, build the three native backends with a C++23 compiler. Use a Python 3.9 or newer environment with `py-evm==0.10.0b4` installed. CTest verifies both stored proof bundles offline using their public statements. It compares the execution and Keccak verification keys across blocks and checks that the verifier rejects a swapped block statement, a transplanted execution proof and an altered allowance. [Two-block regression](../test/zkevm_bbf/ethereum_l1_reusable_block.py)

```sh
cmake -S . -B build -DBUILD_TESTS=ON
cmake --build build --target blueprint_ethereum_l1_reusable_execution blueprint_ethereum_l1_execution_path blueprint_ethereum_l1_native_keccak
ctest --test-dir build -R '^blueprint_zkevm_bbf_ethereum_l1_reusable_blocks$' --no-tests=error --output-on-failure
```

To verify the second block directly, pass its statement and stored proof to the test driver. To generate a fresh proof, also supply the archived witness.

```sh
tests=libs/blueprint/test/zkevm_bbf
tool="$tests/ethereum_l1_storage_vm/native_block.py"
block="$tests/data/ethereum_l1_storage/15762523"
python3 "$tool" verify "$block/statement.json" "$block/mainnet.reusable.proof" --bin-dir build/libs/blueprint --jobs 3
python3 "$tool" prove "$block/statement.json" block.proof --witness "$block/mainnet.json" --bin-dir build/libs/blueprint --jobs 3
```

## One Ethereum L1 contract call with a storage write

Ethereum mainnet block **15,761,305** contains one type-2 transaction to `0x2b64b33e20e9000592bcd9a9e43fd86aeaba25fe`. The caller approved spender `0x7a250d5630b4cf539739df2c5dacb4c659f2488d` for `2²⁵⁶ − 1`. The allowance was previously zero. The Paris EVM executed 208 instructions, emitted one `Approval` log and used 46,568 of the 70,167 gas authorized. The captured block can be replayed offline with py-evm using the parent account and storage proofs and contract bytecode. [Mainnet block](https://etherscan.io/block/15761305) · [Block and trie witness](../test/zkevm_bbf/data/ethereum_l1_storage/mainnet.json) · [Reference replay](../test/zkevm_bbf/data/ethereum_l1_storage/mainnet.py)

| Block data | Hex value |
| --- | --- |
| Parent state root | `62795830214139f83d4b67de2165789fc1763bf33b7b7444cf33ab1a1fa6b2df` |
| Final state root | `695f9c990f3ade3252ae0bbddaa525212eb4de25c05469856ce2951dc2656faf` |
| Storage slot written | `01bd6e1e4cb33c9705d92a176400cacc7d077043a794c5f86552dd52d8d480a5` |

### Verify the original fixed-path native proof

The native verifier takes the [statement](../test/zkevm_bbf/data/ethereum_l1_storage/statement.json) and the [Blueprint proof](../test/zkevm_bbf/data/ethereum_l1_storage/mainnet.native.proof). The statement encodes 244 bytes covering the parent and child block hashes, both state roots, the contract address, the storage slot and its two values. The verifier ships with a [public Paris block profile](../test/zkevm_bbf/ethereum_l1_storage_vm/paris_15761305.json) and a [fixed execution circuit](../test/zkevm_bbf/ethereum_l1_storage_vm/paris_15761305.circuit.gz). It checks the signed transaction, header, receipt and their trie roots using the public block data. It requires neither an instruction trace nor an account or storage trie witness.

The proof has 29 components. A BN254 Blueprint circuit constrains the 208 reached instructions, the two mapping-hash inputs, the storage write, the receipt log, gas usage, nonce increment and fee settlement. Two native BabyBear Keccak proofs bind the mapping hashes to EVM memory and the runtime bytecode to the recipient account. Another 26 native Keccak proofs check the state transition. Each branch hashes its old and new RLP encodings using shared private bytes for the untouched children. At the point of insertion, the circuit checks the old leaf belongs to a different key and preserves that key and its value in the new branch. The verifier links the node digests through the contract's storage root and the three touched accounts to both block state roots. [Execution constraints](../test/zkevm_bbf/ethereum_l1_storage_vm/native_execution.py) · [State constraints](../test/zkevm_bbf/ethereum_l1_storage_vm/native_state.py) · [Native Keccak circuit](../include/nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_native_keccak.hpp)

The circuit is specialized to this block's signed transaction, runtime bytecode and execution path. The verifier checks each component separately. The bundle exposes intermediate node hashes, branch occupancy and the three accounts' before-and-after nonces and balances. Unopened sibling references and the retained leaf's private bytes are prover inputs. The saved proof is 41,095,095 bytes with SHA-256 `422fd0af1c491b6d1f4304d24700ee8e1b3c46fbf628659cf6565726a1430202`. [Block verifier](../test/zkevm_bbf/ethereum_l1_storage_vm/native_block.py) · [Isolated verification regression](../test/zkevm_bbf/ethereum_l1_native_block.py)

From the Core repository root, use Python with `py-evm==0.10.0b4` and build the two native backends. Verification runs offline.

```sh
cmake -S . -B build
cmake --build build --target blueprint_ethereum_l1_execution_path blueprint_ethereum_l1_native_keccak
bp=libs/blueprint
fixture="$bp/test/zkevm_bbf/data/ethereum_l1_storage"
tool="$bp/test/zkevm_bbf/ethereum_l1_storage_vm/native_block.py"
python3 "$tool" verify "$fixture/statement.json" "$fixture/mainnet.native.proof" --bin-dir build/libs/blueprint --jobs 3
```

To generate a new proof, supply the archive to the prover. To reproduce the fixed gates from the public bytecode and block data, run `check-template`.

```sh
python3 "$tool" prove "$fixture/statement.json" block.native.proof --fixed-path --witness "$fixture/mainnet.json" --bin-dir build/libs/blueprint --jobs 3
python3 "$bp/test/zkevm_bbf/ethereum_l1_storage_vm/native_execution.py" check-template
```

## One locally executed Ethereum L1 transaction

The Paris execution profile verifies a complete three-item RLP block containing a single successful ETH transfer with empty calldata. The sender and recipient have empty code. The sender, recipient and fee recipient must be distinct and already exist in both state tries. The transaction may have a gas limit above 21,000. The receipt and header must both account for exactly 21,000 gas. The verifier takes two independently chosen block hashes and a chain ID. For mainnet, the profile applies after the Merge and before Shanghai. Consensus authenticates the parent checkpoint, slot and block identity. [Block interface](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_block.hpp) · [Ethereum Paris specification](https://eips.ethereum.org/EIPS/eip-3675)

Verification has two required parts.

1. The public-data verifier checks the parent link, header transition, signed transaction, recovered sender, receipt, Bloom and both ordered trie roots. It checks all six public account paths against the pre-state and post-state roots and compares the unopened sibling subtrees along every path. This authenticates the three changed accounts and rules out any fourth account changing. The public block bundle therefore includes the full child block, parent header, receipt and both sets of account proofs. [Header and signature verification](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp) · [State verification](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_state.hpp)
2. A BN254 Placeholder proof checks the sender nonce, up-front affordability at the signed fee cap, value transfer, actual debit, beneficiary tip and base-fee burn. The circuit uses checked 256-bit integer arithmetic for wei. The verifier reconstructs all 48 public field elements from the authenticated inputs and checks the proof with a fixed circuit and FRI parameters. [Settlement circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/ethereum_l1_transfer.hpp) · [Prover and verifier](../include/nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp) · [Ethereum fee rules](https://eips.ethereum.org/EIPS/eip-1559)

**Ethereum mainnet block 16,899,880.** On March 24, 2023, its only transaction transferred 0.00504 ETH. The sender signed a gas limit of 60,000 and paid 588,000,000,000,000 wei for the 21,000 gas used. The base-fee burn was 516,935,030,934,000 wei and the fee recipient earned 71,064,969,066,000 wei. The archived sender, recipient and fee-recipient paths contain eight, eight and nine nodes on each side of the transition. A second RPC confirmed the parent and child hashes. An independent py-evm import from the parent witness reproduced the child. [Ethereum block](https://etherscan.io/block/16899880) · [Public block and state paths](../test/zkevm_bbf/data/ethereum_l1_transfer/mainnet.json) · [Serialized proof](../test/zkevm_bbf/data/ethereum_l1_transfer/mainnet.proof) · [Archive capture and replay](../test/zkevm_bbf/data/ethereum_l1_transfer/fetch_mainnet.py)

The additional test block was generated by py-evm from a synthetic checkpoint under chain ID 1. In a negative test, the beneficiary receives one extra wei and the account path, state root and header hash are all recomputed. The public paths verify and the settlement constraints reject the block. [Block fixture](../test/zkevm_bbf/data/ethereum_l1_transfer/block.json) · [Block regression](../test/zkevm_bbf/ethereum_l1_block.cpp)

Build and run from the Core repository root. The command-line tool uses mainnet chain ID 1.

```sh
cmake -S . -B build
cmake --build build --target blueprint_ethereum_l1_block
tool=build/libs/blueprint/blueprint_ethereum_l1_block
fixtures=libs/blueprint/test/zkevm_bbf/data/ethereum_l1_transfer
bundle="$fixtures/mainnet.json"
parent=f0e97e1cf7a7d7935d24be7746918ce2751ea81f7cd93c939ed482ece5f5091b
child=2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3
"$tool" verify "$bundle" "$parent" "$child" "$fixtures/mainnet.proof"
"$tool" prove "$bundle" "$parent" "$child" block.proof
"$tool" verify "$bundle" "$parent" "$child" block.proof
```

For the synthetic Paris block in `ethereum_l1_transfer/block.json`, a second Placeholder circuit reconstructs both state roots from three public addresses and six canonical account records. Eleven constrained Keccak-256 hashes derive the address paths, account leaves and root branches. The circuit also checks empty code, unchanged storage roots and unchanged recipient and beneficiary nonces. Both proofs derive their public account values from the same authenticated block. This circuit requires a trie with exactly three occupied root children, each a leaf. The historical mainnet block uses deeper account paths verified by the public-data verifier. Run `NIL_CO3_TEST_LAMBDA=64 blueprint_zkevm_bbf_ethereum_l1_state_commitment_test -- --proof` to reproduce the additional proof on the synthetic block. [Three-account state circuit](../include/nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_three_account_state.hpp) · [Proof regression](../test/zkevm_bbf/ethereum_l1_state_commitment.cpp)

## Strict whole-transaction comparison

The BN254 `nil_execution_block` circuit supports regular-shard blocks with zero inbound transactions, including blocks that forward proposal transactions. It hashes both 572-byte headers, proves the sharded parent link and consecutive heights, checks the node’s gas-price update, and equates the parent and child account roots. It proves empty inbound and receipt tries, zero logs Bloom, and the exact outbound trie and count. It binds each forwarded transaction’s SSZ bytes in proposal order. The circuit also checks the proposal’s parent height, main-chain hash and child-shard root. The node’s regular-shard block builder writes timestamp zero and an empty configuration root. [Block circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_execution_block.hpp) · [Header transition](../include/nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_execution_headers.hpp)

For verification, supply independent parent and child identities and the accepted proposal to `nil_execution_block_public_inputs`. The verifier checks the proposal’s parent identity and requires an empty proposed inbound list. In a Go regression, a proposal containing an external transaction with an invalid sequence number produced exactly the same stored block and hash as an empty proposal. Only the original proposal distinguishes them. The public column contains both block identities, the main-chain hash, the child-block trie root, the eight little-endian bytes of the proposal’s parent height, then the forwarded SSZ records. The verifier derives the child root from the ordered proposal hashes using two-byte big-endian shard IDs starting at one. Use the trusted key for the shard, gas-price scale, parent outbound count and forwarded record layouts. Proposal selection and source-shard authorization belong to consensus. [Verifier interface](../include/nil/blueprint/zkevm_bbf/loaders/nil_execution_block.hpp) · [Child trie](../include/nil/blueprint/zkevm_bbf/types/nil_child_blocks.hpp)

The block loader rejects an inbound delivery whose whole transaction cannot be verified under both sets of rules. These pinned Go fixtures each supply 30,000 gas. The EVM++ runner uses the same program, calldata and gas limit with a funded sender. The storage test also reads the initial slot from the Go parent state trie and checks its final value against the child trie. [Transaction comparison tests](../test/zkevm_bbf/nil_evmpp_entry.cpp)

| Transaction | EVM++ entry gas | EVM++ opcode gas | EVM++ total gas | Nil receipt gas |
| --- | ---: | ---: | ---: | ---: |
| Arithmetic with empty calldata | 21,000 | 11 | 21,011 | 11 |
| Replace an existing nonzero slot | 21,164 | 5,008 | 26,172 | 108 |

Both storage executions change the slot from `0x1234` to `0xfedcba`. EVM++ charges 5,000 gas for the storage write and Nil charges 100. A regular Nil external call has a separate account-authorization step and increments the recipient’s external sequence number. Nil deployment uses an explicit sharded destination while EVM++ dispatches transaction creation at a zero destination. The current adapter has no verified mapping for these transitions. The loader exposes the first rejected transaction index and an entry comparison. If a transaction appears in the stored block, omitting it from the witness fails the circuit’s header-root checks. [Entry comparison](../include/nil/blueprint/zkevm_bbf/loaders/nil_evmpp_entry.hpp) · [EVM++ transaction entry](../include/nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp) · [Nil external validation](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/execution/transactions.go)

Run `blueprint_zkevm_bbf_nil_execution_block_test -- --proof` to prove the node-generated forwarding block and its empty child. The forwarding block carries two distinct transactions. Its child commits to two child-shard hashes. The tests also exercise altered public inputs, reordered forwards, changed state and gas prices, and genuine incompatible internal, external and deployment blocks. [Regression tests](../test/zkevm_bbf/nil_execution_block.cpp) · [Pinned Go generator](../test/zkevm_bbf/data/nil_execution_block/generate.go)

## Bytecode and Keccak

| Consumer | Required lookup |
| --- | --- |
| Instruction fetch | `(2, pc, opcode, 1, code_id)` in `zkevm_bytecode` |
| Raw byte consumers, including the Keccak sponge | `(2, index, byte, code_id)` in `zkevm_bytecode_raw` |
| Authenticated code summary | `(1, code_id, length, digest[0..15])` in `keccak_bytecode_hashes` |

The tag is 0 for padding, 1 for a header and 2 for a byte. A nonzero code ID identifies one header and a contiguous sequence of indexed bytes. PUSH immediates have `is_opcode = 0` and remain addressable as raw bytes. An empty program finishes on its header. A 256-bit Keccak digest occupies sixteen big-endian 16-bit limbs. All possible limb values fit in BabyBear. An arbitrary 32-bit limb would require an additional encoding.

`zkevm_with_authenticated_bytecode` composes the bytecode and Keccak constraints in one proof. Each absorbed byte has a raw-byte lookup. The final length and digest are linked by code ID. The standalone witness-table configuration requires an external proof of its hash table. EVM++ uses Keccak for its bytecode summary. The pinned Nil node stores Poseidon over nonempty program bytes and all zeroes for empty code in its account. [Bytecode circuit](../include/nil/blueprint/zkevm_bbf/small_field/circuits/bytecode.hpp) · [Composition](../include/nil/blueprint/zkevm_bbf/small_field/circuits/bytecode_with_keccak.hpp) · [Nil code hash](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/types/code.go)

**Partial final word.** The small-field producer accepts bytes in message order. In the 19-byte example, lane 2 absorbs `b16 + 256*b17 + 65536*b18 + 2^24`. The last term is the Keccak delimiter. The final rate byte also receives the high padding bit. A message ending at a 136-byte boundary consumes a further block. These details belong inside the sponge. Callers pass exactly 19 bytes for this example. [Keccak producer](../include/nil/blueprint/zkevm_bbf/small_field/circuits/keccak.hpp)

**Runtime KECCAK256.** Set a runtime Keccak block budget and enable constrained read/write rows. For a nonempty memory slice, the opcode looks up the call ID, offset, first read counter, byte length and digest. The producer looks up successive memory reads and hashes their bytes, which binds the stack result to that particular read sequence. The zero-length path uses the empty digest. The execution registry enables this opcode when runtime Keccak is configured. [Opcode](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/keccak.hpp) · [Registry](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/zkevm_opcodes.hpp)

**Opcode list.** Use `opcode_to_number` for the EVM++ encoding and `get_opcode_implementations` for the executable set in a given small-field circuit. These answer different questions. A byte can occur at an instruction boundary even if the configured prover has no implementation for its execution. Internal transitions such as `start_transaction` also appear in the execution registry. [Opcode numbers](../include/nil/blueprint/zkevm_bbf/types/opcode_enum.hpp) · [Execution registry](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/zkevm_opcodes.hpp)

**NUMBER and TIMESTAMP.** Select `block_context_mode::public_input` and enable constrained read/write rows to prove a single EVM++ block using its loader-supplied number and timestamp. The verifier calls `execution_block_context{number, timestamp}.public_inputs<Field>(challenge)`. The single public column begins with the challenge, followed by the block number in four big-endian 16-bit limbs, then the timestamp in sixteen big-endian 16-bit limbs. The circuit binds each opcode's stack write to its corresponding public word. When verifying this alongside a Nil body proof, the caller must authenticate that these execution-context values belong to the same block as the body's verified hash. [Execution context](../include/nil/blueprint/zkevm_bbf/types/execution_block_context.hpp) · [Opcode circuit](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/block_context.hpp)

**Selected persistent storage.** On the authenticated-bytecode execution circuit, select `storage_proof_mode::selected_slot` and provide constrained RW capacity, state rows and frame state data. This profile covers one block with one successful root transaction. Its constraints exclude child calls, exceptional halts and reverts. Each original persistent-storage row must match an executed SLOAD or SSTORE. The selected address and key must match a terminal block-frame storage group, whose initial and final values include every access to that slot in this transaction. Other storage groups may exist. The verifier calls `selected_storage_public_inputs<Field>(challenge, change, optional_block_context)`. The 116 appended public bytes are the raw address (20), raw slot key (32), initial Uint256 (32 little-endian) and final Uint256 (32 little-endian). A verifier combining this statement with a Nil existing-slot replacement checks equality of these 116 bytes and independently authenticates the execution's block identity. Claiming that this slot accounts for all state changes requires a separate completeness check. [State transition](../include/nil/blueprint/zkevm_bbf/small_field/circuits/state.hpp) · [Selected-slot statement](../include/nil/blueprint/zkevm_bbf/small_field/tables/selected_storage.hpp)

`storage_proof_mode::selected_slot_with_root_code` additionally binds the actual root frame's address and bytecode ID to its public code length and Keccak digest. To verify the corresponding Nil account, pass the parent header, expected parent hash, shard, the same address, the SSZ account record, the independently specified program length and the public program bytes to `nil_account_code_inputs`. Verify its `membership_inputs` with the account-only membership key. Pass its `execution_code` to `selected_storage_code_public_inputs` with the same address in the selected storage change. This checks both hash conventions over the supplied program. The Nil account stores its code hash at offset 117 and carries no code length. Its Poseidon encoding right-pads the final 31-byte chunk with zeroes, so the exact length needs its own source. [Account and code inputs](../include/nil/blueprint/zkevm_bbf/types/nil_account_code.hpp) · [Execution code statement](../include/nil/blueprint/zkevm_bbf/small_field/tables/selected_storage.hpp)

**Native EVM++ message-call entry.** With `selected_slot_with_root_code`, pass a trailing `std::optional<std::size_t>{calldata.size()}` to `zkevm_with_authenticated_bytecode`. The verification key fixes the exact calldata length, including zero. The verifier appends `root_call_entry_fields<Value>(gas_limit, calldata)` to its selected root-code statement. These fields encode the gas limit in two big-endian 16-bit limbs followed by one field element per byte. The gas limit must be below $2^{26}$. The circuit binds the root frame’s calldata size and initialization writes to those public bytes. Subsequent reads use the initialized value, and out-of-bounds reads return zero. The first opcode receives the supplied limit less 21,000 gas and 4 or 16 gas for each zero or nonzero byte, respectively. This statement takes an ordinary message call to the selected nonzero recipient with empty access lists as its public transaction model. Authentication of an envelope and its access lists, account prewarming, sender debits, nonce transitions and receipt settlement require additional constraints. [Native entry circuit](../include/nil/blueprint/zkevm_bbf/small_field/tables/root_call_entry.hpp) · [Execution test](../test/zkevm_bbf/opcodes/selected_storage.cpp)

## Random linear combinations

The current bytecode circuit starts with `r = length` on a header, then updates `r = r * theta + byte` on each byte row. It copies `theta` from public input. This makes the proof checkable against the supplied value. The exact bytecode–Keccak connection above also checks the bytes directly.

For a future connection relying on RLC equality alone, use two commitment phases. First commit to the raw producer and consumer data, including message boundaries, lengths, selectors and order. Derive a common challenge from a domain-separated transcript containing the protocol version, circuit identities, public statement and those commitments. Then build and commit the accumulator columns and prove their recurrences against the first-phase data. The verifier must reconstruct that transcript and enforce the resulting challenge. All messages in that committed batch can use the same challenge.

For two distinct encodings whose difference polynomial has degree at most `d`, a uniform challenge from a field of size `q` gives a collision bound of at most `min(1, d/q)` for that comparison. Account for all comparisons and Fiat–Shamir security when choosing parameters. A single BabyBear base-field challenge gives insufficient margin for typical cryptographic security targets. Using an extension challenge requires extension arithmetic in the constraints, or the corresponding base-field limb representation.

## Connecting separately proved tables

In a composed circuit the lookup argument can refer to the producer's constrained columns directly. Across proofs, the aggregate must verify each child statement and bind both sides to one table. Its statement must specify the table schema, row order, active tags, length, encoding and public block identity. Membership suffices for an immutable code-byte read. A consumer that claims to have processed every transaction or every receipt also needs completeness, ordering and multiplicity.

A direct commitment comparison works when each commitment binds exactly the same ordered columns, evaluation domain, PCS parameters, serialization and blinding. A root for a batch containing unrelated witness columns cannot identify one table column. Padding a trace before interpolation also changes its polynomial and its low-degree extension. An empty Merkle subtree alone does not establish a relation between the two low-degree extensions.

One alternative for different trace sizes is to export a commitment to a separately specified canonical table. Each child proves that its active rows map to that encoding, with the agreed padding and length. Both child verifiers expose the commitment to the aggregate. For a polynomial-opening design over the same field, define a common polynomial representation first, absorb both commitments before deriving the evaluation point, verify both openings and enforce the degree bound. Equality of evaluations of independently padded trace interpolants does not prove the intended table relation. For different base fields, define an injective common byte encoding or prove the conversion explicitly.

The repository includes Placeholder DFRI verification machinery. The zkLLVM assigner supplies LLVM handlers for the lookup and permutation arguments and several FRI operations. These can be used when building a recursive verifier. [Assigner recursive prover handlers](https://github.com/alloc-init/zkllvm-assigner/tree/1af8f0822039bffd0f38ec44dc986395fa6a880e/include/nil/blueprint/recursive_prover)

A zkEVM aggregate still needs a circuit-specific statement connecting execution, bytecode, state and block outputs. A completion test should verify a full block against an independently encoded public header and reject a proof assembled from individually valid children for different blocks or different tables. [DFRI verifier component](../include/nil/blueprint/components/systems/snark/plonk/verifier/dfri_verifier.hpp)

## Nil block bodies at d67cbbe

The block-body circuit uses the Nil Go node at `d67cbbe8e86d8703f29f2bdb26e106912ae78c01`. Its public statement is the 572-byte SSZ encoding of `BlockData`, one byte per field element. The generated codec puts the inbound root at byte 72, the outbound root at 104, the little-endian uint64 outbound count at 136 and the receipt root at 144. The gas-price offset at 536 points to the 32-byte value starting at 540. The enclosing signed `Block` has a different encoding. [Node block type and hash](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/types/block.go) · [BlockData layout](../include/nil/blueprint/zkevm_bbf/types/nil_block_data.hpp)

The BN254 component accepts the three ordered lists of private record bytes. Each trie key is an eight-byte little-endian index. The trie uses Nil's tagged SSZ leaf, extension and branch encodings. Nodes shorter than 32 bytes are inlined. Longer nodes, including exactly 32-byte nodes, use the node's width-17 iden3 Poseidon hash over BN254 Fr. The empty root is 32 zero bytes. The circuit proves the permutation, byte packing and canonical field-element serialization at every hashed node. It compares all 32 bytes of each computed root against the corresponding public header field. [Body circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_body_roots.hpp) · [Node MPT](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/mpt/mpt.go)

The receipt at each inbound index contains the sharded transaction ID. For internal transactions the hash preimage is the full SSZ transaction. For external transactions the node projects the record onto its signed `ExternalTransaction` encoding. In both cases the destination shard replaces the first two hash bytes. Signature bytes enter the hash. Validating authorization to execute the transaction is a separate execution obligation. [Node transaction hash](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/types/transaction.go)

The circuit constrains receipt offsets, contiguous outbound ranges, and the block's outbound count. The node appends topology-generated messages after the receipt-associated prefix. The circuit shape specifies the length of that suffix. A block execution proof must authenticate which messages the topology produced. For each receipt the circuit hashes every log address and topic, extracts the three 11-bit Bloom indices, and checks membership in both directions between those indices and the set bits. The header Bloom is the bitwise OR across receipts. [Receipt checks](../include/nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_receipt_summary.hpp) · [Bloom checks](../include/nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_receipt_bloom.hpp) · [Node block builder](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/execution/state.go)

The proving and verification keys depend on the numbers of records, transaction flags, SSZ field lengths and topology suffix length. A verifier expecting a body proof selects the trusted `nil_body_roots` key and FRI configuration for the agreed shape. The BabyBear header component exposes the same 572 public bytes and proves a different statement. A parent circuit can consume the body's three ordered vectors of constrained byte cells. Binding the transaction and receipt bytes to actual execution and the complete state transition remains a separate integration task. [BabyBear header component](../include/nil/blueprint/zkevm_bbf/small_field/circuits/nil_block_roots.hpp)

The checked-in Go generator uses the pinned node's serializers, tree builder and root reader. The vectors cover 0, 1, 3 and 17 entries in each trie. To exercise the BN254 proof after building the Blueprint tests, run `blueprint_zkevm_bbf_nil_body_roots_test -- --proof`. The test's proof parameters are for regression runs. [Fixture generator](../test/zkevm_bbf/data/nil_roots/generate.go) · [Integration test](../test/zkevm_bbf/nil_body_roots.cpp)

## Execution layout and extensions

The small-field executor assigns each instruction the number of rows reported by its component. For example, ADDMOD occupies six rows. The circuit selects gates using a column for each opcode enabled by the configuration. The maximum opcode height is a layout bound used for padding and rotations. Budgets for Keccak blocks, exponentiation steps, copy events and RW rows are proving capacities. Exceeding one of these capacities must cause a larger circuit to be selected or proving to fail. The EVM++ gas schedule determines whether execution runs out of gas.

A protocol extension such as a 64-bit instruction needs an agreed byte encoding, stack inputs and outputs, gas rule, error behavior, and activation rule. Extend instruction-boundary decoding, the executable registry, trace generation, stack/RW constraints and exceptional-halt metadata together. The internal transition numbers above 255 are reserved for the prover's trace. Introducing a multibyte instruction requires a matching bytecode table rule so that a jump or instruction fetch cannot address an immediate as a separate opcode. The current circuits retain the checkout's existing instruction encodings. [Opcode enum](../include/nil/blueprint/zkevm_bbf/types/opcode_enum.hpp) · [Execution layout](../include/nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp)

## Body proof measurements

The one-entry Go fixture contains one signed inbound transaction, one internal outbound transaction and one receipt with a log and topic. Its BN254 Fr proof uses 2,048 padded rows, 34 witness columns, 18 constant columns, one public-input column and 63 selectors. The underlying Poseidon S-box has degree five. The proof uses Placeholder LPC/FRI with binary Merkle commitments and a Keccak-256 transcript. The verifier takes the block hash and shard from the caller, hashes the canonical public header and constructs the same 572 field elements used by the circuit. [Verifier statement](../include/nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp)

| FRI test parameters | Public preprocessing | Proving | Verification |
| --- | ---: | ---: | ---: |
| Lambda 9, blowup 4, grinding 0 | 1.29 s | 4.52 s | 26.9 ms |
| Lambda 40, blowup 8, grinding 8 | 2.30 s | 6.45 s | 74.4 ms |

Times are medians of three runs per configuration on a shared arm64 macOS machine with Clang 20.1.8 and `-O1`. Both settings used FRI step 1 and at most ten quotient polynomial chunks. These measurements cover the body proof. They exclude execution, state updates and recursion. No matched RISC-V measurement is available. To reproduce them, set `NIL_CO3_TEST_TIMINGS=1` and run the body proof test with `-- --proof`. The second configuration also sets `NIL_CO3_TEST_LAMBDA=40`, `NIL_CO3_TEST_LOG_BLOWUP=3` and `NIL_CO3_TEST_GRINDING_BITS=8`. Setting `NIL_CO3_TEST_FULL_BLOCK=1` includes the 17-entry fixture at 32,768 padded rows. With `-- --proof`, the test generates a proof for that fixture and verifies it against the Go header. [Test and workload](../test/zkevm_bbf/nil_body_roots.cpp)

A recursion-level parameter choice needs its own verifier-circuit measurements and a soundness target for the entire composition. The two configurations above provide test data for the body level. Neither is a production security recommendation.

The 17-entry fixture includes 17 inbound transactions, 17 outbound transactions and 17 receipts. One run with lambda 9, blowup 4 and grinding disabled took 28.2 s for public preprocessing, 125.8 s for proving and 91.3 ms for verification. The same proof failed verification against an altered receipt root.

The separate BabyBear-FP4 execution test for a 70-byte root program included a second authenticated program of equal length. It used 755 witness columns and 4,096 padded rows. One run at the default test settings took 143.6 s to prove and 65.3 ms to verify. The verifier rejected an altered public digest. The circuit also rejected the digest of the other valid program and a changed program length. [Selected execution test](../test/zkevm_bbf/opcodes/selected_storage.cpp)

## Nil account and storage proofs

`BlockData.SmartContractsRoot` starts at byte 40. Nil keys the account trie by the 20-byte account address left-padded to 32 bytes. The value is a 205-byte SSZ `SmartContract`. Its storage root begins at byte 85. The storage trie uses the raw 32-byte slot key and a 32-byte little-endian `Uint256` value. The account and storage proof components constrain the selected branch, extension and leaf path, the SSZ framing, and every node hash back to the public root. The path geometry is fixed by the verifier key. The membership statement covers an existing key. It distinguishes an explicit stored zero from an absent key. [Node account commit](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/execution/account_state.go) · [Membership circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_state_membership.hpp)

For a replacement of an existing storage slot, the circuit authenticates the account and slot against the before and after roots. It equates all bytes outside the selected child references, slot value and account storage-root field. This preserves sibling subtrees and other account metadata. The 180 public bytes are the two state roots, address, raw slot, old value and new value, in that order. When that replacement accounts for the complete difference between consecutive headers, the verifier helper checks their sharded block hashes, parent link and height before extracting the roots. [Replacement circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_storage_replacement.hpp) · [Verifier inputs](../include/nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp)

The batch circuit chains ordered replacements through shared intermediate state roots. Its public input consists of the two 32-byte endpoint roots followed by one 116-byte change per write. An empty batch requires equal roots. The verifier selects a trusted key fixing the number and ordered shapes of the paths and passes that count to `nil_verified_storage_batch_inputs`. The count check also distinguishes an omitted all-zero tuple from the verifier's zero padding. Tests prove empty and two-write batches and reject reordered or disconnected updates. [Batch circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_storage_batch.hpp) · [Integration tests](../test/zkevm_bbf/nil_storage_replacement.cpp)

General execution requires witnesses for account and slot creation, deletion and metadata changes, including the set of slots Nil caches and materializes on commit. It also requires ordered, complete accounting of updates after rollback. An RLP/Keccak Ethereum account proof has a different leaf encoding, key derivation and hash from the Nil state proof. [Node MPT update rules](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/mpt/mpt.go) · [Generated membership and update fixtures](../test/zkevm_bbf/data/nil_state_proofs/generate.go)

## Pinned Nil replay adapter

The executable adapter is `nil/services/synccommittee/prover/tracer/tracer.go` at Nil `d67cbbe`. Its transport is `nil/services/synccommittee/prover/proto/traces.proto`. Placeholder commit `6c090ebb` contains the byte-identical schema at `proof-producer/libs/assigner/proto/trace.proto`. The protobuf schema SHA-256 is `e3ae43a88b195e9b52a55dbdd31d1f05754be052dfeef94560cfbf35e05fe83f`. [Replay adapter](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/services/synccommittee/prover/tracer/tracer.go) · [Nil schema](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/services/synccommittee/prover/proto/traces.proto) · [Matching Placeholder schema](https://github.com/NilFoundation/placeholder/blob/6c090ebb0fe941fe67f78f70984ecf9ba1e8d1cd/proof-producer/libs/assigner/proto/trace.proto)

The adapter replays a non-genesis block with the previous block's height and current decoded block's timestamp. The Blueprint verifier helper checks both block identities, the parent hash and the height increment before constructing that execution context. For example, replaying block 42 on block 41 supplies NUMBER = 41. EVM++ continues to push the context supplied by its loader. The standalone EVM++ public-input helper also supports a caller-authenticated context. [Verified replay context](../include/nil/blueprint/zkevm_bbf/types/nil_replay_context.hpp)

The replay adapter skips errored inbound transactions and rejects response transactions. It converts fee credit to call gas using the decoded block's gas price and initializes the replay VM with `DefaultGasPrice`. Live node execution and replay obtain time differently at this revision. A verifier claiming live block execution must account for these differences and authenticate every transaction and its result. The random `trace_idx` associates files from one run, and `proto_hash` identifies the wire schema. Neither field commits the execution trace in the public header. [Replay transaction handler](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/services/synccommittee/prover/tracer/state_db.go) · [Serialization](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/services/synccommittee/prover/tracer/serialization.go)

For the opt-in NUMBER/TIMESTAMP execution profile, construct the verifier input from the expected block identities and the shared RLC challenge.

```cpp
auto context = nil_verified_replay_block_context(parent_ssz, parent_hash,
                                                  block_ssz, block_hash, shard);
auto expected_execution = context.public_inputs<proof_field>(challenge);
```

Pass `expected_execution` to the verifier overload that checks explicit public inputs. Select the execution key for the public block-context profile and, when applicable, the selected-slot layout. The body proof uses `nil_verified_block_public_inputs` with that same header. Supply expected hashes and shard from an authenticated block source. The height and time can coincide across blocks. Associating an execution with that particular body still requires bindings for the transaction, executed code, state updates and outcome.

The `MPTTraces` loader accepts a decoded protobuf message containing one account update and one existing-slot replacement. In the pinned format the SSZ Set proof carries the key and authenticates the post-update path. The loader reconstructs the earlier path from the previous value, checks both endpoint roots, and constructs the replacement circuit witness. This also handles the node leaving the separate protobuf key field at zero. The fixture uses the Go node's proof encoder and generated protobuf types. [Trace loader](../include/nil/blueprint/zkevm_bbf/loaders/nil_mpt_trace.hpp) · [Fixture generator](../test/zkevm_bbf/data/nil_mpt_trace/generate.go)

The linked-header fixture installs a 70-byte program in the parent account. It clears an existing slot containing `0x1234`, reads the slot, and stops. The following test binaries exercise the three separate statements with real Placeholder proofs. The account proof uses the pre-state header. The replacement proof uses both headers. The execution proof uses the replay context, the same storage change, and the same program identity. The fixture supplies the agreed code length. [Go fixture generator](../test/zkevm_bbf/data/nil_state_proofs/generate.go) · [Execution test](../test/zkevm_bbf/opcodes/selected_storage.cpp)

```sh
blueprint_zkevm_bbf_nil_state_membership_test --run_test=nil_state/go_account_code_and_membership -- --proof
blueprint_zkevm_bbf_nil_storage_replacement_test --run_test=nil_state/go_existing_storage_replacement -- --proof
blueprint_zkevm_bbf_opcodes_selected_storage_test --run_test=singleton_root_account_executes_its_public_code -- --proof
```
