"""Public Ethereum data used by the native Paris block proof verifiers."""

from dataclasses import dataclass
import hashlib

import rlp
from eth.db.trie import make_trie_root_and_nodes
from eth.vm.forks.london.receipts import LondonReceiptBuilder
from eth.vm.forks.paris import ParisVM
from eth.vm.forks.paris.blocks import ParisBlock, ParisBlockHeader
from eth_bloom import BloomFilter
from eth_hash.auto import keccak


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class Context:
    parent: object
    block: object
    tx: object
    receipt: object
    code: bytes
    code_hash: bytes
    addresses: tuple
    profile_hash: str

    def identities(self):
        return {'parent_hash': self.parent.hash, 'block_hash': self.block.hash,
                'parent_state_root': self.parent.state_root, 'final_state_root': self.block.header.state_root,
                'contract': self.tx.to}


def paris_context(data):
    """Authenticate the public block body, receipt and code identity for a Paris call."""
    limits = {'parent_header': 2048, 'block': 65536, 'receipt': 16384, 'code': 24576}
    require(type(data) is dict and data.keys() == limits.keys(), 'Unexpected execution profile data')
    profile = {}
    for name, limit in limits.items():
        value = data[name]
        require(type(value) is str and 0 < len(value) <= 2 * limit, f'Invalid {name} length')
        raw = bytes.fromhex(value)
        require(value == raw.hex(), f'Noncanonical {name} hex encoding')
        profile[name] = raw
    parent = rlp.decode(profile['parent_header'], sedes=ParisBlockHeader)
    block = rlp.decode(profile['block'], sedes=ParisBlock)
    header = block.header
    require(header.block_number >= 15_537_394 and header.timestamp < 1_681_338_455,
            'Expected an Ethereum mainnet Paris execution block')
    require(header.block_number == parent.block_number + 1 and header.parent_hash == parent.hash,
            'Incorrect parent block')
    require(rlp.encode(parent) == profile['parent_header'] and rlp.encode(block) == profile['block'],
            'Noncanonical public block encoding')
    ParisVM.validate_header(header, parent)
    require(not block.uncles and len(block.transactions) == 1, 'Expected one Paris transaction')
    tx, = block.transactions
    require(tx.type_id == 2 and tx.chain_id == 1 and not tx.access_list and len(tx.to) == 20,
            'Expected a mainnet type-2 contract call with empty access list')
    tx.validate()
    tx.check_signature_validity()
    require(0 < tx.gas <= header.gas_limit and tx.max_fee_per_gas >= header.base_fee_per_gas
            and tx.max_priority_fee_per_gas <= tx.max_fee_per_gas, 'Incompatible transaction fee or gas cap')
    require(make_trie_root_and_nodes(block.transactions)[0] == header.transaction_root,
            'Transaction root differs from signed envelope')
    receipt = LondonReceiptBuilder.decode(profile['receipt'])
    require(receipt.encode() == profile['receipt'], 'Noncanonical public receipt encoding')
    ParisVM.validate_receipt(receipt)
    require(receipt.type_id == tx.type_id and receipt.state_root == b'\x01'
            and receipt.gas_used == header.gas_used <= tx.gas, 'Expected a successful, fully metered receipt')
    require(make_trie_root_and_nodes([receipt])[0] == header.receipt_root, 'Receipt root differs')
    bloom = BloomFilter.from_iterable(v for log in receipt.logs for v in log.bloomables)
    require(int(bloom) == receipt.bloom == header.bloom, 'Incorrect log Bloom')
    code = profile['code']
    require(0 < len(code) <= 24576 and int.from_bytes(tx.to, 'big') > 9, 'Invalid contract runtime')
    addresses = (tx.sender, tx.to, header.coinbase)
    require(len(set(addresses)) == 3, 'Expected three distinct touched accounts')
    profile_hash = hashlib.sha256(rlp.encode([profile[k] for k in ('parent_header', 'block', 'receipt', 'code')])).hexdigest()
    return Context(parent, block, tx, receipt, code, keccak(code), addresses, profile_hash)
