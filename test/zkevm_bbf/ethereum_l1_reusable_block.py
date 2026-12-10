"""Verify two different historical blocks with the same fixed native circuits."""

import argparse
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
SOURCE = HERE / 'ethereum_l1_storage_vm'
DATA = HERE / 'data' / 'ethereum_l1_storage'
MODULES = ('native_block', 'paris_block', 'native_state', 'uniform_state', 'reusable_catalogue',
           'reusable_execution', 'paris_settlement', 'bit_program')
BINARIES = ('blueprint_ethereum_l1_reusable_execution', 'blueprint_ethereum_l1_native_keccak',
            'blueprint_ethereum_l1_execution_path')
VERIFY_ONLY = """
import runpy
import native_state
import reusable_execution

def forbidden(*args, **kwargs):
    raise AssertionError('Verification invoked a private witness generator')

native_state.prove_state = forbidden
reusable_execution.step_assignments = forbidden
runpy.run_path('native_block.py', run_name='__main__')
"""


def verify(work, statement, proof, jobs, success=True):
    env = os.environ.copy()
    env.pop('PYTHONPATH', None)
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    cmd = [sys.executable, '-B', '-c', VERIFY_ONLY, 'verify', statement, proof,
           '--jobs', str(jobs), '--bin-dir', 'bin']
    result = subprocess.run(cmd, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if success:
        if result.returncode or 'Verified native Blueprint execution' not in result.stdout:
            raise AssertionError(result.stdout[-3500:])
        return {s for s in result.stdout.splitlines()
                if s.startswith(('EVM verification key ', 'Keccak verification key '))}
    if result.returncode <= 0 or 'Traceback' in result.stdout:
        raise AssertionError(f'Expected controlled verifier rejection, got {result.returncode}\n{result.stdout[-3500:]}')
    return result.stdout


def execution_range(data):
    if data[:8] != b'BPNL1ST2':
        raise ValueError('Expected the reusable native format in both blocks')
    prefix = 12 + struct.unpack_from('>I', data, 8)[0]
    size = struct.unpack_from('>I', data, prefix)[0]
    if not 0 < size <= len(data) - prefix - 4:
        raise ValueError('Invalid native execution proof size')
    return prefix, prefix + 4 + size


def run(args):
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        for module in MODULES:
            shutil.copyfile(SOURCE / (module + '.py'), work / (module + '.py'))
        (work / 'bin').mkdir()
        for binary in BINARIES:
            shutil.copy2(args.bin_dir / binary, work / 'bin' / binary)
        cases = [(DATA / 'statement.json', args.first), (DATA / '15762523/statement.json', args.second)]
        keys = []
        for i, (statement, proof) in enumerate(cases):
            shutil.copyfile(statement, work / f'statement{i}')
            shutil.copyfile(proof, work / f'proof{i}')
            keys.append(verify(work, f'statement{i}', f'proof{i}', args.jobs))
            print('Verified', json.loads(statement.read_bytes())['block_hash'], flush=True)
        if keys[0] != keys[1] or len(keys[0]) != 4 or sum(k.startswith('EVM ') for k in keys[0]) != 1:
            raise AssertionError(f'The two verifications must use identical EVM and three Keccak keys: {keys}')
        for key in sorted(keys[0]):
            print(key, flush=True)

        rejection = verify(work, 'statement1', 'proof0', args.jobs, success=False)
        if 'Statement disagrees with public block or contract' not in rejection:
            raise AssertionError(rejection[-1000:])
        a, b = [(work / f'proof{i}').read_bytes() for i in range(2)]
        a0, a1 = execution_range(a)
        b0, b1 = execution_range(b)
        (work / 'mixed').write_bytes(b[:b0] + a[a0:a1] + b[b1:])
        refusal = verify(work, 'statement1', 'mixed', args.jobs, success=False)
        if BINARIES[0] not in refusal and 'execution proof' not in refusal.lower():
            raise AssertionError(f'Expected rejection by the native execution verifier: {refusal[-2000:]}')
        statement = json.loads((work / 'statement1').read_bytes())
        statement['after'] = (int(statement['after'], 16) ^ 1).to_bytes(32, 'big').hex()
        (work / 'wrong-value').write_text(json.dumps(statement))
        verify(work, 'wrong-value', 'proof1', args.jobs, success=False)
        print('Rejected cross-block statement, transplanted execution proof, and altered allowance', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--first', type=Path, default=DATA / 'mainnet.reusable.proof')
    parser.add_argument('--second', type=Path, default=DATA / '15762523/mainnet.reusable.proof')
    parser.add_argument('--jobs', type=int, default=3)
    args = parser.parse_args()
    try:
        version('py-evm')
    except PackageNotFoundError:
        print('The Ethereum block proof test requires py-evm==0.10.0b4.', file=sys.stderr)
        sys.exit(77)
    run(args)
