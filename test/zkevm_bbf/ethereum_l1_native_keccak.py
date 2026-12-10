"""Exercise native Keccak sponge padding and private shared bytes in a fresh verifier."""

import argparse
from pathlib import Path
import subprocess
import tempfile

# Ethereum Keccak-256 of the first n bytes of (17 + 91*i) mod 256.
VECTORS = {
    0: 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
    135: '2b15811bb75a9ae5695a9ac7cb7dacc6b3b3e10cbb5719e93b25792d76a94b9b',
    136: '3dcbf73f2b40d18a7baa722a9ee15362a7ac1b23b9a2f4b8dbf264ccb6f24eba',
    137: '483ad4016a22a0d2ae8ff31c0b53b8f416c442110a7ce6d6c9f97de6147b501e',
}


def run(tool, root, *args, valid=True):
    r = subprocess.run([tool, *args], cwd=root, capture_output=True, text=True)
    if (r.returncode == 0) != valid:
        raise AssertionError(f'Unexpected return code {r.returncode}: {r.stdout}{r.stderr}')


def test(tool, root):
    messages = [f'{32*i} {n} ' + ' '.join(f'w{x}' for x in range(n)) for i, n in enumerate(VECTORS)]
    (root/'plan').write_text('128 137 4\n' + '\n'.join(messages))
    (root/'public').write_text(''.join(VECTORS.values()))
    (root/'private').write_text(bytes((17 + 91*i) % 256 for i in range(137)).hex())
    run(tool, root, 'prove', 'plan', 'public', 'private', 'proof')
    (root/'private').unlink()
    run(tool, root, 'verify', 'plan', 'public', 'proof')
    (root/'public').write_text('ff' + ''.join(VECTORS.values())[2:])
    run(tool, root, 'verify', 'plan', 'public', 'proof', valid=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('backend', type=Path)
    with tempfile.TemporaryDirectory() as work:
        test(parser.parse_args().backend.resolve(), Path(work))
