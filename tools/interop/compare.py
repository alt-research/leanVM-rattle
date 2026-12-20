"""Compares the port's signatures and VRF with code outside this repository, on random keys and messages. Run it with
tools/interop/compare.sh, which gets that code:

  reference   the Python signers of github.com/ethereum/lean-xmss and github.com/ethereum/lean-sphincs, which make
              those repositories' test vectors. They share no code with leanVM.
  package     py-lean-pq, the Python package that leanVM releases
  definition  `is_valid_vrf_proof` of github.com/ethereum/consensus-specs, written out below

Each answer of the port has to be the others', byte for byte, and each side has to accept the other's and refuse copies
with one bit flipped."""

import argparse
import os
import random
import subprocess
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from hashlib import shake_256

import py_lean_pq as package
import sphincs as sphincs_reference
import xmss as xmss_reference

PORT = os.environ["PORT"]
VRF_PROOF_LEN = 33 * 40


def port(*command):
    """The port's answer, each word a Boolean or bytes."""
    command = [word.hex() if isinstance(word, bytes) else str(word) for word in command]
    words = subprocess.run([PORT, *command], capture_output=True, text=True, check=True).stdout.split()
    words = [word == "true" if word in ("true", "false") else bytes.fromhex(word) for word in words]
    return words if len(words) > 1 else words[0]


def accepts(verify, *arguments):
    """Whether the package's `verify`, which raises an error to refuse, accepts."""
    try:
        verify(*arguments)
        return True
    except package.LeanPqError:
        return False


def flip(data, bit):
    """`data` with one bit flipped."""
    data = bytearray(data)
    data[bit // 8] ^= 1 << bit % 8
    return bytes(data)


def vrf_definition(root, slot, proof):
    """`is_valid_vrf_proof` at commit 4aa9b2e5dcb4062f6314ec48a780c80ff5673287, specs/_features/pq/beacon-chain.md."""
    shake256 = lambda data: shake_256(data).digest(40)
    proof = [proof[i : i + 40] for i in range(0, len(proof), 40)]
    value = shake256(b"VRF_LEAF" + proof[0] + slot.to_bytes(8, "little"))
    for height in range(32):
        sibling = proof[height + 1]
        value = shake256(sibling + value if slot >> height & 1 else value + sibling)
    return value == root


def xmss(seed, b, leaf, message, bit):
    public_key, signature = port("xmss-sign", seed, b, leaf, message)
    reference_key, secret_key = xmss_reference.keygen_range(seed, 0, 2**b - 1)
    # The released package takes the range that `b` stands for.
    package_key = package.XmssSecretKey.from_seed_pruned(seed, 0, 2**b - 1)
    damaged = flip(signature, bit)
    yield "public key is the reference's", public_key == reference_key
    yield "public key is the package's", public_key == package_key.public_key
    yield "signature is the reference's", signature == xmss_reference.sign(secret_key, leaf, message)
    yield "signature is the package's", signature == package_key.sign(message, leaf)
    yield "port accepts it", port("xmss-verify", public_key, message, signature)
    yield "reference accepts it", xmss_reference.verify(public_key, message, signature)
    yield "package accepts it", accepts(package.xmss_verify, public_key, message, signature)
    yield "port refuses a damaged one", not port("xmss-verify", public_key, message, damaged)
    yield "reference refuses a damaged one", not xmss_reference.verify(public_key, message, damaged)
    yield "package refuses a damaged one", not accepts(package.xmss_verify, public_key, message, damaged)


def vrf(seed, first, last, slot, bit):
    root, proof = port("vrf-prove", seed, first, last, slot)
    package_key = package.VrfKey.from_seed_pruned(seed, first, last)
    damaged = flip(proof, bit)
    yield "root is the package's", root == package_key.root()
    yield "proof is the package's", proof == package_key.proof(slot)
    yield "port accepts it", port("vrf-verify", root, slot, proof)
    yield "definition accepts it", vrf_definition(root, slot, proof)
    yield "package accepts it", accepts(package.vrf_verify, root, slot, proof)
    yield "port refuses a damaged one", not port("vrf-verify", root, slot, damaged)
    yield "definition refuses a damaged one", not vrf_definition(root, slot, damaged)
    yield "package refuses a damaged one", not accepts(package.vrf_verify, root, slot, damaged)
    yield "port refuses it at another slot", not port("vrf-verify", root, slot ^ 1, proof)
    yield "definition refuses it at another slot", not vrf_definition(root, slot ^ 1, proof)


def sphincs(seed, message, bit, reference_signs):
    public_key, signature = port("sphincs-sign", seed, message)
    package_key = package.SphincsSecretKey.from_seed(seed)
    damaged = flip(signature, bit)
    if reference_signs:
        reference_key, secret_key = sphincs_reference.keygen(seed, sphincs_reference.STANDARD)
        yield "public key is the reference's", public_key == reference_key
        yield "signature is the reference's", signature == sphincs_reference.sign(secret_key, message)
    yield "public key is the package's", public_key == package_key.public_key
    yield "signature is the package's", signature == package_key.sign(message)
    yield "port accepts it", port("sphincs-verify", public_key, message, signature)
    yield "reference accepts it", sphincs_reference.verify(public_key, message, signature)
    yield "package accepts it", accepts(package.sphincs_verify, public_key, message, signature)
    yield "port refuses a damaged one", not port("sphincs-verify", public_key, message, damaged)
    yield "reference refuses a damaged one", not sphincs_reference.verify(public_key, message, damaged)
    yield "package refuses a damaged one", not accepts(package.sphincs_verify, public_key, message, damaged)


def cases(draw, n):
    """The slow ones first."""
    for i in range(n):
        yield sphincs, (draw.randbytes(32), draw.randbytes(40), draw.randrange(8 * sphincs_reference.SIG), i < n // 6)
    for i in range(n):
        # The tree keeps the nodes over each 2^10 leaves, so a few keys have that many or more.
        b = 10 + i % 2 if i < n // 25 else draw.randrange(7)
        leaf = draw.choice([0, 2**b - 1, draw.randrange(2**b)])
        yield xmss, (draw.randbytes(32), b, leaf, draw.randbytes(40), draw.randrange(8 * xmss_reference.SIG))
    for _ in range(4 * n):
        size = draw.randrange(1, 5000)
        first = draw.choice([0, 2**32 - size, draw.randrange(2**32 - size)])
        last = first + size - 1
        slot = draw.choice([first, last, draw.randint(first, last)])
        yield vrf, (draw.randbytes(32), first, last, slot, draw.randrange(8 * VRF_PROOF_LEN))


def run(scheme, arguments):
    return list(scheme(*arguments))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=100, help="for each signature scheme, and 4 times that for VRF")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=os.cpu_count())
    options = parser.parse_args()
    same, different = Counter(), Counter()
    with ProcessPoolExecutor(options.jobs) as pool:
        drawn = cases(random.Random(options.seed), options.cases)
        running = [(scheme, arguments, pool.submit(run, scheme, arguments)) for scheme, arguments in drawn]
        for scheme, arguments, result in running:
            for check, passed in result.result():
                (same if passed else different)[scheme.__name__, check] += 1
                if not passed:
                    inputs = [word.hex() if isinstance(word, bytes) else word for word in arguments]
                    print(f"NOT SO: {scheme.__name__}: {check}: {inputs}")
    for scheme, check in same | different:
        print(f"{scheme:8} {check:40} {same[scheme, check]:5} passed {different[scheme, check]:3} failed")
    print(f"interop: {same.total()} passed, {different.total()} failed")
    sys.exit(different.total() > 0)


if __name__ == "__main__":
    main()
