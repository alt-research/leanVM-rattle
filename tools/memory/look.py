"""Counts the copies of secrets that each secret-key operation leaves in memory. tools/memory/look.sh runs it in gdb.

It runs `secret_timing` (tests/timing) up to its first write to a file. By then, the operation is over and its key is
dropped. Then it searches all of the program's memory, also what it has freed, for values that it computes itself from
the 32 bytes of the secret key. What the program holds without any operation is taken off: its own copy of the key, and
the buffer of its standard input.

A copy outside the stack is in memory that was freed without wiping it. That is an error, and gives exit status 1. On
the stack, a copy is a value that the compiler moved, and that the source can only avoid by not moving secrets: so
those are only counted, unless STACK is 1, as with look.sh --stack."""

import hashlib
import os
from collections import Counter
from itertools import groupby

import gdb

KEY = open(os.environ["KEY"], "rb").read()
OPERATIONS = "xmss-key xmss-cache xmss-sign sphincs-key sphincs-sign vrf-key vrf-cache vrf-prove".split()
# tests/timing's keys: leanXMSS with leaf indices 0 to 2^4 - 1, and leanVRF with these slots.
LAST_LEAF, SLOTS = 15, range(100, 1124)
XMSS_CHAINS, DIGEST, VRF_VALUE = 80, 20, 40
PLACES = {"stack": "on the stack", "elsewhere": "on the heap"}
PAGE = 4096


def shake(size, *parts):
    return hashlib.shake_256(b"".join(parts)).digest(size)


def address(kind, keypair=0):
    return bytes(9) + bytes([kind]) + keypair.to_bytes(4, "big") + bytes(8)


def split(values, size):
    return [values[at : at + size] for at in range(0, len(values), size)]


def secrets(operation):
    """Each secret's name, and its values."""
    found = {"the seed": [KEY]}
    if operation.startswith("xmss"):
        start = b"leanXMSS" + bytes(4) + bytes(4) + LAST_LEAF.to_bytes(4, "big")
        keys = shake(DIGEST + 32, start, address(9), KEY)
        found["SK.prf"] = [keys[DIGEST:]]
        chains = (shake(XMSS_CHAINS * DIGEST, keys[:DIGEST], address(5, e), KEY) for e in range(LAST_LEAF + 1))
        found["starts of chains"] = [start for values in chains for start in split(values, DIGEST)]
    elif operation.startswith("sphincs"):
        start = b"leanSPHINCS" + bytes(8) + bytes([10])
        found["SK.prf"] = [shake(DIGEST + 32, start, address(9), KEY)[DIGEST:]]
    else:
        batches = [shake(1024 * VRF_VALUE, b"VRF_SECRET", KEY, batch.to_bytes(8, "little")) for batch in range(2)]
        values = split(b"".join(batches), VRF_VALUE)
        found["secrets of slots"] = [values[slot] for slot in SLOTS]
    return found


def run(operation):
    """Runs to the first write: what is to be written, and all memory, as pairs of a place and the bytes."""
    gdb.execute(f"starti {operation} /dev/null < {os.environ['KEY']}", to_string=True)
    gdb.execute("catch syscall write", to_string=True)
    gdb.execute("continue", to_string=True)
    process = f"/proc/{gdb.selected_inferior().pid}"
    parts = []
    with open(f"{process}/maps") as maps, open(f"{process}/mem", "rb") as memory:

        def read(low, high):
            memory.seek(low)
            return memory.read(high - low)

        at, size = (int(gdb.parse_and_eval(f"(unsigned long)${register}")) for register in ("rsi", "rdx"))
        result = read(at, at + size)
        for line in maps:
            where, access, _, _, _, *name = line.split()
            if access[0] != "r" or name and name[0] in ("[vvar]", "[vvar_vclock]", "[vsyscall]"):
                continue
            place = "stack" if name == ["[stack]"] else "elsewhere"
            data = read(*(int(end, 16) for end in where.split("-")))
            # Most of it has never been used: only the runs of pages that aren't all zeros.
            pages = (data[k : k + PAGE] for k in range(0, len(data), PAGE))
            runs = groupby(pages, key=any)
            parts += [(place, b"".join(pages)) for used, pages in runs if used]
    gdb.execute("kill", to_string=True)
    gdb.execute("delete")
    return result, parts


def count(parts, values):
    """How often any of `values` is in memory, by place."""
    found = Counter()
    for place, data in parts:
        found[place] += sum(data.count(value) for value in values)
    return found


for setting in ("pagination off", "confirm off", "language c", "debuginfod enabled off"):
    gdb.execute(f"set {setting}")
unwiped = stacked = 0
own = count(run("none")[1], [KEY])
for operation in OPERATIONS:
    result, parts = run(operation)
    for name, values in secrets(operation).items():
        # A signature shows some starts of chains, and a proof shows its slot's secret.
        left = count(parts, [value for value in values if value not in result])
        if name == "the seed":
            left -= own
        places = ", ".join(f"{left[place]} {where}" for place, where in PLACES.items() if left[place])
        unwiped += left["elsewhere"]
        stacked += left["stack"]
        print(f"{operation}: {name}: {places or 'none'}")
print(f"memory: {len(OPERATIONS)} operations, {unwiped} copies on the heap, {stacked} on the stack")
gdb.execute(f"quit {int(unwiped > 0 or os.environ.get('STACK') == '1' and stacked > 0)}")
