"""Run the Keystone Bonsai bench on a Ledger running the `bench` build, printing its lines in the
Keystone format (`PQRESULT`, `PQTRACE`) so one parser reads both devices. See "Bench" in
docs/ledger.md.
"""
import argparse
import functools
import hashlib
import statistics
import struct
import time
from collections import defaultdict
from pathlib import Path

from transport import App, HidTransport, SpeculosTransport
from verify import SIGNATURE_BYTES, address, seeded_hash, verify

MESSAGE = b"keystone pq signature benchmark "
NOP, HASH, KEYGEN, SIGN, STEP, READ, INFO = range(0x40, 0x47)
# Public keys and SHA-256 file fingerprints from the Rust reference signer.
REFERENCE = [
    tuple(line.split())
    for line in (Path(__file__).resolve().parents[1] / "vectors" / "ledger-bench.txt").read_text().splitlines()
]
# Row names in the Keystone order, and how many compressions each row's command runs.
HASH_ROWS = (
    ("BLAKE2s block", 10_000),
    ("BLAKE2b block", 10_000),
    ("bonsai F", 10_000),
    ("bonsai H 2 nodes", 10_000),
    ("bonsai T 53 nodes", 9_000),
)


BACKENDS = ("reference", "fixed", "compact", "thumb")


class Bench:
    """Times commands to the bench app, less the round trip of an empty command."""

    def __init__(self, app, samples):
        self.app = app
        trips = []
        for _ in range(samples):
            start = time.perf_counter_ns()
            app.send(NOP)
            trips.append(time.perf_counter_ns() - start)
        self.round_trip = statistics.median(trips)
        self.spread = statistics.quantiles(trips, n=10)

    def timed(self, ins, p1=0, p2=0, data=b""):
        """Sends one command. Returns the reply and the device time in nanoseconds."""
        start = time.perf_counter_ns()
        reply = self.app.send(ins, p1, p2, data)
        return reply, max(0, time.perf_counter_ns() - start - self.round_trip)


def us(ns):
    """Whole microseconds, rounded down as on the Keystone."""
    return int(ns // 1000)


@functools.cache
def expected_row(row):
    """Recompute the digest independently with hashlib."""
    if row < 2:
        digest = (hashlib.blake2s, hashlib.blake2b)[row]
        return digest(b"\x5a" * (64 << row) * 10_000).digest()
    seed = b"\x5a" * 20
    if row == 2:
        f = seeded_hash(seed, hashlib.blake2s, 64)
        value = b"\x3c" * 20
        for step in range(10_000):
            value = f(address(0, 0, 0, 0, 0, step), value)
        return value
    t = seeded_hash(seed, hashlib.blake2s, 64) if row == 3 else seeded_hash(seed, hashlib.blake2b, 128)
    nodes, calls = (2, 10_000) if row == 3 else (53, 1_000)
    inputs = [b"\x3c" * 20] * nodes
    for index in range(calls):
        inputs[0] = t(address(0, 0, 2, 0, 1, index), b"".join(inputs))
    return inputs[0]


def hash_rows(bench):
    """Validate the returned bytes and report microseconds per block."""
    summary = {}
    for row, (name, blocks) in enumerate(HASH_ROWS):
        output, ns = bench.timed(HASH, row)
        if output != expected_row(row):
            raise ValueError(f"{name}: wrong output")
        print(f"PQRESULT {name} n=1 keygen_us=0 sign_us={us(ns)} verify_us=0 sig=0 pk=0",
              flush=True)
        summary[name] = ns / 1000 / blocks
    return summary


def field(code, arg, keygen):
    """The Keystone trace field a phase's time belongs to."""
    if code in (1, 2, 3):
        name = ("leaves", "merkle", "pruned")[code - 1]
        return name if keygen else f"t{arg}_{name}"
    return {0: "secrets", 4: "rand", 5: "fors", 6: f"w{arg}_search", 7: f"w{arg}_chain",
            8: "paths"}[code]


def run_phases(bench, keygen):
    """Steps through every phase. Returns each field's time and the signature bytes."""
    times = defaultdict(int)
    output = bytearray()
    more = True
    while more:
        (code, arg, more), ns = bench.timed(STEP)
        times[field(code, arg, keygen)] += ns
        while chunk := bench.app.send(READ):
            output += chunk
    info = bench.app.send(INFO)
    if len(info) != 80:
        raise ValueError(f"expected an 80-byte INFO response, got {len(info)} bytes")
    counts = dict(zip(("F", "T", "Tblk", "dig", "msg", "H"), struct.unpack(">6I", info[40:64])))
    return times, bytes(output), info[:40], counts, struct.unpack(">4I", info[64:])


def trace_line(scheme, step, iteration, times, counts, fields):
    """One `PQTRACE` line. Host-timed phases leave no time outside them, so total = phases."""
    total = sum(times.values())
    body = " ".join(fields + [f"phases_us={us(total)}"]
                    + [f"{name}={value}" for name, value in counts.items()])
    return f"PQTRACE {scheme} {step} it={iteration + 1} total_us={us(total)} {body}"


def regular(bench, iterations, backends):
    """Sets up a key and signs, `iterations` times, tracing each step as the Keystone does."""
    samples = {name: ([], []) for name in backends}
    for iteration in range(iterations):
        for name in backends:
            one_pair(bench, iteration, name, *samples[name])
        backends = backends[1:] + backends[:1]
    for name, (keygens, signs) in samples.items():
        print(f"PQRESULT bonsai regular blake2 {name} n={iterations} "
              f"keygen_us={us(statistics.median(keygens))} "
              f"sign_us={us(statistics.median(signs))} verify_us=0 sig={SIGNATURE_BYTES} pk=40",
              flush=True)


def one_pair(bench, iteration, name, keygens, signs):
    """Check the short hash and a full signature for this backend and matched input."""
    scheme = f"bonsai regular blake2 {name}"
    backend = BACKENDS.index(name)
    output, ns = bench.timed(HASH, 2, backend)
    if output != expected_row(2):
        raise ValueError(f"{name}: wrong F output")
    print(f"PQF {name} it={iteration + 1} calls=10000 total_us={us(ns)}", flush=True)
    # KEYGEN derives the public seed and hashes its block, so its time counts as key setup.
    _, start_ns = bench.timed(KEYGEN, p2=backend, data=iteration.to_bytes(4, "big"))
    times, _, pk, counts, _ = run_phases(bench, keygen=True)
    times["secrets"] += start_ns
    keygens.append(sum(times.values()))
    fields = [f"{name}_us={us(times[name])}" for name in ("secrets", "leaves", "merkle", "pruned")]
    print(trace_line(scheme.replace(" ", "-"), "keygen", iteration, times, counts, fields),
          flush=True)
    bench.app.send(SIGN)
    times, signature, _, counts, tries = run_phases(bench, keygen=False)
    message = MESSAGE[:28] + iteration.to_bytes(4, "big")
    if len(signature) != SIGNATURE_BYTES or not verify(pk, message, signature):
        raise ValueError(f"{scheme} iteration {iteration + 1}: signature does not verify")
    if iteration < len(REFERENCE) and (pk.hex(), hashlib.sha256(signature).hexdigest()) != \
            REFERENCE[iteration]:
        raise ValueError(f"{scheme} iteration {iteration + 1}: differs from the reference signer")
    signs.append(sum(times.values()))
    fields = [f"rand_us={us(times['rand'])}", f"rand_tries={tries[0]}",
              f"fors_us={us(times['fors'])}"]
    for layer in range(3):
        fields += [f"w{layer}_search_us={us(times[f'w{layer}_search'])}",
                   f"w{layer}_tries={tries[1 + layer]}",
                   f"w{layer}_chain_us={us(times[f'w{layer}_chain'])}"]
        if layer < 2:
            fields += [f"t{layer}_{name}_us={us(times[f't{layer}_{name}'])}"
                       for name in ("leaves", "merkle", "pruned")]
    fields.append(f"paths_us={us(times['paths'])}")
    print(trace_line(scheme.replace(" ", "-"), "sign", iteration, times, counts, fields),
          flush=True)


def main():
    """Run the hash rows and regular signer."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9999, help="localhost Speculos APDU port")
    parser.add_argument("--usb", action="store_true", help="the bench app running on a device")
    parser.add_argument("--iterations", type=int, default=10, help="key setups and signatures")
    parser.add_argument("--backends", nargs="+", choices=BACKENDS, default=["reference"],
                        help="rotate the listed F and H implementations on each matched input")
    args = parser.parse_args()
    if args.iterations < 1 or len(set(args.backends)) != len(args.backends):
        parser.error("choose distinct backends and a positive iteration count")
    transport = HidTransport() if args.usb else SpeculosTransport("127.0.0.1", args.port, 600)
    bench = Bench(App(transport), 50)
    print(f'PQRUN schemes=blake2 iterations={args.iterations} options="ledger, host-timed phases, '
          f'round trip {us(bench.round_trip)} us subtracted (p10 {us(bench.spread[0])}, '
          f'p90 {us(bench.spread[-1])})"', flush=True)
    summary = hash_rows(bench)
    regular(bench, args.iterations, args.backends)
    for name, cost in summary.items():
        print(f"# {name}: {cost:.2f} us per block")


if __name__ == "__main__":
    main()
