"""Check the Ledger benchmark INFO layout against the first Rust fixture."""
import argparse
import hashlib

from bench_ledger import BACKENDS, KEYGEN, REFERENCE, SIGN, Bench, run_phases
from transport import App, SpeculosTransport


def check(port):
    app = App(SpeculosTransport("127.0.0.1", port, 60))
    bench = Bench(app, 10)
    app.send(KEYGEN, p2=BACKENDS.index("thumb"), data=bytes(4))
    _, _, pk, counts, tries = run_phases(bench, keygen=True)
    # The 512 top leaves need 511 live parents and seven pruned parents.
    setup = dict(F=217088, T=512, Tblk=4608, dig=0, msg=0, H=511 + 7)
    if counts != setup or tries != (0, 0, 0, 0):
        raise ValueError(f"unexpected setup counters {counts}, tries {tries}")

    app.send(SIGN)
    _, signature, signing_pk, counts, tries = run_phases(bench, keygen=False)
    if signing_pk != pk or (pk.hex(), hashlib.sha256(signature).hexdigest()) != REFERENCE[0]:
        raise ValueError("benchmark key or signature differs from the Rust fixture")
    # Each lower XMSS tree has 127 live parents and one pruned parent.
    parents = 18 * (1024 - 1) + 2 * (127 + 1)
    signing = dict(F=146281, T=257, Tblk=2307, dig=3877, msg=908, H=parents)
    if counts != signing or tries != (908, 1870, 1414, 593):
        raise ValueError(f"unexpected signing counters {counts}, tries {tries}")
    print("Benchmark key, signature, six hash counts and four try counts matched.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9999)
    check(parser.parse_args().port)
