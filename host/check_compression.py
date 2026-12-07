"""Compare full BLAKE2s chaining values in the Ledger bench app on Speculos."""
import argparse
import hashlib
import random

from transport import App, ApduError, SpeculosTransport

COMPRESSION = 0x47
INPUT_LENGTHS = (62, 82)  # seed, address, then one or two nodes


def inputs(length):
    """Exercise every input bit singly and in reproducible combinations."""
    for byte in (0x00, 0xff, 0x55, 0xaa):
        yield f"repeated {byte:02x}", bytes([byte]) * length
    for bit in range(length * 8):
        yield f"single bit {bit}", (1 << bit).to_bytes(length, "little")
    rng = random.Random(7693)
    for index in range(2048):
        yield f"random input {index}", rng.randbytes(length)


def compare(label, data, reply):
    """The two midstates and three final digests each contain eight little-endian words."""
    if len(reply) != 5 * 32:
        raise ValueError(f"{label}: expected 160 bytes, received {len(reply)}")
    thumb_seed, rust_seed, thumb, rust, reference = (
        reply[i:i + 32] for i in range(0, len(reply), 32)
    )
    if thumb_seed != rust_seed:
        raise ValueError(f"{label}: Thumb-2 and Rust disagree after the seed block")
    expected = hashlib.blake2s(data[:20] + bytes(44) + data[20:]).digest()
    for name, digest in (("Thumb-2", thumb), ("compact Rust", rust), ("RustCrypto", reference)):
        if digest != expected:
            raise ValueError(f"{label}: {name} final digest differs from hashlib")


def check(port):
    app = App(SpeculosTransport("127.0.0.1", port, 30))
    for length in (61, 63, 81, 83):
        try:
            app.send(COMPRESSION, data=bytes(length))
        except ApduError as error:
            if error.status != 0x6e03:
                raise
        else:
            raise ValueError(f"accepted {length} bytes")
    for length in INPUT_LENGTHS:
        for count, (label, data) in enumerate(inputs(length), 1):
            compare(f"{length} bytes, {label}", data, app.send(COMPRESSION, data=data))
        print(f"All {count} inputs of length {length} matched before truncation.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9999)
    check(parser.parse_args().port)
