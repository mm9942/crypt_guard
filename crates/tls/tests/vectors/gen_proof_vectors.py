#!/usr/bin/env python3
"""Generate fixed test vectors for the proof messages of crypt_guard_tls.

Written from the specification only (docs/plans/tls-identity-e2ee-plan.md,
section 3.3: message layouts, signed transcript, framing). It does not use
and was not derived from the Rust implementation, so that the vectors are an
independent check of it.

Standard library only. Usage:

    python3 gen_proof_vectors.py            # writes proof_vectors.json next to this file
    python3 gen_proof_vectors.py --check    # fails if the file on disk differs

The signatures in the vectors are fixed byte patterns of the ML-DSA-65
signature length, NOT valid signatures. The vectors cover encoding only.
"""

import json
import os
import struct
import sys
import unicodedata

# --- constants from section 3.3 ------------------------------------------------

TAG_CLIENT_HELLO = 0x01
TAG_SERVER_HELLO = 0x02
TAG_CLIENT_FINISH = 0x03
TAG_SERVER_ACCEPT = 0x04

NONCE_LEN = 32
BINDING_LEN = 32
SIGNATURE_LEN = 3309          # ML-DSA-65 (FIPS 204)
MAX_FRAME = 16 * 1024         # frame limit, payload bytes
MAX_ID_LEN = 256              # PeerId: 1 to 256 bytes of UTF-8

U64_MAX = (1 << 64) - 1


# --- primitive encoders (all integers big-endian) ------------------------------

def u16(value):
    if not 0 <= value <= 0xFFFF:
        raise ValueError("u16 out of range")
    return struct.pack(">H", value)


def u32(value):
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("u32 out of range")
    return struct.pack(">I", value)


def u64(value):
    if not 0 <= value <= U64_MAX:
        raise ValueError("u64 out of range")
    return struct.pack(">Q", value)


def lp16(data):
    """u16 BE length, then the bytes."""
    return u16(len(data)) + data


def lp32(data):
    """u32 BE length, then the bytes."""
    return u32(len(data)) + data


def peer_id_bytes(text):
    """Validates an identifier as section 3.3 defines PeerId and returns its
    UTF-8 bytes verbatim (no trimming, no normalisation)."""
    raw = text.encode("utf-8")
    if not 1 <= len(raw) <= MAX_ID_LEN:
        raise ValueError("identifier must be 1 to 256 bytes")
    if any(unicodedata.category(ch) == "Cc" for ch in text):
        raise ValueError("identifier contains a control character")
    if text.strip() == "":
        raise ValueError("identifier is whitespace-only")
    return raw


def fixed(data, length, what):
    if len(data) != length:
        raise ValueError("%s must be %d bytes" % (what, length))
    return data


# --- messages -------------------------------------------------------------------

def client_hello(version, client_id, server_id, client_nonce, client_time_ms):
    # 01 || version u16 || lp16(client_id) || lp16(server_id) || client_nonce[32] || client_time_ms u64
    return (bytes([TAG_CLIENT_HELLO]) + u16(version)
            + lp16(peer_id_bytes(client_id)) + lp16(peer_id_bytes(server_id))
            + fixed(client_nonce, NONCE_LEN, "client nonce") + u64(client_time_ms))


def server_hello(version, server_id, server_nonce, server_time_ms, signature):
    # 02 || version u16 || lp16(server_id) || server_nonce[32] || server_time_ms u64 || lp32(signature)
    return (bytes([TAG_SERVER_HELLO]) + u16(version)
            + lp16(peer_id_bytes(server_id))
            + fixed(server_nonce, NONCE_LEN, "server nonce") + u64(server_time_ms)
            + lp32(signature))


def client_finish(signature):
    # 03 || lp32(signature)
    return bytes([TAG_CLIENT_FINISH]) + lp32(signature)


def server_accept():
    # 04
    return bytes([TAG_SERVER_ACCEPT])


def frame(payload):
    # u32 BE length || payload, limit 16 KiB
    if len(payload) > MAX_FRAME:
        raise ValueError("frame above the 16 KiB limit")
    return u32(len(payload)) + payload


def signing_bytes(domain, role_label, version, client_id, server_id,
                  client_nonce, server_nonce, client_time_ms, server_time_ms,
                  binding):
    # transcript_domain || lp32(role_label) || version u16 || lp32(client_id)
    # || lp32(server_id) || client_nonce[32] || server_nonce[32]
    # || client_time_ms u64 || server_time_ms u64 || lp32(binding)
    return (domain + lp32(role_label) + u16(version)
            + lp32(peer_id_bytes(client_id)) + lp32(peer_id_bytes(server_id))
            + fixed(client_nonce, NONCE_LEN, "client nonce")
            + fixed(server_nonce, NONCE_LEN, "server nonce")
            + u64(client_time_ms) + u64(server_time_ms)
            + lp32(fixed(binding, BINDING_LEN, "binding")))


# --- fixed inputs ---------------------------------------------------------------

def server_signature_placeholder():
    """3309 bytes, byte i = i mod 251. Not a valid signature."""
    return bytes(i % 251 for i in range(SIGNATURE_LEN))


def client_signature_placeholder():
    """3309 bytes, byte i = 255 - (i mod 253). Not a valid signature."""
    return bytes(255 - (i % 253) for i in range(SIGNATURE_LEN))


NEUTRAL_DOMAIN = b"example.app/proof/v1\x00"

CASES = [
    {
        "name": "neutral",
        "transcript_domain": NEUTRAL_DOMAIN,
        "server_role_label": b"server",
        "client_role_label": b"client",
        "protocol_version": 1,
        "client_id": "alice-laptop",
        "server_id": "relay-1",
        "client_nonce": bytes(range(0x10, 0x30)),
        "server_nonce": bytes(range(0xE0, 0x100)),
        "client_time_ms": 1750000000000,
        "server_time_ms": 1750000000123,
        "binding": bytes(range(0x80, 0xA0)),
    },
    {
        # Constants and fixture values of the public reference project.
        "name": "reference",
        "transcript_domain": b"harw-node-transport/handshake/v1\x00",
        "server_role_label": b"server-signs",
        "client_role_label": b"client-signs",
        "protocol_version": 1,
        "client_id": "node-b",
        "server_id": "node-a",
        "client_nonce": bytes([0x03]) * 32,
        "server_nonce": bytes([0xA5]) * 32,
        "client_time_ms": 1700000000000,
        "server_time_ms": 1700000000000,
        "binding": bytes(range(0x00, 0x20)),
    },
    {
        # Longest client id, shortest server id, extreme integers.
        "name": "edge-max-id-max-ints",
        "transcript_domain": NEUTRAL_DOMAIN,
        "server_role_label": b"server",
        "client_role_label": b"client",
        "protocol_version": 0xFFFF,
        "client_id": "".join(chr(ord("a") + i % 26) for i in range(256)),
        "server_id": "s",
        "client_nonce": bytes([0x00]) * 32,
        "server_nonce": bytes([0xFF]) * 32,
        "client_time_ms": U64_MAX,
        "server_time_ms": U64_MAX,
        "binding": bytes([0xFF]) * 32,
    },
    {
        # Multi-byte UTF-8 identifiers (2-, 3- and 4-byte sequences), a
        # version whose two bytes differ, zero and small times.
        "name": "edge-utf8-ids",
        "transcript_domain": NEUTRAL_DOMAIN,
        "server_role_label": b"server",
        "client_role_label": b"client",
        "protocol_version": 0x0102,
        "client_id": "zo\u00eb-\u624b\u673a-\U0001F4F1",
        "server_id": "rel\u00e9-\u03b2",
        "client_nonce": bytes(range(0x00, 0x20)),
        "server_nonce": bytes(range(0x20, 0x40)),
        "client_time_ms": 0,
        "server_time_ms": 1,
        "binding": bytes([0x5A]) * 32,
    },
    {
        # 256-byte identifiers made only of multi-byte characters
        # (128 two-byte and 64 four-byte characters): the limit counts bytes.
        "name": "edge-utf8-256-byte-ids",
        "transcript_domain": NEUTRAL_DOMAIN,
        "server_role_label": b"server",
        "client_role_label": b"client",
        "protocol_version": 1,
        "client_id": "\u00e9" * 128,
        "server_id": "\U0001F511" * 64,
        "client_nonce": bytes([0xC3]) * 32,
        "server_nonce": bytes([0x3C]) * 32,
        "client_time_ms": 0x0102030405060708,
        "server_time_ms": 0x8877665544332211,
        "binding": bytes(range(0xFF, 0xDF, -1)),
    },
]


def build_case(inp):
    server_sig = server_signature_placeholder()
    client_sig = client_signature_placeholder()
    hello = client_hello(inp["protocol_version"], inp["client_id"], inp["server_id"],
                         inp["client_nonce"], inp["client_time_ms"])
    common = (inp["protocol_version"], inp["client_id"], inp["server_id"],
              inp["client_nonce"], inp["server_nonce"],
              inp["client_time_ms"], inp["server_time_ms"], inp["binding"])
    out = {
        "name": inp["name"],
        "transcript_domain": inp["transcript_domain"].hex(),
        "server_role_label": inp["server_role_label"].hex(),
        "client_role_label": inp["client_role_label"].hex(),
        "protocol_version": inp["protocol_version"],
        "client_id": inp["client_id"],
        "server_id": inp["server_id"],
        "client_nonce": inp["client_nonce"].hex(),
        "server_nonce": inp["server_nonce"].hex(),
        "client_time_ms": inp["client_time_ms"],
        "server_time_ms": inp["server_time_ms"],
        "binding": inp["binding"].hex(),
        "server_signature": server_sig.hex(),
        "client_signature": client_sig.hex(),
        "client_hello": hello.hex(),
        "server_hello": server_hello(inp["protocol_version"], inp["server_id"],
                                     inp["server_nonce"], inp["server_time_ms"],
                                     server_sig).hex(),
        "client_finish": client_finish(client_sig).hex(),
        "server_accept": server_accept().hex(),
        "client_hello_frame": frame(hello).hex(),
        "server_signing_bytes": signing_bytes(inp["transcript_domain"],
                                              inp["server_role_label"], *common).hex(),
        "client_signing_bytes": signing_bytes(inp["transcript_domain"],
                                              inp["client_role_label"], *common).hex(),
    }
    # Every message must fit one frame.
    for key in ("client_hello", "server_hello", "client_finish", "server_accept"):
        frame(bytes.fromhex(out[key]))
    return out


def render():
    doc = {"cases": [build_case(c) for c in CASES]}
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def main(argv):
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proof_vectors.json")
    text = render()
    if "--check" in argv[1:]:
        with open(path, "r", encoding="ascii", newline="") as handle:
            if handle.read() != text:
                print("proof_vectors.json is out of date", file=sys.stderr)
                return 1
        print("proof_vectors.json is up to date")
        return 0
    with open(path, "w", encoding="ascii", newline="") as handle:
        handle.write(text)
    print("wrote %s (%d cases)" % (path, len(CASES)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
