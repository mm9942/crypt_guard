# Proof message test vectors

Fixed byte vectors for the four proof messages, the outer frame and the
signed transcript of `crypt_guard_tls`, as specified in section 3.3 of
`docs/plans/tls-identity-e2ee-plan.md`.

The generator `gen_proof_vectors.py` was written from the specification
alone, without looking at the Rust implementation, so that the vectors are an
independent check of the encoder and not a copy of it.
The only values taken from elsewhere are the constants of the `reference`
case (transcript domain, the two role labels, protocol version), which were
read from the source of the public reference project; the layouts were not.

## Scope and limits

- The vectors cover **encoding only**: message layouts, length prefixes,
  integer byte order, the frame prefix and the bytes that get signed.
- `server_signature` and `client_signature` are fixed byte patterns of the
  ML-DSA-65 signature length (3309 bytes). They are **not valid signatures**
  and nothing here tests signing, verification, freshness, replay handling
  or TLS.
- `binding` is an arbitrary fixed 32-byte value, not the output of a real
  TLS exporter.
- Matching these vectors shows byte compatibility of the encoder for the
  listed inputs. It is not a security claim. No external audit of the
  protocol or of the implementation has taken place.

## Files

| File | Content |
|---|---|
| `gen_proof_vectors.py` | generator, Python 3, standard library only |
| `proof_vectors.json` | generated vectors |
| `SHA256SUMS` | SHA-256 of the two files above |

## Layouts used by the generator

All integers are big-endian. `lp16(x)` is a `u16` length followed by `x`,
`lp32(x)` a `u32` length followed by `x`.

```
ClientHello   01 ‖ version u16 ‖ lp16(client_id) ‖ lp16(server_id) ‖ client_nonce[32] ‖ client_time_ms u64
ServerHello   02 ‖ version u16 ‖ lp16(server_id) ‖ server_nonce[32] ‖ server_time_ms u64 ‖ lp32(signature)
ClientFinish  03 ‖ lp32(signature)
ServerAccept  04
Frame         u32 length ‖ payload            (payload at most 16 KiB)
Signed bytes  transcript_domain ‖ lp32(role_label) ‖ version u16 ‖ lp32(client_id) ‖ lp32(server_id)
              ‖ client_nonce[32] ‖ server_nonce[32] ‖ client_time_ms u64 ‖ server_time_ms u64 ‖ lp32(binding)
```

Identifiers use a `u16` length on the wire and a `u32` length in the signed
bytes. The transcript domain has no length prefix. The generator validates
identifiers as the specification defines them (1 to 256 bytes of UTF-8, no
control characters, not whitespace-only) and uses their bytes verbatim.

## JSON schema

`proof_vectors.json` is `{"cases": [ case, ... ]}`. Byte strings are
lower-case hex without separators.

| Field | Type | Meaning |
|---|---|---|
| `name` | string | case name |
| `transcript_domain` | hex | domain prefix of the signed bytes |
| `server_role_label` | hex | role label in the bytes the server signs |
| `client_role_label` | hex | role label in the bytes the client signs |
| `protocol_version` | int | `u16` |
| `client_id`, `server_id` | string | identifiers (JSON strings, non-ASCII escaped as `\uXXXX`) |
| `client_nonce`, `server_nonce` | hex | 32 bytes each |
| `client_time_ms`, `server_time_ms` | int | `u64`; values go up to 2^64 - 1, parse them as unsigned 64-bit integers, not as floats |
| `binding` | hex | 32 bytes |
| `server_signature` | hex | placeholder, 3309 bytes, byte `i` = `i mod 251` |
| `client_signature` | hex | placeholder, 3309 bytes, byte `i` = `255 - (i mod 253)` |
| `client_hello` | hex | ClientHello payload, without the frame prefix |
| `server_hello` | hex | ServerHello payload carrying `server_signature` |
| `client_finish` | hex | ClientFinish payload carrying `client_signature` |
| `server_accept` | hex | ServerAccept payload |
| `client_hello_frame` | hex | `client_hello` with the `u32` length prefix |
| `server_signing_bytes` | hex | bytes the server signs |
| `client_signing_bytes` | hex | bytes the client signs |

## Cases

| Name | Purpose |
|---|---|
| `neutral` | domain `example.app/proof/v1\0`, role labels `server` / `client`, version 1, ids `alice-laptop` / `relay-1` |
| `reference` | constants of a public reference implementation of the same layout: domain `harw-node-transport/handshake/v1\0`, role labels `server-signs` / `client-signs`, version 1, client `node-b`, server `node-a`, client nonce 32 x `03`, server nonce 32 x `a5`, both times 1700000000000, binding `00..1f` |
| `edge-max-id-max-ints` | 256-byte ASCII client id, 1-byte server id, version `0xFFFF`, both times 2^64 - 1 |
| `edge-utf8-ids` | identifiers with 2-, 3- and 4-byte UTF-8 sequences, version `0x0102`, times 0 and 1 |
| `edge-utf8-256-byte-ids` | two 256-byte identifiers made only of multi-byte characters (the limit counts bytes, not characters) |

The exact inputs of every case are the `CASES` list in the generator.

## Regenerate and verify

```
python3 gen_proof_vectors.py            # rewrites proof_vectors.json
python3 gen_proof_vectors.py --check    # compares without writing
sha256sum -c SHA256SUMS
```

The output is deterministic. After an intended change, regenerate
`SHA256SUMS` with `sha256sum gen_proof_vectors.py proof_vectors.json > SHA256SUMS`.

## Cross-check

Date: 2026-12-26.

The `reference` case was compared against the encoder of the public
reference project whose constants it uses. The reference source was run
unmodified in a scratch copy outside this repository: the only additions to
the copy were one test module and the line that declares it; no encoder,
transcript or framing code was changed. That test built ClientHello,
ServerHello, ClientFinish, ServerAccept, the framed ClientHello and the
transcript for both roles with the reference crate's own types and functions
from the inputs of the `reference` case (including the two placeholder
signatures and the binding), checked that the reference decoders for
ClientHello, ServerHello and ClientFinish return the original values, and
printed hex. ServerAccept and the frame were encoded only, not decoded back.
It was run once and passed.

The comparison was repeated by a second, separately written Python
encoder and strict decoder (not part of this repository) over all five
cases: every expected field re-derived from the case inputs, every message
parsed back without trailing bytes, lengths checked. No mismatch was found.
That second check shares the specification with the generator, so it guards
against slips in the generator, not against an error in the specification.

Compared byte for byte with `proof_vectors.json`:

| Item | Bytes | Result |
|---|---|---|
| transcript domain constant | 33 | identical |
| protocol version constant | - | identical (1) |
| `client_hello` | 59 | identical |
| `server_hello` | 3364 | identical |
| `client_finish` | 3314 | identical |
| `server_accept` | 1 | identical |
| `client_hello_frame` | 63 | identical |
| `server_signing_bytes` | 187 | identical |
| `client_signing_bytes` | 187 | identical |

The two role labels are private constants of the reference and were not
printed on their own; they are covered by the two signing-byte comparisons.

Not covered by the cross-check: the other four cases (their domain, role
labels and versions differ from the reference constants, so the reference
encoder cannot produce them), real signatures, and any behaviour beyond
encoding. Neither the test file nor any reference source is part of this
repository.
