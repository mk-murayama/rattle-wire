# Rattle Wire

**Which argument owns byte 15?** Encode, decode and inspect Solana instruction data with the native [Rattle IDL](https://github.com/RattleSolana/rattlec/blob/eee9c6df9c64ac21383cff5d95dbcc9b195991e5/docs/IDL.md). One Python file with a standard-library core. Build unsigned Solana instructions with the optional solders adapter. No wallet or RPC needed.

[Download source](https://github.com/mk-murayama/rattle-wire/archive/refs/heads/main.zip) · [Rattle Kit](https://github.com/mk-murayama/rattle-kit) · [Compare IDLs](https://github.com/mk-murayama/rattle-diff)

### Install

Use Python 3.10 or later in a virtual environment. From a checkout, run `python -m pip install .` for the CLI and library or `python -m pip install '.[solana]'` for the optional solders adapter. The command `rattle-wire --version` should print 1.0.0. You can also run the single file directly.

### Try it in a terminal

From this directory with Python 3.10 or later, run the following in a POSIX shell.

```sh
data=$(python3 rattle_wire.py examples/route.json encode route \
  '{"legs":[{"market":2,"amount":500,"buy":true}],"limit":null,"memo":"hi"}')
python3 rattle_wire.py examples/route.json inspect "$data"
```

```text
00000  tag                               07
00001  route.legs.length                 01000000
00005  route.legs[0].market              0200
00007  route.legs[0].amount              f401000000000000
00015  route.legs[0].buy                 01
00016  route.limit.present               00
00017  route.memo.length                 02000000
00021  route.memo                        6869
```

The left column is the decimal byte offset. Byte 15 is a boolean. Changing it to 02 makes the instruction invalid. The amount is eight bytes in little-endian order.

```sh
python3 rattle_wire.py examples/route.json decode "$data"
python3 rattle_wire.py examples/route.json accounts route
python3 rattle_wire.py examples/route.json error 0x7d2
```

The last two commands show the required accounts in transaction order and look up error 2002 (MissingSignature). CLI errors go to stderr with status 2.

### Embed in a client

```python
import json
from pathlib import Path
from rattle_wire import Codec

codec = Codec(json.loads(Path("examples/route.json").read_text()))
data = codec.encode("route", {"legs": [], "limit": 0, "memo": "hello"})
assert codec.decode(data)["args"]["limit"] == 0
print(codec.inspect(data)[1])  # (offset, field path, hex) rows
```

Generate your own JSON with `rattlec build program.rt --idl program.json -o program.so`. Use a trusted native `rattle/0.1` schema. Anchor schemas and transaction envelopes are outside this codec's scope.

| IDL value | Python / JSON representation |
| --- | --- |
| Signed and unsigned 8–128 bit integers | Exact integer in range. Avoid passing large values through JavaScript numbers. |
| bool, string | Boolean, UTF-8 text |
| bytes, fixed bytes | Even-length hex string without a prefix |
| pubkey | Base58 string for exactly 32 bytes |
| option | null for absent, otherwise the value. Nested options are rejected. |
| vec, array | List of elements |
| defined | Object with exactly the declared fields |

Decoding rejects trailing bytes, malformed flags, invalid UTF-8 and truncation. Processing limits are 65,536 bytes, 65,536 visited values and 32 nesting levels. Transaction size and program-specific limits still apply. The codec cannot verify on-chain account state or determine which program produced a payload.

### Build an unsigned instruction

Account order, signer flags and writable flags come from the IDL. This example uses two placeholder addresses to illustrate the format.

```python
from rattle_wire import Codec

codec = Codec.load("examples/gate.json")
keys = {"gate": "1" * 31 + "2", "authority": "1" * 32}
ix = codec.instruction("scan", {"ticket": 42}, keys)
assert ix["data"] == "012a00000000000000"
assert ix["accounts"][0]["is_signer"]  # authority goes first
```

For a real program, use the deployed program ID and actual accounts. With the optional adapter, `codec.to_solders(program_id, "scan", {"ticket": 42}, keys)` returns a `solders.instruction.Instruction`. All addresses are base58 strings. The SDK rejects missing, extra, repeated or malformed account keys and checks fixed addresses. It does not derive PDAs, verify account ownership, check balances, sign or send transactions. Use an IDL you trust.

```sh
rattle-wire examples/gate.json instruction scan '{"ticket":42}' \
  '{"authority":"11111111111111111111111111111111","gate":"11111111111111111111111111111112"}'
```

### Version 1 contract

The public Python surface is `Codec(idl)`, `Codec.load(path)`, `encode`, `decode`, `inspect`, `instruction`, `to_solders`, `account` and `event`. Inputs use native rattle/0.1 JSON. The CLI emits JSON for structured results, lowercase hex for encode and a human-readable table for inspect. Validate input types before calling the library and catch `ValueError` for invalid wire data. The CLI returns 0 on success and 2 on input errors. Private helpers, error text and display spacing can change in minor releases.

### Verify

`python3 -m unittest -v` runs offline with the standard library. It includes a fixed byte vector, 1,000 seeded round trips, 2,000 deterministic mutations, integer boundaries and malformed inputs.

For the optional VM test, use Python 3.12 in a virtual environment and Rust with Cargo. The [fixture](examples/route.rt) logs decoded fields. The test compares them with expectations for 52 calls and checks that the dispatcher refuses all 23 truncated prefixes of the example.

It also changes **every byte of the 23-byte reference instruction to every other value**. All 5,865 substitutions must match LiteSVM's acceptance decision. Accepted bytes must re-encode identically, and the logged summary must match the decoded arguments. This covers one reference instruction, not all possible programs.

```sh
cargo install --locked --git https://github.com/RattleSolana/rattlec --rev eee9c6df9c64ac21383cff5d95dbcc9b195991e5 rattlec
python3 -m pip install solders==0.29.0
rattlec build examples/route.rt --strict -o route.so --idl examples/route.json
python3 verify_vm.py
```

### Read accounts and events

The [Gate walkthrough](https://github.com/mk-murayama/rattle-kit/tree/v0.1.0/gate) includes an example event. Use `event` with a single base64 payload or a quoted `Program data: ...` log line. Use `account TYPE BASE64` with the raw account bytes encoded in base64. The Python equivalents are `codec.event(log)` and `codec.account("Gate", raw_bytes)`.

The account reader checks the type discriminator and minimum size, then follows explicit field offsets. It supports integers, booleans, pubkeys, fixed bytes, inline layouts, fixed arrays and bounded lists of supported elements. References and custom discriminator overrides are outside its scope. Extra account space is allowed. Check the account owner, transaction success and emitting program separately before trusting data.

Independent project. [MIT license](LICENSE).
