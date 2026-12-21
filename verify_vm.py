"""Exercise the Python encoder against the compiled Rattle fixture."""

from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.litesvm import LiteSVM
from solders.pubkey import Pubkey
from solders.transaction import Transaction
from solders.transaction_metadata import FailedTransactionMetadata

from test_wire import codec, golden, sample

if not __debug__:
    raise RuntimeError("Run without -O")
vm = LiteSVM().with_transaction_history(0)
payer = Keypair()
program = Pubkey.new_unique()
vm.add_program_from_file(program, "route.so")
vm.airdrop(payer.pubkey(), 10**9)


def send(ix):
    tx = Transaction.new_signed_with_payer(
        [ix], payer.pubkey(), [payer], vm.latest_blockhash()
    )
    return vm.send_transaction(tx)


def check(name, args, expected):
    ix = codec.to_solders(str(program), name, args, {"user": str(payer.pubkey())})
    assert ix.accounts == [AccountMeta(payer.pubkey(), True, False)]
    out = send(ix)
    assert not isinstance(out, FailedTransactionMetadata), out
    assert "Program log: " + ", ".join(hex(v) for v in expected) in out.logs(), out


check("route", sample, [1, 500, 0, 2, 0])
check("route", {"legs": [], "limit": 2**64 - 1, "memo": "🐍"}, [0, 0, 2**64 - 1, 4, 0])
for i in range(50):
    key = Pubkey.new_unique()
    args = {"owner": str(key), "tag": "11223344", "payload": "ff" * i, "delta": i}
    assert codec.encode("identify", args)[1:33] == bytes(key)
    check("identify", args, [bytes(key)[0], 68, i, i, 0])
for i in range(len(golden)):
    out = send(
        Instruction(program, golden[:i], [AccountMeta(payer.pubkey(), True, False)])
    )
    assert isinstance(out, FailedTransactionMetadata) and "Custom(101)" in str(
        out.err()
    ), out
print("52 valid instructions accepted and 23 truncated instructions rejected")


# Compare every one-byte substitution of the fixed route to the compiled
# dispatcher. A single leg makes the fixture's volume sum overflow-free.
def compare_to_vm(data):
    try:
        result = codec.decode(data)
    except ValueError:
        result = None
    out = send(Instruction(program, data, [AccountMeta(payer.pubkey(), True, False)]))
    if result is None:
        assert isinstance(out, FailedTransactionMetadata), (data.hex(), out)
        expected = 100 if data[0] not in (7, 9) else 101
        assert f"Custom({expected})" in str(out.err()), (data.hex(), out.err())
    else:
        assert not isinstance(out, FailedTransactionMetadata), (data.hex(), out)
        assert codec.encode(**result) == data
        args = result["args"]
        values = [
            len(args["legs"]),
            sum(leg["amount"] for leg in args["legs"]),
            args["limit"] or 0,
            len(args["memo"].encode()),
            0,
        ]
        assert "Program log: " + ", ".join(map(hex, values)) in out.logs(), (
            data.hex(),
            out,
        )
    return result is not None


valid = 0
for offset, old in enumerate(golden):
    for byte in range(256):
        if byte == old:
            continue
        changed = golden[:offset] + bytes([byte]) + golden[offset + 1 :]
        valid += compare_to_vm(changed)
print(
    f"All {len(golden) * 255} single-byte substitutions matched LiteSVM ({valid} valid)"
)
