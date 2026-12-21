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
