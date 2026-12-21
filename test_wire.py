import json
import random
import subprocess
import sys
import unittest
from pathlib import Path

from rattle_wire import Codec

ROOT = Path(__file__).resolve().parent
IDL = ROOT / "examples/route.json"
codec = Codec(json.loads(IDL.read_text()))
sample = {
    "legs": [{"market": 2, "amount": 500, "buy": True}],
    "limit": None,
    "memo": "hi",
}
golden = bytes.fromhex("07010000000200f4010000000000000100020000006869")


class WireTests(unittest.TestCase):
    def test_golden(self):
        self.assertEqual(codec.encode("route", sample), golden)
        value, rows = codec.inspect(golden)
        self.assertEqual(value, {"name": "route", "args": sample})
        self.assertEqual(rows[3], (7, "route.legs[0].amount", "f401000000000000"))
        self.assertEqual("".join(r[2] for r in rows), golden.hex())

    def test_boundaries(self):
        for i in range(len(golden)):
            with self.assertRaises(ValueError):
                codec.decode(golden[:i])
        for data in [
            golden + b"x",
            b"\xff",
            b"\x07" + b"\xff" * 4,
            golden[:-1] + b"\xff",
        ]:
            with self.assertRaises(ValueError):
                codec.decode(data)
        for offset in [15, 16]:
            with self.assertRaises(ValueError):
                codec.decode(golden[:offset] + b"\x02" + golden[offset + 1 :])

    def test_invalid_inputs(self):
        for changes in [
            {"extra": 1},
            {"legs": {}},
            {"legs": [{}]},
            {"limit": False},
            {"limit": 2**64},
            {"limit": -1},
            {"memo": 3},
            {"limit": 1.0},
        ]:
            with self.assertRaises(ValueError):
                codec.encode("route", sample | changes)
        fields = {"owner": "1" * 32, "tag": "12345678", "payload": "", "delta": 0}
        for changes in [
            {"tag": "00"},
            {"payload": "f"},
            {"payload": "zz"},
            {"delta": 2**31},
            {"owner": "1" * 31},
            {"owner": "1" * 33},
            {"owner": "0" * 32},
        ]:
            with self.assertRaises(ValueError):
                codec.encode("identify", fields | changes)

    def test_roundtrip(self):
        rng = random.Random(123)
        for i in range(500):
            args = {
                "legs": [
                    {
                        "market": rng.getrandbits(16),
                        "amount": rng.getrandbits(64),
                        "buy": bool(rng.getrandbits(1)),
                    }
                    for _ in range(i % 5)
                ],
                "limit": None if i % 2 else rng.getrandbits(64),
                "memo": "é🐍" * (i % 7),
            }
            self.assertEqual(codec.decode(codec.encode("route", args))["args"], args)
            data = b"\x09" + rng.randbytes(36) + bytes(4) + rng.randbytes(4)
            self.assertEqual(codec.encode(**codec.decode(data)), data)

    def test_signed_and_fixed(self):
        fields = {"owner": "1" * 32, "tag": "12345678", "payload": "abcd", "delta": -2}
        expected = b"\x09" + bytes(32) + bytes.fromhex("1234567802000000abcdfeffffff")
        self.assertEqual(codec.encode("identify", fields), expected)
        self.assertEqual(codec.decode(expected)["args"], fields)

    def test_types(self):
        for kind, value in [
            ("u128", 2**128 - 1),
            ("i128", -(2**127)),
            ({"array": ["u8", 2]}, [0, 255]),
            ({"option": "bool"}, False),
            ({"vec": "bool"}, [True, False]),
        ]:
            spec = {
                "name": "x",
                "discriminator": 0,
                "args": [{"name": "a", "type": kind}],
            }
            c = Codec({"idl": "rattle/0.1", "instructions": [spec]})
            self.assertEqual(c.decode(c.encode("x", {"a": value}))["args"]["a"], value)

    def test_schema(self):
        spec = {"name": "a", "discriminator": 5, "args": []}
        for other in [
            {"name": "b"},
            {"discriminator": 6},
            {"name": "b", "discriminator": 256},
        ]:
            with self.assertRaises(ValueError):
                Codec({"idl": "rattle/0.1", "instructions": [spec, spec | other]})
        with self.assertRaises(ValueError):
            Codec({"version": "0.1"})

    def test_cli(self):
        def run(*args):
            return subprocess.run(
                [sys.executable, ROOT / "rattle_wire.py", IDL, *args],
                check=False,
                capture_output=True,
                text=True,
            )

        self.assertEqual(
            run("encode", "route", json.dumps(sample)).stdout.strip(), golden.hex()
        )
        self.assertEqual(json.loads(run("decode", golden.hex()).stdout)["args"], sample)
        self.assertIn("MissingSignature", run("error", "0x7d2").stdout)
        self.assertIn("signer", run("accounts", "route").stdout)
        for args in [("decode", "ff"), ("encode", "route", '{"a":1,"a":2}')]:
            out = run(*args)
            self.assertEqual(out.returncode, 2)
            self.assertNotIn("Traceback", out.stderr)


class AccountTests(unittest.TestCase):
    def setUp(self):
        self.codec = Codec(json.loads((ROOT.parent / "gate/gate.json").read_text()))
        self.tag = bytes(self.codec.accounts["Gate"]["discriminator"])

    def test_account_offsets(self):
        data = (
            self.tag
            + bytes(32)
            + (256).to_bytes(8, "little")
            + (1).to_bytes(8, "little")
            + bytes(31)
            + b"\x80"
        )
        expected = {
            "authority": "1" * 32,
            "capacity": 256,
            "admitted": 1,
            "seen": {"words": [0, 0, 0, 2**63]},
        }
        self.assertEqual(self.codec.account("Gate", data + b"padding"), expected)
        for wrong in [bytes(88), data[:-1]]:
            with self.assertRaises(ValueError):
                self.codec.account("Gate", wrong)

    def test_list_padding(self):
        layout = {
            "name": "Set",
            "discriminator": list(self.tag),
            "size": 24,
            "fields": [{"name": "ids", "type": {"list": ["u64", 2]}, "offset": 0}],
        }
        c = Codec({"idl": "rattle/0.1", "instructions": [], "accounts": [layout]})
        tail = bytes(7) + (99).to_bytes(8, "little") + bytes(8)
        self.assertEqual(c.account("Set", self.tag + b"\x01" + tail), {"ids": [99]})
        with self.assertRaises(ValueError):
            c.account("Set", self.tag + b"\x03" + tail)

    def test_event(self):
        import base64

        tag = next(iter(self.codec.events))
        raw = tag + bytes(32) + (42).to_bytes(8, "little") + (5).to_bytes(8, "little")
        payload = base64.b64encode(raw).decode()
        for prefix in ["", "Program data: "]:
            self.assertEqual(
                self.codec.event(prefix + payload),
                {
                    "name": "Admitted",
                    "fields": {"gate": "1" * 32, "ticket": 42, "remaining": 5},
                },
            )
        for wrong in [raw[:-1], raw + b"x", bytes(len(raw))]:
            with self.assertRaises(ValueError):
                self.codec.event(base64.b64encode(wrong).decode())
