import json
import random
import subprocess
import sys
import unittest
from pathlib import Path

from rattle_wire import Codec

ROOT = Path(__file__).parent
GATE = ROOT / "examples/gate.json"
ADDRESS = "1" * 32
OTHER = "1" * 31 + "2"
KEYS = {"gate": OTHER, "authority": ADDRESS}


class InstructionTests(unittest.TestCase):
    def setUp(self):
        self.codec = Codec.load(GATE)

    def test_metas_in_declaration_order(self):
        ix = self.codec.instruction("scan", {"ticket": 42}, KEYS)
        self.assertEqual(
            ix,
            {
                "accounts": [
                    {"pubkey": ADDRESS, "is_signer": True, "is_writable": False},
                    {"pubkey": OTHER, "is_signer": False, "is_writable": True},
                ],
                "data": "012a00000000000000",
            },
        )
        opened = self.codec.instruction("open", {"capacity": 256}, KEYS)
        self.assertTrue(opened["accounts"][1]["is_signer"])

    def test_wrong_accounts(self):
        for keys in [
            {},
            KEYS | {"extra": ADDRESS},
            KEYS | {"gate": ADDRESS},
            KEYS | {"gate": "O" * 32},
            KEYS | {"authority": "1" * 30},
        ]:
            with self.assertRaises(ValueError):
                self.codec.instruction("scan", {"ticket": 1}, keys)

    def test_fixed_address_and_snapshot(self):
        src = json.loads(GATE.read_text())
        rule = src["instructions"][1]["accounts"][0]
        rule["address"] = OTHER
        c = Codec(src)
        rule["address"] = ADDRESS
        with self.assertRaisesRegex(ValueError, "wrong address"):
            c.instruction("scan", {"ticket": 1}, KEYS)

    def test_cli_build(self):
        run = subprocess.run(
            [
                sys.executable,
                ROOT / "rattle_wire.py",
                GATE,
                "instruction",
                "scan",
                '{"ticket":42}',
                json.dumps(KEYS),
            ],
            capture_output=True,
            check=True,
        )
        self.assertEqual(
            json.loads(run.stdout), self.codec.instruction("scan", {"ticket": 42}, KEYS)
        )

    def test_layout_rules(self):
        for field, value in [
            ("size", 10),
            ("discriminator", [1] * 7),
            ("discriminator", 8),
        ]:
            src = json.loads(GATE.read_text())
            src["accounts"][0][field] = value
            with self.assertRaises(ValueError):
                Codec(src)
        for offset in [-1, 0, 79, True]:
            src = json.loads(GATE.read_text())
            src["accounts"][0]["fields"][2]["offset"] = offset
            with self.assertRaises(ValueError):
                Codec(src)

    def test_malformed_types(self):
        for kind in [
            {"bytes": -1},
            {"option": {"option": "u8"}},
            {"defined": "Unknown"},
            {"bytes": 8, "array": ["bool", 8]},
            {"vec": "float"},
        ]:
            src = json.loads(GATE.read_text())
            src["instructions"][0]["args"][0]["type"] = kind
            with self.assertRaises(ValueError):
                Codec(src)

    def test_numeric_boundaries(self):
        for signed in (True, False):
            for width in [8, 16, 32, 64, 128]:
                kind = ("i" if signed else "u") + str(width)
                spec = {
                    "name": "number",
                    "discriminator": 255,
                    "args": [{"name": "x", "type": kind}],
                }
                c = Codec({"idl": "rattle/0.1", "instructions": [spec]})
                low = -(1 << (width - 1)) if signed else 0
                high = low + (1 << width) - 1
                for x in [low, 0, high]:
                    data = c.encode("number", {"x": x})
                    self.assertEqual(
                        data, b"\xff" + x.to_bytes(width // 8, "little", signed=signed)
                    )
                    self.assertEqual(c.decode(data)["args"]["x"], x)
                for x in [low - 1, high + 1, True, 0.5]:
                    with self.assertRaises(ValueError):
                        c.encode("number", {"x": x})

    def test_mutated_data_is_rejected_or_canonical(self):
        rng = random.Random(1776)
        c = Codec.load(ROOT / "examples/route.json")
        data = c.encode(
            "route",
            {
                "legs": [{"market": 12, "amount": 77, "buy": True}],
                "memo": "⚡",
                "limit": 123,
            },
        )
        for _ in range(2000):
            buf = bytearray(data)
            buf[rng.randrange(len(buf))] ^= rng.randint(1, 255)
            try:
                decoded = c.decode(bytes(buf))
            except ValueError:
                continue
            self.assertEqual(c.encode(**decoded), bytes(buf))

    def test_resource_limits(self):
        c = Codec.load(ROOT / "examples/route.json")
        with self.assertRaises(ValueError):
            c.decode(bytes(65537))
        with self.assertRaises(ValueError):
            c.encode("route", {"legs": [], "memo": "a" * 65536, "limit": None})
        with self.assertRaises(ValueError):
            c.decode(b"\x07\xff\xff\xff\xff")
