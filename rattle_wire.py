"""Offline Rattle instruction codec and byte inspector. Python 3.10+."""

import argparse
import base64
import json
import re
import sys
from copy import deepcopy
from pathlib import Path

__version__ = "1.0.0"
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
LIMIT = 65536


def _pubkey(value):
    if not isinstance(value, str) or not 32 <= len(value) <= 44:
        raise ValueError("expected a base58 address")
    n = 0
    for digit in value:
        if digit not in ALPHABET:
            raise ValueError("invalid base58 digit")
        n = n * 58 + ALPHABET.index(digit)
    data = bytes(len(value) - len(value.lstrip("1"))) + n.to_bytes(
        (n.bit_length() + 7) // 8, "big"
    )
    if len(data) != 32:
        raise ValueError("expected a 32-byte address")
    return data


def _address(data):
    n = int.from_bytes(data, "big")
    digits = ""
    while n:
        n, digit = divmod(n, 58)
        digits = ALPHABET[digit] + digits
    return "1" * (32 - len(data.lstrip(b"\0"))) + digits


def _index(items, key):
    if not isinstance(items, list):
        raise TypeError("expected IDL array")
    result = {}
    for item in items:
        if (
            not isinstance(item, dict)
            or key not in item
            or not isinstance(item.get("name"), str)
            or not item["name"]
        ):
            raise ValueError(f"missing name or {key}")
        name = item[key]
        if key != "name" and type(name) is not int:
            raise ValueError(f"expected integer {key}")
        if name in result:
            raise ValueError(f"duplicate {key} {name!r}")
        result[name] = item
    return result


def _hex(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[a-fA-F0-9]{2})*", value):
        raise ValueError("expected even-length hex without prefix")
    return bytes.fromhex(value)


class _Cursor:
    """One ordered walk of the schema for writing, reading and tracing."""

    def __init__(self, types, data=None):
        self.types = types
        self.read = data is not None
        self.buf = data if self.read else bytearray()
        self.pos = 0
        self.rows = []
        self.budget = LIMIT

    def block(self, path, size, value=None):
        start = self.pos
        end = start + size
        if end > LIMIT:
            raise ValueError(f"{path} exceeds byte limit")
        if self.read:
            if end > len(self.buf):
                raise ValueError(f"{path} at byte {start} needs {size} bytes")
            value = self.buf[start:end]
        else:
            if len(value) != size:
                raise ValueError(f"{path} needs {size} bytes")
            self.buf.extend(value)
        self.rows.append((start, path, value.hex()))
        self.pos = end
        return value

    def integer(self, path, kind, value):
        size = int(kind[1:]) // 8
        signed = kind[0] == "i"
        if self.read:
            return int.from_bytes(self.block(path, size), "little", signed=signed)
        if type(value) is not int:
            raise ValueError(f"{path} expects {kind}")
        try:
            raw = value.to_bytes(size, "little", signed=signed)
        except OverflowError:
            raise ValueError(f"{path} outside {kind}") from None
        self.block(path, size, raw)
        return value

    def fields(self, path, fields, obj, depth=0):
        schema = _index(fields, "name")
        if not self.read and (not isinstance(obj, dict) or obj.keys() != schema.keys()):
            raise ValueError(f"{path} expects exactly {list(schema)}")
        return {
            name: self.walk(
                f"{path}.{name}",
                spec["type"],
                None if self.read else obj[name],
                depth + 1,
            )
            for name, spec in schema.items()
        }

    def walk(self, path, kind, value, depth):
        self.budget -= 1
        if depth > 32 or self.budget < 0:
            raise ValueError("value too complex")
        if isinstance(kind, str) and re.fullmatch("[iu](8|16|32|64|128)", kind):
            return self.integer(path, kind, value)
        if kind == "bool":
            if not self.read and type(value) is not bool:
                raise ValueError(f"{path} expects a boolean")
            flag = self.integer(path, "u8", None if self.read else int(value))
            if flag > 1:
                raise ValueError(f"{path} invalid bool")
            return bool(flag)
        if kind == "pubkey":
            return _address(self.block(path, 32, None if self.read else _pubkey(value)))
        if kind in ("bytes", "string") or isinstance(kind, dict) and "bytes" in kind:
            raw = None
            if not self.read:
                if not isinstance(value, str):
                    raise ValueError(f"{path} expects a string")
                raw = value.encode() if kind == "string" else _hex(value)
            size = (
                kind["bytes"]
                if isinstance(kind, dict)
                else self.integer(
                    path + ".length", "u32", None if self.read else len(raw)
                )
            )
            if type(size) is not int or size < 0:
                raise ValueError("invalid byte count")
            data = self.block(path, size, raw)
            return data.decode() if kind == "string" else data.hex()
        if not isinstance(kind, dict) or len(kind) != 1:
            raise ValueError(f"{path} unsupported type {kind}")
        key, inner = next(iter(kind.items()))
        if key == "defined":
            return self.fields(path, self.types[inner]["fields"], value, depth)
        if key == "option":
            if isinstance(inner, dict) and "option" in inner:
                raise ValueError("nested options are ambiguous in JSON")
            flag = self.integer(path + ".present", "u8", int(value is not None))
            if flag > 1:
                raise ValueError(f"{path} invalid option")
            return self.walk(path, inner, value, depth + 1) if flag else None
        if key in ("vec", "array"):
            if not self.read and not isinstance(value, list):
                raise ValueError(f"{path} expects a list")
            if key == "array":
                inner, count = inner
            else:
                count = self.integer(
                    path + ".length", "u32", None if self.read else len(value)
                )
            if type(count) is not int or not 0 <= count <= self.budget:
                raise ValueError(f"{path} invalid element count")
            if not self.read and len(value) != count:
                raise ValueError(f"{path} expects {count} elements")
            return [
                self.walk(
                    f"{path}[{i}]", inner, None if self.read else value[i], depth + 1
                )
                for i in range(count)
            ]
        raise ValueError(f"{path} unsupported type {kind}")


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _tag(spec):
    raw = spec.get("discriminator")
    _require(
        isinstance(raw, list)
        and len(raw) == 8
        and all(type(b) is int and 0 <= b < 256 for b in raw),
        "expected an eight-byte discriminator",
    )
    return bytes(raw)


def _dimensions(kind, layouts):
    """Return width and alignment for an inline field on sBPF."""
    if isinstance(kind, dict) and len(kind) == 1:
        key, arg = next(iter(kind.items()))
        if key == "defined" and isinstance(arg, str) and arg in layouts:
            layout = layouts[arg]
            return layout["size"], layout["align"]
        if key == "bytes" and type(arg) is int and 0 <= arg <= LIMIT:
            return arg, 1
        if key == "ref" and isinstance(arg, str):
            return 8, 8
        if key in ("array", "list") and isinstance(arg, list) and len(arg) == 2:
            inner, count = arg
            _require(type(count) is int and 0 <= count <= LIMIT, "invalid capacity")
            width, align = _dimensions(inner, layouts)
            if key == "array":
                return width * count, align
            align = max(4, align)
            return align + ((width * count + align - 1) // align) * align, align
    if kind == "pubkey":
        return 32, 1
    if kind == "bool":
        return 1, 1
    if isinstance(kind, str) and re.fullmatch("[iu](8|16|32|64|128)", kind):
        width = int(kind[1:]) // 8
        return width, min(width, 8)
    raise ValueError(f"unsupported account field {kind!r}")


def _validate_layouts(layouts, accounts):
    for item in [*layouts.values(), *accounts.values()]:
        size = item.get("size")
        _require(type(size) is int and size >= 0, "invalid layout size")
    for layout in layouts.values():
        align = layout.get("align")
        _require(type(align) is int and align in (1, 2, 4, 8), "invalid alignment")
    tags = set()
    for spec in accounts.values():
        tag = _tag(spec)
        _require(tag not in tags, "duplicate account discriminator")
        tags.add(tag)
    for item in [*layouts.values(), *accounts.values()]:
        end = 0
        for field in _index(item.get("fields"), "name").values():
            offset = field.get("offset")
            width, _ = _dimensions(field.get("type"), layouts)
            _require(
                type(offset) is int
                and end <= offset
                and offset + width <= item["size"],
                f"overlapping or out-of-bounds field {field['name']}",
            )
            end = offset + width


def _validate_packed(fields, types):
    def check(kind, depth=0):
        _require(depth <= 32, "type too deep")
        if isinstance(kind, str) and (
            kind in ("bytes", "string", "pubkey", "bool")
            or re.fullmatch("[iu](8|16|32|64|128)", kind)
        ):
            return
        if isinstance(kind, dict) and len(kind) == 1:
            key, inner = next(iter(kind.items()))
            if key == "defined" and isinstance(inner, str) and inner in types:
                return
            if key == "bytes" and type(inner) is int and 0 <= inner <= LIMIT:
                return
            if key in ("option", "vec"):
                if key == "option" and isinstance(inner, dict) and "option" in inner:
                    raise ValueError("nested options are ambiguous in JSON")
                return check(inner, depth + 1)
            if key == "array" and isinstance(inner, list) and len(inner) == 2:
                _require(
                    type(inner[1]) is int and 0 <= inner[1] <= LIMIT,
                    "invalid array length",
                )
                return check(inner[0], depth + 1)
        raise ValueError(f"unsupported packed type {kind!r}")

    for item in _index(fields, "name").values():
        check(item.get("type"))


def _lookup(table, name, group):
    if name not in table:
        raise ValueError(f"unknown {group} {name!r}")
    return table[name]


def _base64(text):
    _require(
        isinstance(text, str) and len(text) <= 4 * ((LIMIT + 2) // 3),
        "expected bounded base64 data",
    )
    return base64.b64decode(text, validate=True)


class Codec:
    """Codec for a snapshot of a native rattle/0.1 interface."""

    def __init__(self, idl):
        if not isinstance(idl, dict) or idl.get("idl") != "rattle/0.1":
            raise ValueError("expected a native rattle/0.1 IDL")
        idl = deepcopy(idl)
        self.names = _index(idl.get("instructions"), "name")
        self.tags = _index(idl["instructions"], "discriminator")
        if any(type(tag) is not int or not 0 <= tag <= 255 for tag in self.tags):
            raise ValueError("invalid instruction discriminator")
        self.types = _index(idl.get("types", []), "name")
        self.errors = _index(idl.get("errors", []), "code")

        self.layouts = _index(idl.get("layouts", []), "name")
        self.accounts = _index(idl.get("accounts", []), "name")
        _validate_layouts(self.layouts, self.accounts)
        for spec in self.names.values():
            _validate_packed(spec.get("args"), self.types)
            for rule in _index(spec.get("accounts", []), "name").values():
                _require(
                    type(rule.get("signer")) is bool
                    and type(rule.get("writable")) is bool,
                    "invalid account flags",
                )
                if "address" in rule:
                    _pubkey(rule["address"])
        for spec in self.types.values():
            _validate_packed(spec.get("fields"), self.types)
        self.events = {}
        for spec in _index(idl.get("events", []), "name").values():
            _validate_packed(spec.get("fields"), self.types)
            tag = _tag(spec)
            if len(tag) != 8 or tag in self.events:
                raise ValueError("invalid or duplicate event discriminator")
            self.events[tag] = spec

    @classmethod
    def load(cls, path):
        """Load native JSON without silently accepting duplicate object keys."""
        return cls(
            json.loads(Path(path).read_text(encoding="utf8"), object_pairs_hook=_unique)
        )

    def instruction(self, name: str, args: dict, accounts: dict[str, str]) -> dict:
        """Build a JSON-ready instruction with ordered, validated account metas."""
        spec = _lookup(self.names, name, "instruction")
        _require("accounts" in spec, "missing account schema")
        expected = _index(spec["accounts"], "name")
        _require(
            isinstance(accounts, dict) and accounts.keys() == expected.keys(),
            f"{name} expects accounts {list(expected)}",
        )
        metas = []
        seen = set()
        for field, rule in expected.items():
            key = accounts[field]
            _pubkey(key)
            _require(key not in seen, f"duplicate address for {field}")
            _require(
                "address" not in rule or rule["address"] == key,
                f"wrong address for {field}",
            )
            seen.add(key)
            metas.append(
                {
                    "pubkey": key,
                    "is_signer": rule["signer"],
                    "is_writable": rule["writable"],
                }
            )
        return {"accounts": metas, "data": self.encode(name, args).hex()}

    def to_solders(self, program_id, name, args, accounts):
        """Return an unsigned solders Instruction. No connection or signing."""
        from solders.instruction import AccountMeta, Instruction
        from solders.pubkey import Pubkey

        ix = self.instruction(name, args, accounts)
        metas = [
            AccountMeta(
                Pubkey.from_string(m["pubkey"]), m["is_signer"], m["is_writable"]
            )
            for m in ix["accounts"]
        ]
        return Instruction(
            Pubkey.from_string(program_id), bytes.fromhex(ix["data"]), metas
        )

    def event(self, log: str) -> dict:
        """Read a single Program data line or its base64 payload."""
        _require(isinstance(log, str), "expected event text")
        data = _base64(log.removeprefix("Program data: "))
        if len(data) > LIMIT or data[:8] not in self.events:
            raise ValueError("unknown or oversized event")
        spec = self.events[data[:8]]
        cursor = _Cursor(self.types, data)
        cursor.pos = 8
        fields = cursor.fields(spec["name"], spec["fields"], None)
        if cursor.pos != len(data):
            raise ValueError("trailing event data")
        return {"name": spec["name"], "fields": fields}

    def account(self, name: str, data: bytes) -> dict:
        """Read a typed account with an 8-byte discriminator and explicit C offsets."""
        spec = _lookup(self.accounts, name, "account")
        if (
            not isinstance(data, bytes)
            or len(data) < 8 + spec["size"]
            or len(data) > LIMIT
        ):
            raise ValueError("invalid account size")
        if data[:8] != bytes(spec["discriminator"]):
            raise ValueError("wrong account discriminator")
        cursor = _Cursor({}, data)

        def fields(layout, start, depth):
            return {
                f["name"]: value(f["type"], start + f["offset"], depth + 1)
                for f in layout["fields"]
            }

        def value(kind, start, depth):
            if depth > 32 or cursor.budget <= 0:
                raise ValueError("account too complex")
            cursor.pos = start
            if isinstance(kind, dict):
                if "defined" in kind:
                    cursor.budget -= 1
                    return fields(self.layouts[kind["defined"]], start, depth)
                if "array" in kind or "list" in kind:
                    inner, count = kind.get("array", kind.get("list"))
                    stride, align = _dimensions(inner, self.layouts)
                    if "list" in kind:
                        length = cursor.integer("length", "u32", None)
                        if length > count:
                            raise ValueError("list exceeds capacity")
                        count = length
                        start += max(4, align)
                    if not 0 <= count <= cursor.budget:
                        raise ValueError("invalid account array length")
                    return [
                        value(inner, start + i * stride, depth + 1)
                        for i in range(count)
                    ]
            if isinstance(kind, dict) and "ref" in kind:
                raise ValueError("account references require an external resolver")
            return cursor.walk("field", kind, None, depth)

        return fields(spec, 8, 0)

    def encode(self, name: str, args: dict) -> bytes:
        """Encode exactly the named arguments, including the dispatcher tag."""
        spec = _lookup(self.names, name, "instruction")
        cursor = _Cursor(self.types)
        cursor.integer("tag", "u8", spec["discriminator"])
        cursor.fields(name, spec["args"], args)
        return bytes(cursor.buf)

    def inspect(self, data: bytes) -> tuple[dict, list[tuple[int, str, str]]]:
        """Decode and trace byte offsets, field paths and hexadecimal values."""
        if not isinstance(data, bytes) or len(data) > LIMIT:
            raise ValueError("expected up to 65536 bytes")
        cursor = _Cursor(self.types, data)
        tag = cursor.integer("tag", "u8", None)
        if tag not in self.tags:
            raise ValueError(f"unknown tag {tag}")
        spec = self.tags[tag]
        name = spec["name"]
        args = cursor.fields(name, spec["args"], None)
        if cursor.pos != len(data):
            raise ValueError(f"trailing data at byte {cursor.pos}")
        return {"name": name, "args": args}, cursor.rows

    def decode(self, data: bytes) -> dict:
        """Decode one entire instruction into name and args."""
        return self.inspect(data)[0]


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("idl", type=Path)
    sub = parser.add_subparsers(dest="cmd", required=True)
    encode = sub.add_parser("encode")
    encode.add_argument("name")
    encode.add_argument("args", help="JSON object")
    for name in ["decode", "inspect"]:
        sub.add_parser(name).add_argument("hex")
    build = sub.add_parser("instruction")
    for field in ["name", "args", "accounts"]:
        build.add_argument(field)
    sub.add_parser("error").add_argument("code", type=lambda s: int(s, 0))
    sub.add_parser("event").add_argument("log")
    account = sub.add_parser("account")
    account.add_argument("name")
    account.add_argument("base64")
    sub.add_parser("accounts").add_argument("name")
    try:
        opts = parser.parse_args()
        codec = Codec.load(opts.idl)
        if opts.cmd == "encode":
            print(
                codec.encode(
                    opts.name, json.loads(opts.args, object_pairs_hook=_unique)
                ).hex()
            )
            return
        if opts.cmd == "error":
            result = _lookup(codec.errors, opts.code, "error code")
        elif opts.cmd == "instruction":
            result = codec.instruction(
                opts.name,
                json.loads(opts.args, object_pairs_hook=_unique),
                json.loads(opts.accounts, object_pairs_hook=_unique),
            )
        elif opts.cmd == "account":
            result = codec.account(opts.name, _base64(opts.base64))
        elif opts.cmd == "event":
            result = codec.event(opts.log)
        elif opts.cmd == "accounts":
            result = codec.names[opts.name]["accounts"]
        else:
            result, rows = codec.inspect(_hex(opts.hex))
            if opts.cmd == "inspect":
                for offset, path, raw in rows:
                    print(f"{offset:05}  {path:32}  {raw}")
                return
        print(json.dumps(result, indent=2))
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        IndexError,
        RecursionError,
    ) as exc:
        print(f"rattle-wire: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
