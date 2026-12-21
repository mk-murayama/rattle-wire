"""Offline Rattle instruction codec and byte inspector. Python 3.10+."""

import argparse
import base64
import json
import re
import sys
from pathlib import Path

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
LIMIT = 65536


def _pubkey(value):
    if not isinstance(value, str) or not 32 <= len(value) <= 44:
        raise ValueError("expected a base58 address")
    n = 0
    for digit in value:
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
    result = {}
    for item in items:
        name = item[key]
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


class Codec:
    def __init__(self, idl):
        if not isinstance(idl, dict) or idl.get("idl") != "rattle/0.1":
            raise ValueError("expected a native rattle/0.1 IDL")
        self.names = _index(idl["instructions"], "name")
        self.tags = _index(idl["instructions"], "discriminator")
        if any(type(tag) is not int or not 0 <= tag <= 255 for tag in self.tags):
            raise ValueError("invalid instruction discriminator")
        self.types = _index(idl.get("types", []), "name")
        self.errors = _index(idl.get("errors", []), "code")

        self.layouts = _index(idl.get("layouts", []), "name")
        self.accounts = _index(idl.get("accounts", []), "name")
        self.events = {}
        for spec in idl.get("events", []):
            tag = bytes(spec["discriminator"])
            if len(tag) != 8 or tag in self.events:
                raise ValueError("invalid or duplicate event discriminator")
            self.events[tag] = spec

    def event(self, log):
        """Read a single Program data line or its base64 payload."""
        data = base64.b64decode(log.removeprefix("Program data: "), validate=True)
        if len(data) > LIMIT or data[:8] not in self.events:
            raise ValueError("unknown or oversized event")
        spec = self.events[data[:8]]
        cursor = _Cursor(self.types, data)
        cursor.pos = 8
        fields = cursor.fields(spec["name"], spec["fields"], None)
        if cursor.pos != len(data):
            raise ValueError("trailing event data")
        return {"name": spec["name"], "fields": fields}

    def account(self, name, data):
        """Read a typed account with an 8-byte discriminator and explicit C offsets."""
        spec = self.accounts[name]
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

        def dimensions(kind):
            if isinstance(kind, dict):
                if "defined" in kind:
                    layout = self.layouts[kind["defined"]]
                    return layout["size"], layout["align"]
                if "bytes" in kind:
                    return kind["bytes"], 1
            elif kind == "pubkey":
                return 32, 1
            elif kind == "bool":
                return 1, 1
            elif isinstance(kind, str) and re.fullmatch("[iu](8|16|32|64|128)", kind):
                width = int(kind[1:]) // 8
                return width, min(8, width)
            raise ValueError(f"unsupported account field {kind}")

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
                    stride, align = dimensions(inner)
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
            dimensions(kind)
            return cursor.walk("field", kind, None, depth)

        return fields(spec, 8, 0)

    def encode(self, name, args):
        spec = self.names[name]
        cursor = _Cursor(self.types)
        cursor.integer("tag", "u8", spec["discriminator"])
        cursor.fields(name, spec["args"], args)
        return bytes(cursor.buf)

    def inspect(self, data):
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

    def decode(self, data):
        return self.inspect(data)[0]


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("idl", type=Path)
    sub = parser.add_subparsers(dest="cmd", required=True)
    encode = sub.add_parser("encode")
    encode.add_argument("name")
    encode.add_argument("args", help="JSON object")
    for name in ["decode", "inspect"]:
        sub.add_parser(name).add_argument("hex")
    sub.add_parser("error").add_argument("code", type=lambda s: int(s, 0))
    sub.add_parser("event").add_argument("log")
    account = sub.add_parser("account")
    account.add_argument("name")
    account.add_argument("base64")
    sub.add_parser("accounts").add_argument("name")
    try:
        opts = parser.parse_args()
        codec = Codec(
            json.loads(opts.idl.read_text(encoding="utf8"), object_pairs_hook=_unique)
        )
        if opts.cmd == "encode":
            print(
                codec.encode(
                    opts.name, json.loads(opts.args, object_pairs_hook=_unique)
                ).hex()
            )
            return
        if opts.cmd == "error":
            result = codec.errors[opts.code]
        elif opts.cmd == "account":
            result = codec.account(
                opts.name, base64.b64decode(opts.base64, validate=True)
            )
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
