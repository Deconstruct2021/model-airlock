"""Static pickle opcode walker.

The walker reads opcode bytes and simulates the stack enough to recover
GLOBAL and STACK_GLOBAL references. It never imports the pickle loader and
never calls the objects it names.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pickletools

from model_airlock.constants import MAX_KEPT_STRING, MAX_OPCODES

_CODE2OP = pickletools.code2op


@dataclass
class GlobalUse:
    module: str
    name: str
    offset: int
    opcode: str
    invoked: bool


@dataclass
class OpcodeUse:
    name: str
    offset: int
    detail: str = ""


@dataclass
class WalkResult:
    globals: list[GlobalUse] = field(default_factory=list)
    suspicious_opcodes: list[OpcodeUse] = field(default_factory=list)
    protocol: int | None = None
    saw_stop: bool = False
    error: str | None = None
    opcode_count: int = 0


class _Reader:
    def __init__(self, fileobj, size: int | None) -> None:
        self._file = fileobj
        self.offset = 0
        self.size = size

    def read_exact(self, count: int) -> bytes:
        if count < 0:
            raise ValueError("negative length")
        self._ensure(count)
        buf = bytearray()
        while len(buf) < count:
            chunk = self._file.read(count - len(buf))
            if not chunk:
                raise EOFError(f"needed {count} bytes, got {len(buf)}")
            buf += chunk
        self.offset += count
        return bytes(buf)

    def discard(self, count: int) -> None:
        if count < 0:
            raise ValueError("negative length")
        self._ensure(count)
        left = count
        while left:
            chunk = self._file.read(min(1024 * 1024, left))
            if not chunk:
                raise EOFError(f"needed {count} bytes")
            left -= len(chunk)
        self.offset += count

    def read_line(self, limit: int = 1024 * 1024) -> bytes:
        buf = bytearray()
        while len(buf) <= limit:
            self._ensure(1)
            char = self._file.read(1)
            if not char:
                raise EOFError("unterminated line")
            self.offset += 1
            if char == b"\n":
                return bytes(buf)
            buf += char
        raise ValueError("line exceeds limit")

    def _ensure(self, count: int) -> None:
        if self.size is not None and self.offset + count > self.size:
            raise ValueError("length extends past end of file")


def _pop(stack: list[tuple]) -> tuple:
    if not stack:
        return ("missing",)
    return stack.pop()


def _pop_mark(stack: list[tuple]) -> list[tuple]:
    items: list[tuple] = []
    while stack:
        item = stack.pop()
        if item[0] == "mark":
            items.reverse()
            return items
        items.append(item)
    items.reverse()
    return items


def _text_token(text: str | None) -> tuple:
    if text is None:
        return ("other",)
    return ("str", text)


def _as_text(token: tuple) -> str | None:
    if token and token[0] == "str":
        return str(token[1])
    return None


def walk_pickle(fileobj, size: int | None = None) -> WalkResult:
    """Walk pickle opcodes from the current position of ``fileobj``.

    ``size`` bounds how far a length prefix may read. A length past the end
    stops the walk. Byte blobs are discarded, not stored.
    """

    reader = _Reader(fileobj, size)
    result = WalkResult()
    stack: list[tuple] = []
    memo: dict[int, tuple] = {}
    oversized_noted = False

    def record_global(module: str, name: str, offset: int, opcode: str, invoked: bool) -> None:
        result.globals.append(
            GlobalUse(module=module, name=name, offset=offset, opcode=opcode, invoked=invoked)
        )

    def note_oversized(offset: int) -> None:
        nonlocal oversized_noted
        if oversized_noted:
            return
        result.suspicious_opcodes.append(
            OpcodeUse("OVERSIZED_STRING", offset, "a very long string was not kept on the stack")
        )
        oversized_noted = True

    def read_length(width: str, signed: bool = False) -> int:
        if width == "1":
            length = reader.read_exact(1)[0]
        elif width == "4":
            length = int.from_bytes(reader.read_exact(4), "little", signed=signed)
        else:
            length = int.from_bytes(reader.read_exact(8), "little", signed=signed)
        if length < 0:
            raise ValueError("negative length")
        return length

    def take_text(width: str, signed: bool = False, encoding: str = "utf-8") -> str | None:
        length = read_length(width, signed=signed)
        if length > MAX_KEPT_STRING:
            reader.discard(length)
            note_oversized(reader.offset)
            return None
        return reader.read_exact(length).decode(encoding, "replace")

    def skip_blob(width: str, signed: bool = False) -> None:
        reader.discard(read_length(width, signed=signed))

    def apply_stack(op) -> None:
        names = [getattr(item, "name", "") for item in op.stack_before]
        if "mark" in names or "stackslice" in names:
            _pop_mark(stack)
            leading = 0
            for item_name in names:
                if item_name == "mark":
                    break
                leading += 1
            need = len(op.stack_after) - leading
            if need > 0:
                stack.extend(("other",) for _ in range(need))
            elif need < 0:
                for _ in range(-need):
                    _pop(stack)
            return
        for _ in op.stack_before:
            _pop(stack)
        stack.extend(("other",) for _ in op.stack_after)

    def push_global(module: str, name: str, offset: int, opcode: str, invoked: bool) -> None:
        record_global(module, name, offset, opcode, invoked)
        stack.append(("global", module, name))

    while result.opcode_count < MAX_OPCODES:
        start = reader.offset
        if reader.size is not None and start >= reader.size:
            result.error = "pickle ended before STOP"
            break
        try:
            code_byte = reader.read_exact(1)
        except (EOFError, ValueError) as exc:
            result.error = f"pickle ended before STOP: {exc}"
            break
        op = _CODE2OP.get(code_byte.decode("latin-1"))
        if op is None:
            result.error = f"unknown opcode {code_byte!r} at byte offset {start}"
            break
        result.opcode_count += 1
        name = op.name
        try:
            if name == "STOP":
                _pop(stack)
                result.saw_stop = True
                break
            if name == "PROTO":
                result.protocol = reader.read_exact(1)[0]
                continue
            if name == "FRAME":
                reader.read_exact(8)
                continue
            if name == "MARK":
                stack.append(("mark",))
                continue
            if name == "POP":
                _pop(stack)
                continue
            if name == "DUP":
                stack.append(stack[-1] if stack else ("missing",))
                continue
            if name == "MEMOIZE":
                if stack:
                    memo[len(memo)] = stack[-1]
                continue
            if name in {"PUT", "BINPUT", "LONG_BINPUT"}:
                if name == "PUT":
                    index = int(reader.read_line() or b"0")
                elif name == "BINPUT":
                    index = reader.read_exact(1)[0]
                else:
                    index = int.from_bytes(reader.read_exact(4), "little")
                if stack:
                    memo[index] = stack[-1]
                continue
            if name in {"GET", "BINGET", "LONG_BINGET"}:
                if name == "GET":
                    index = int(reader.read_line() or b"0")
                elif name == "BINGET":
                    index = reader.read_exact(1)[0]
                else:
                    index = int.from_bytes(reader.read_exact(4), "little")
                stack.append(memo.get(index, ("other",)))
                continue
            if name in {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8"}:
                width = {"SHORT_BINUNICODE": "1", "BINUNICODE": "4", "BINUNICODE8": "8"}[name]
                stack.append(_text_token(take_text(width)))
                continue
            if name == "UNICODE":
                raw = reader.read_line()
                stack.append(("str", raw.decode("unicode_escape", "replace")))
                continue
            if name == "STRING":
                raw = reader.read_line()
                stack.append(("str", raw.decode("latin-1", "replace")))
                continue
            if name in {"SHORT_BINSTRING", "BINSTRING"}:
                width = "1" if name == "SHORT_BINSTRING" else "4"
                stack.append(
                    _text_token(take_text(width, signed=name == "BINSTRING", encoding="latin-1"))
                )
                continue
            if name in {"SHORT_BINBYTES", "BINBYTES", "BINBYTES8", "BYTEARRAY8"}:
                width = {
                    "SHORT_BINBYTES": "1",
                    "BINBYTES": "4",
                    "BINBYTES8": "8",
                    "BYTEARRAY8": "8",
                }[name]
                skip_blob(width)
                stack.append(("other",))
                continue
            if name in {"LONG1", "LONG4"}:
                skip_blob("1" if name == "LONG1" else "4", signed=name == "LONG4")
                stack.append(("other",))
                continue
            if name == "GLOBAL":
                module = reader.read_line().decode("utf-8", "replace")
                qualname = reader.read_line().decode("utf-8", "replace")
                push_global(module, qualname, start, name, invoked=False)
                continue
            if name == "INST":
                module = reader.read_line().decode("utf-8", "replace")
                qualname = reader.read_line().decode("utf-8", "replace")
                _pop_mark(stack)
                push_global(module, qualname, start, name, invoked=True)
                continue
            if name == "STACK_GLOBAL":
                qual_token = _pop(stack)
                mod_token = _pop(stack)
                module = _as_text(mod_token)
                qualname = _as_text(qual_token)
                if module is None or qualname is None:
                    result.suspicious_opcodes.append(
                        OpcodeUse(
                            "STACK_GLOBAL",
                            start,
                            "STACK_GLOBAL operands were not plain strings",
                        )
                    )
                    stack.append(("other",))
                else:
                    push_global(module, qualname, start, name, invoked=False)
                continue
            if name in {"REDUCE", "NEWOBJ"}:
                _pop(stack)
                fn = _pop(stack)
                if len(fn) >= 3 and fn[0] == "global":
                    record_global(fn[1], fn[2], start, name, invoked=True)
                stack.append(("other",))
                continue
            if name == "NEWOBJ_EX":
                _pop(stack)
                _pop(stack)
                fn = _pop(stack)
                if len(fn) >= 3 and fn[0] == "global":
                    record_global(fn[1], fn[2], start, name, invoked=True)
                stack.append(("other",))
                continue
            if name == "OBJ":
                items = _pop_mark(stack)
                if items and len(items[0]) >= 3 and items[0][0] == "global":
                    record_global(items[0][1], items[0][2], start, name, invoked=True)
                stack.append(("other",))
                continue
            if name == "PERSID":
                text = reader.read_line().decode("utf-8", "replace")
                result.suspicious_opcodes.append(OpcodeUse(name, start, text[:120]))
                stack.append(("other",))
                continue
            if name == "BINPERSID":
                _pop(stack)
                result.suspicious_opcodes.append(OpcodeUse(name, start))
                stack.append(("other",))
                continue
            if name in {"EXT1", "EXT2", "EXT4"}:
                if name == "EXT1":
                    code = reader.read_exact(1)[0]
                elif name == "EXT2":
                    code = int.from_bytes(reader.read_exact(2), "little")
                else:
                    code = int.from_bytes(reader.read_exact(4), "little", signed=True)
                result.suspicious_opcodes.append(
                    OpcodeUse(name, start, f"extension code {code}")
                )
                stack.append(("other",))
                continue
            if name in {"INT", "LONG", "FLOAT"}:
                reader.read_line()
                stack.append(("other",))
                continue
            if name == "BINFLOAT":
                reader.read_exact(8)
                stack.append(("other",))
                continue
            if name == "BININT":
                reader.read_exact(4)
                stack.append(("other",))
                continue
            if name == "BININT1":
                reader.read_exact(1)
                stack.append(("other",))
                continue
            if name == "BININT2":
                reader.read_exact(2)
                stack.append(("other",))
                continue
            apply_stack(op)
        except (EOFError, ValueError) as exc:
            result.error = f"{name} at byte offset {start}: {exc}"
            break
    else:
        result.error = f"stopped after {MAX_OPCODES} opcodes"
    return result
