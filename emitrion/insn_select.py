"""Centralized badchar-aware x86-32 instruction selection.

Several logical operations have more than one valid machine encoding.  When
the manifest forbids a byte that one encoding's *opcode* (not its immediate)
would emit, the emitter must choose a different encoding that is equivalent
for whatever the surrounding code actually depends on.  Historically each
site made that choice by hand (see the ad-hoc ``if 0x3b in badchars`` guards
in build.py), which does not scale and is easy to get wrong.

This module centralizes the choice.  ``select_add_imm`` / ``select_sub_imm`` /
``select_cmp_word_eq`` each build an ordered list of candidate encodings and
return the first one that is acceptable, where acceptable means all three of:

1. Byte-clean: every byte of the *complete* assembled instruction sequence
   (opcode + ModRM/SIB/displacement + immediate, including the mov/xor that
   ``encode_dword`` emits for a masked immediate) is outside the badchar set.
   We model the bytes here; ``tests/test_insn_select.py`` pins the model
   against nasm, and the final-binary scanner is the hard backstop.

2. Liveness-safe: the encoding does not clobber any register the caller lists
   as live.  The scratch register for a reg-temp encoding is chosen from the
   registers that are provably free, never blindly from the operands.

3. Flag-safe: the encoding reproduces every EFLAGS bit the caller declares as
   consumed downstream.  ``add`` / ``sub`` write all arithmetic flags, so a
   reg-temp ``add``/``sub`` reproduces them all; ``lea`` writes none, so it is
   only offered when no flag is consumed; the ``movzx``+``sub`` replacement for
   a word compare reproduces ZF (the equality bit a ``jz``/``jne`` reads) but
   NOT CF/OF/SF, so it is offered only when ZF is the sole flag consumed.

If no candidate is acceptable the build fails loudly (``InstructionSelectionError``)
rather than silently emitting a forbidden byte.
"""
from __future__ import annotations

from dataclasses import dataclass


class InstructionSelectionError(ValueError):
    """Raised when no badchar-clean, liveness- and flag-safe encoding exists."""


ALL_FLAGS = frozenset({"CF", "PF", "AF", "ZF", "SF", "OF"})
NO_FLAGS: frozenset[str] = frozenset()

_REG = {
    "eax": 0, "ecx": 1, "edx": 2, "ebx": 3,
    "esp": 4, "ebp": 5, "esi": 6, "edi": 7,
}
_REG8 = {"al": 0, "cl": 1, "dl": 2, "bl": 3, "ah": 4, "ch": 5, "dh": 6, "bh": 7}
_REG16 = {"ax": 0, "cx": 1, "dx": 2, "bx": 3, "sp": 4, "bp": 5, "si": 6, "di": 7}
# Parent 32-bit register for each 8/16/32-bit name, for the xchg-through-EAX
# mask form (see select_xor_mask).
_XOR_PARENT = {
    "al": "eax", "cl": "ecx", "dl": "edx", "bl": "ebx",
    "ah": "eax", "ch": "ecx", "dh": "edx", "bh": "ebx",
    "ax": "eax", "cx": "ecx", "dx": "edx", "bx": "ebx",
    "sp": "esp", "bp": "ebp", "si": "esi", "di": "edi",
    **{r: r for r in _REG},
}
_ACC = {1: "al", 2: "ax", 4: "eax"}
# Scratch preference order: volatile caller-saved registers first.
_SCRATCH_ORDER = ("ecx", "edx", "eax", "ebx", "esi", "edi")
# Never silently used as scratch; the frame and stack pointers are structural.
_NEVER_SCRATCH = frozenset({"esp", "ebp"})


# ---------------------------------------------------------------------------
# Byte model for the specific instruction forms the selector emits.
# Validated against nasm in tests/test_insn_select.py.
# ---------------------------------------------------------------------------

def _le32(value: int) -> list[int]:
    v = value & 0xFFFFFFFF
    return [(v >> (8 * i)) & 0xFF for i in range(4)]


def _le16(value: int) -> list[int]:
    v = value & 0xFFFF
    return [v & 0xFF, (v >> 8) & 0xFF]


def _mem_operand_bytes(reg_field: int, base: str, disp: int) -> list[int]:
    """ModRM (+SIB) (+displacement) bytes for a memory operand [base+disp].

    ``reg_field`` is the ModRM reg field (a register number or an opcode
    extension digit).  Matches nasm: disp8 for -128..127, disp32 otherwise;
    ESP base needs a SIB byte; EBP base cannot use the mod=00 no-disp form.
    """
    b = _REG[base]
    if base == "esp":
        sib = [0x24]  # scale=0, index=none(100), base=esp(100)
        if disp == 0:
            return [(0x00) | (reg_field << 3) | 0x04, *sib]
        if -128 <= disp <= 127:
            return [(0x40) | (reg_field << 3) | 0x04, *sib, disp & 0xFF]
        return [(0x80) | (reg_field << 3) | 0x04, *sib, *_le32(disp)]
    if disp == 0 and base != "ebp":
        return [(0x00) | (reg_field << 3) | b]
    if -128 <= disp <= 127:
        return [(0x40) | (reg_field << 3) | b, disp & 0xFF]
    return [(0x80) | (reg_field << 3) | b, *_le32(disp)]


def _modrm_reg_reg(reg_field: int, rm: str) -> int:
    return 0xC0 | (reg_field << 3) | _REG[rm]


_MEM_RE = None  # built lazily to avoid an import at module top


def assemble_line(line: str) -> list[int] | None:
    """Return the machine bytes for one assembly line, or None for a line that
    produces no bytes (blank, comment, label, BITS directive).

    Supports exactly the instruction forms this selector and ``encode_dword``
    emit.  Raises ValueError on an in-scope mnemonic with an unexpected shape
    so that a modeling gap surfaces in tests rather than shipping silently.
    """
    import re

    s = line.strip()
    if not s or s.startswith(";") or s.startswith("#"):
        return None
    if s.endswith(":") or s.lower().startswith("bits ") or s.lower() == "bits 32":
        return None
    # strip trailing comment
    s = s.split(";", 1)[0].strip()
    if not s:
        return None

    s = re.sub(r"\s+", " ", s)
    m = re.match(r"^(\w+)\s*(.*)$", s)
    if not m:
        return None
    mnem = m.group(1).lower()
    rest = m.group(2).strip()

    def imm(tok: str) -> int:
        return int(tok, 0)

    def is_reg(tok: str) -> bool:
        return tok.lower() in _REG

    # reg, reg | reg, imm
    two = [t.strip() for t in rest.split(",")] if rest else []

    if mnem in ("add", "sub", "xor") and len(two) == 2:
        dst, src = two[0].lower(), two[1]
        if dst in _REG and is_reg(src):
            opc = {"add": 0x01, "sub": 0x29, "xor": 0x31}[mnem]
            return [opc, _modrm_reg_reg(_REG[src.lower()], dst)]
        digit = {"add": 0, "sub": 5, "xor": 6}[mnem]
        if dst in _REG8:
            value = imm(src)
            if dst == "al":
                return [{"add": 0x04, "sub": 0x2C, "xor": 0x34}[mnem], value & 0xFF]
            return [0x80, 0xC0 | (digit << 3) | _REG8[dst], value & 0xFF]
        if dst in _REG or dst in _REG16:
            value = imm(src)
            pre = [0x66] if dst in _REG16 else []
            rnum = _REG16[dst] if dst in _REG16 else _REG[dst]
            le = _le16 if dst in _REG16 else _le32
            # nasm prefers the sign-extended imm8 form (0x83 /digit) when it fits
            if -128 <= _as_signed(value) <= 127:
                return [*pre, 0x83, 0xC0 | (digit << 3) | rnum, _as_signed(value) & 0xFF]
            # accumulator short form for AX/EAX + wide immediate
            if dst in ("eax", "ax"):
                return [*pre, {"add": 0x05, "sub": 0x2D, "xor": 0x35}[mnem], *le(value)]
            return [*pre, 0x81, 0xC0 | (digit << 3) | rnum, *le(value)]

    if mnem == "xchg" and len(two) == 2:
        a, b = two[0].lower(), two[1].lower()
        if "eax" in (a, b):
            other = b if a == "eax" else a
            return [0x90 | _REG[other]]

    if mnem == "mov" and len(two) == 2:
        d = two[0].lower()
        if d in _REG:
            return [0xB8 | _REG[d], *_le32(imm(two[1]))]
        if d in _REG8:
            return [0xB0 | _REG8[d], imm(two[1]) & 0xFF]
        if d in _REG16:
            return [0x66, 0xB8 | _REG16[d], *_le16(imm(two[1]))]

    if mnem == "lea" and len(two) == 2 and is_reg(two[0].lower()):
        dst = two[0].lower()
        base, disp = _parse_mem(two[1])
        return [0x8D, *_mem_operand_bytes(_REG[dst], base, disp)]

    if mnem == "movzx" and len(two) == 2 and is_reg(two[0].lower()):
        dst = two[0].lower()
        base, disp = _parse_mem(two[1])
        return [0x0F, 0xB7, *_mem_operand_bytes(_REG[dst], base, disp)]

    if mnem == "cmp" and len(two) == 2:
        base, disp = _parse_mem(two[0])
        value = imm(two[1])
        if 0 <= value <= 0x7F:
            return [0x66, 0x83, *_mem_operand_bytes(7, base, disp), value & 0xFF]
        return [0x66, 0x81, *_mem_operand_bytes(7, base, disp), *_le16(value)]

    if mnem in ("push", "pop") and len(two) == 1 and is_reg(two[0].lower()):
        base = 0x50 if mnem == "push" else 0x58
        return [base | _REG[two[0].lower()]]

    raise ValueError(f"insn_select byte model does not cover: {line!r}")


def _as_signed(value: int) -> int:
    v = value & 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def _parse_mem(tok: str) -> tuple[str, int]:
    """Parse 'word ptr [reg+0xNN]' / '[reg-0xNN]' / '[reg]' -> (base, disp)."""
    import re
    t = tok.lower().replace("word ptr", "").replace("dword ptr", "").replace("byte ptr", "").strip()
    m = re.match(r"^\[\s*(\w+)\s*(?:([+-])\s*(0x[0-9a-f]+|\d+))?\s*\]$", t)
    if not m:
        raise ValueError(f"insn_select cannot parse memory operand: {tok!r}")
    base = m.group(1)
    if base not in _REG:
        raise ValueError(f"insn_select unknown base register: {base!r}")
    disp = 0
    if m.group(2):
        mag = int(m.group(3), 0)
        disp = mag if m.group(2) == "+" else -mag
    return base, disp


def assemble_lines(lines: list[str]) -> list[int]:
    """Concatenate the byte model over a sequence of assembly lines."""
    out: list[int] = []
    for ln in lines:
        b = assemble_line(ln)
        if b:
            out.extend(b)
    return out


# ---------------------------------------------------------------------------
# Candidate model + selection core
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _Candidate:
    lines: tuple[str, ...]
    clobbers: frozenset[str]   # registers destroyed besides the logical dst
    provides: frozenset[str]   # EFLAGS bits reproduced vs the native op


def _disp_str(value: int) -> str:
    # Two-digit minimum width matches the emitter's long-standing displacement
    # formatting, keeping reviewed-assembly fixtures stable.
    if value >= 0:
        return f"+0x{value:02x}"
    return f"-0x{-value:02x}"


def _pick_scratch(
    live: frozenset[str], forbidden: frozenset[str], pref: tuple[str, ...]
) -> str | None:
    banned = set(live) | set(forbidden) | _NEVER_SCRATCH
    order = list(pref) + [r for r in _SCRATCH_ORDER if r not in pref]
    for r in order:
        if r not in banned and r in _REG:
            return r
    return None


def _choose(
    candidates: list[_Candidate | None],
    badchars: set[int],
    live: frozenset[str],
    flags_needed: frozenset[str],
    *,
    what: str,
) -> list[str]:
    tried: list[str] = []
    for c in candidates:
        if c is None:
            continue
        if not (flags_needed <= c.provides):
            tried.append(f"{c.lines[0].strip()!r} (would not reproduce "
                         f"{sorted(flags_needed - c.provides)})")
            continue
        if c.clobbers & live:
            tried.append(f"{c.lines[0].strip()!r} (clobbers live "
                         f"{sorted(c.clobbers & live)})")
            continue
        raw = assemble_lines(list(c.lines))
        dirty = sorted({b for b in raw if b in badchars})
        if dirty:
            tried.append(f"{c.lines[0].strip()!r} (byte(s) "
                         f"{' '.join(f'{b:02x}' for b in dirty)})")
            continue
        return list(c.lines)
    raise InstructionSelectionError(
        f"no badchar-clean encoding for {what}; rejected: " + "; ".join(tried)
    )


def _encode_dword_lines(value: int, badchars: set[int], reg: str) -> list[str]:
    from .encode import encode_dword
    return list(encode_dword(value & 0xFFFFFFFF, badchars, reg))


# ---------------------------------------------------------------------------
# Public selection functions
# ---------------------------------------------------------------------------

def select_add_imm(
    dst: str,
    imm: int,
    *,
    badchars: set[int],
    live: frozenset[str],
    flags_needed: frozenset[str] = NO_FLAGS,
    scratch_pref: tuple[str, ...] = (),
) -> list[str]:
    """Select a badchar-clean encoding of ``add dst, imm``.

    ``live`` is the set of registers (besides ``dst``) whose values must
    survive.  ``flags_needed`` is the set of EFLAGS bits consumed by code that
    runs before the flags are next overwritten (empty when the arithmetic
    flags are dead).
    """
    live = frozenset(live)
    cands: list[_Candidate | None] = [
        _Candidate((f"    add  {dst}, 0x{imm:02x}",), NO_FLAGS, ALL_FLAGS),
        _Candidate((f"    lea  {dst}, [{dst}{_disp_str(imm)}]",), NO_FLAGS, NO_FLAGS),
    ]
    tmp = _pick_scratch(live, frozenset({dst}), scratch_pref)
    if tmp is not None:
        cands.append(_Candidate(
            tuple(_encode_dword_lines(imm, badchars, tmp) + [f"    add  {dst}, {tmp}"]),
            frozenset({tmp}), ALL_FLAGS,
        ))
    return _choose(cands, badchars, live, flags_needed, what=f"add {dst}, 0x{imm:x}")


def select_sub_imm(
    dst: str,
    imm: int,
    *,
    badchars: set[int],
    live: frozenset[str],
    flags_needed: frozenset[str] = NO_FLAGS,
    scratch_pref: tuple[str, ...] = (),
) -> list[str]:
    """Select a badchar-clean encoding of ``sub dst, imm`` (see select_add_imm)."""
    live = frozenset(live)
    cands: list[_Candidate | None] = [
        _Candidate((f"    sub  {dst}, 0x{imm:02x}",), NO_FLAGS, ALL_FLAGS),
        _Candidate((f"    lea  {dst}, [{dst}{_disp_str(-imm)}]",), NO_FLAGS, NO_FLAGS),
    ]
    tmp = _pick_scratch(live, frozenset({dst}), scratch_pref)
    if tmp is not None:
        cands.append(_Candidate(
            tuple(_encode_dword_lines(imm, badchars, tmp) + [f"    sub  {dst}, {tmp}"]),
            frozenset({tmp}), ALL_FLAGS,
        ))
    return _choose(cands, badchars, live, flags_needed, what=f"sub {dst}, 0x{imm:x}")


def select_cmp_word_eq(
    base: str,
    offset: int,
    value: int,
    *,
    badchars: set[int],
    live: frozenset[str],
    flags_needed: frozenset[str] = frozenset({"ZF"}),
    scratch_pref: tuple[str, ...] = (),
) -> list[str]:
    """Select a badchar-clean encoding of ``cmp word ptr [base+offset], value``
    whose result is consumed only as an equality test (``jz``/``jne``).

    The native ``cmp`` (opcode ``66 83``/``66 81``) is used when clean.  The
    fallback computes ``movzx tmp, word [base+offset]`` then subtracts the
    value loaded into a second scratch register; that sub reproduces ZF for
    equality but not CF/OF/SF, so this function refuses any ``flags_needed``
    beyond ``{"ZF"}``.
    """
    live = frozenset(live)
    if not (flags_needed <= frozenset({"ZF"})):
        raise InstructionSelectionError(
            f"cmp-word equality substitution can only reproduce ZF, "
            f"but caller needs {sorted(flags_needed)}"
        )
    cands: list[_Candidate | None] = [
        _Candidate(
            (f"    cmp  word ptr [{base}{_disp_str(offset) if offset else ''}], 0x{value:04x}",),
            NO_FLAGS, ALL_FLAGS,
        ),
    ]
    t1 = _pick_scratch(live, frozenset({base}), scratch_pref)
    t2 = _pick_scratch(live, frozenset({base, t1}) if t1 else frozenset({base}), scratch_pref)
    if t1 is not None and t2 is not None:
        off = _disp_str(offset) if offset else ""
        lines = [f"    movzx {t1}, word ptr [{base}{off}]"]
        lines += _encode_dword_lines(value, badchars, t2)
        lines += [f"    sub  {t1}, {t2}"]
        cands.append(_Candidate(tuple(lines), frozenset({t1, t2}), frozenset({"ZF"})))
    return _choose(
        cands, badchars, live, flags_needed,
        what=f"cmp word [{base}+0x{offset:x}], 0x{value:x}",
    )


def _imm_str(value: int, width: int) -> str:
    return f"0x{value:0{width * 2}x}"


def select_xor_mask(
    reg: str,
    mask: int,
    *,
    width: int,
    badchars: set[int],
    live: frozenset[str] = NO_FLAGS,
) -> list[str]:
    """Return lines computing ``reg ^= mask`` with no badchar byte.

    The compact ``xor r/m, imm`` encoding uses opcode 0x80 (8-bit) or 0x81
    (16/32-bit) for every register except the accumulator (AL/AX/EAX, which
    use 0x34/0x35).  When that opcode is forbidden this returns an equivalent
    sequence:

      * ``xchg eax, <parent>`` / ``xor <acc>, mask`` / ``xchg eax, <parent>``
        -- routes the value through the accumulator short form; XCHG does not
        touch EFLAGS and restores EAX, so NO register is clobbered and no free
        scratch is required; or
      * ``mov <tmp>, mask`` / ``xor reg, <tmp>`` (32-bit only) when an explicit
        free register is available (from ``live``) and the XCHG form is unusable.

    Every form reproduces the EFLAGS effect of ``xor reg, mask`` (flags set
    from the result); callers of the mask encoders already treat the arithmetic
    flags as clobbered.  ``reg`` is the operand register (r8/r16/r32).
    """
    live = frozenset(live)
    bc = set(badchars)
    m = _imm_str(mask, width)
    acc = _ACC[width]
    parent = _XOR_PARENT[reg]

    candidates: list[list[str]] = [[f"    xor  {reg}, {m}"]]
    # XCHG-through-EAX: only when a different, non-structural parent exists.
    if parent not in ("esp", "ebp", "eax"):
        candidates.append([
            f"    xchg eax, {parent}",
            f"    xor  {acc}, {m}",
            f"    xchg eax, {parent}",
        ])
    # Explicit scratch register (dword only): mov tmp, mask ; xor reg, tmp.
    if width == 4:
        tmp = _pick_scratch(live, frozenset({parent}), ())
        if tmp is not None:
            candidates.append([f"    mov  {tmp}, {m}", f"    xor  {reg}, {tmp}"])

    for cand in candidates:
        raw = assemble_lines(cand)
        if not any(b in bc for b in raw):
            return cand
    raise InstructionSelectionError(
        f"no badchar-clean xor-mask encoding for {reg} ^= {m}"
    )
