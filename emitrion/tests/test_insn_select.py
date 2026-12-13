"""Tests for the centralized badchar-aware instruction selector.

Covers the five acceptance criteria for the selector:
  * complete-byte validation of the encoding model (pinned against nasm),
  * register-liveness-aware scratch selection,
  * EFLAGS-dependency-aware encoding choice,
  * functional equivalence of the chosen encodings,
  * final-binary validation of a full build under a badchar set that
    previously left opcode 0x83 in the output.
"""
from __future__ import annotations

import re

import pytest

from emitrion.insn_select import (
    InstructionSelectionError,
    assemble_line,
    assemble_lines,
    select_add_imm,
    select_cmp_word_eq,
    select_sub_imm,
    _parse_mem,
)
from emitrion.tests.conftest import requires_assembler

# The badchar set from the field report whose 0x83 opcode slipped through.
FIELD = {0x00, 0x09, 0x0A, 0x0D, 0x1B, 0x3A, 0x5E, 0x83}


# ---------------------------------------------------------------------------
# A tiny line-level emulator, used to assert functional equivalence of the
# selected encoding (final register values and the ZF equality bit).
# ---------------------------------------------------------------------------

def _emulate(lines, regs, mem_word=None):
    r = {k: v & 0xFFFFFFFF for k, v in regs.items()}
    zf = None

    def val(tok):
        tok = tok.strip().lower()
        return r[tok] if tok in r else int(tok, 0)

    for ln in lines:
        s = ln.split(";", 1)[0].strip()
        if not s or s.endswith(":"):
            continue
        s = re.sub(r"\s+", " ", s)
        mn, _, rest = s.partition(" ")
        mn = mn.lower()
        ops = [o.strip() for o in rest.split(",")]
        if mn == "mov":
            r[ops[0].lower()] = val(ops[1]) & 0xFFFFFFFF
        elif mn == "lea":  # lea does not touch EFLAGS
            base, disp = _parse_mem(ops[1])
            r[ops[0].lower()] = (r[base] + disp) & 0xFFFFFFFF
        elif mn == "movzx":
            assert mem_word is not None
            r[ops[0].lower()] = mem_word & 0xFFFF
        elif mn in ("add", "sub", "xor"):
            d = ops[0].lower()
            x = val(ops[1])
            if mn == "add":
                res = (r[d] + x) & 0xFFFFFFFF
            elif mn == "sub":
                res = (r[d] - x) & 0xFFFFFFFF
            else:
                res = (r[d] ^ x) & 0xFFFFFFFF
            r[d] = res
            zf = res == 0
        else:
            raise AssertionError(f"emulator missing mnemonic: {mn!r}")
    return r, zf


def _bytes(lines):
    return bytes(assemble_lines(lines))


# ---------------------------------------------------------------------------
# 1. Complete-byte model, pinned against nasm (instruction boundaries).
# ---------------------------------------------------------------------------

MODEL_LINES = [
    "add esp, 0xC", "add edi, 4", "sub eax, 0x10", "add esp, 0x200",
    "sub edi, 0x1234", "cmp word ptr [esi], 0x4b",
    "cmp word ptr [esi+0x2], 0x45", "cmp word ptr [esi+0xc], 0x33",
    "lea esp, [esp+0x0c]", "lea edi, [edi+0x04]", "lea eax, [eax-0x10]",
    "lea esp, [esp+0x200]", "mov ecx, 0x11223344", "xor ecx, 0x55667788",
    "add esp, ecx", "sub eax, edx", "movzx ecx, word ptr [esi]",
    "movzx edx, word ptr [esi+0xc]", "push eax", "pop ebx",
]


@requires_assembler
@pytest.mark.parametrize("line", MODEL_LINES)
def test_byte_model_matches_nasm(line):
    from emitrion.build_common import _try_assemble_nasm
    raw, err, _ = _try_assemble_nasm("bits 32\n" + line + "\n")
    assert raw is not None, err
    assert bytes(assemble_line(line)) == raw, f"model disagrees with nasm for {line!r}"


def test_byte_model_rejects_unmodeled_mnemonic():
    with pytest.raises(ValueError):
        assemble_line("imul eax, ebx, 4")


# ---------------------------------------------------------------------------
# 2. Selection avoids the forbidden opcode byte.
# ---------------------------------------------------------------------------

def test_add_imm_flags_dead_picks_lea():
    lines = select_add_imm("esp", 0xC, badchars=FIELD, live=frozenset({"ebp"}))
    assert lines == ["    lea  esp, [esp+0x0c]"]
    assert 0x83 not in _bytes(lines)


def test_add_edi_in_loop_picks_lea_without_scratch():
    # ECX is the loop counter and must not be clobbered; lea needs no scratch.
    live = frozenset({"eax", "ecx", "edi"})
    lines = select_add_imm("edi", 4, badchars=FIELD, live=live)
    assert lines == ["    lea  edi, [edi+0x04]"]


def test_sub_imm_flags_dead_picks_lea():
    lines = select_sub_imm("eax", 0x10, badchars=FIELD, live=frozenset())
    assert lines == ["    lea  eax, [eax-0x10]"]
    assert 0x83 not in _bytes(lines)


def test_disp32_nulls_reject_lea_and_mask_via_scratch():
    # lea [esp+0x200] would embed null bytes; selector must avoid both 0x83
    # and 0x00 by masking the immediate into a scratch register.
    lines = select_add_imm("esp", 0x200, badchars=FIELD, live=frozenset({"ebp"}))
    b = _bytes(lines)
    assert 0x83 not in b and 0x00 not in b
    assert any("add  esp," in ln for ln in lines)  # reg-temp add, not lea


def test_native_used_when_clean():
    # With no relevant badchars the compact native form is kept (smallest).
    lines = select_add_imm("esp", 0xC, badchars={0x0A}, live=frozenset({"ebp"}))
    assert lines == ["    add  esp, 0x0c"]


# ---------------------------------------------------------------------------
# 3. EFLAGS dependencies constrain the choice.
# ---------------------------------------------------------------------------

def test_flag_needed_forbids_flagless_lea():
    # When a downstream instruction consumes a flag, lea (which sets none) is
    # rejected; the reg-temp sub reproduces all arithmetic flags.
    lines = select_sub_imm(
        "eax", 0x10, badchars=FIELD, live=frozenset(),
        flags_needed=frozenset({"CF"}),
    )
    assert not any(ln.strip().startswith("lea") for ln in lines)
    assert any(ln.strip().startswith("sub  eax,") for ln in lines)
    assert 0x83 not in _bytes(lines)


def test_cmp_refuses_non_zf_flags():
    with pytest.raises(InstructionSelectionError):
        select_cmp_word_eq(
            "esi", 0, 0x4b, badchars=FIELD, live=frozenset({"esi"}),
            flags_needed=frozenset({"CF"}),
        )


# ---------------------------------------------------------------------------
# 4. Register liveness drives scratch selection.
# ---------------------------------------------------------------------------

def test_scratch_never_clobbers_live_register():
    # Force the reg-temp path (flag needed) with several registers live; the
    # chosen scratch must avoid every live register and esp/ebp.
    live = frozenset({"eax", "ecx", "esi", "edi"})
    lines = select_sub_imm(
        "eax", 0x10, badchars=FIELD, live=live, flags_needed=frozenset({"CF"}),
    )
    movs = [ln for ln in lines if ln.strip().startswith("mov ")]
    assert movs, lines
    scratch = movs[0].split()[1].rstrip(",")
    assert scratch not in live and scratch not in {"esp", "ebp"}


def test_selection_fails_loudly_when_no_scratch_and_no_clean_form():
    # Ban the lea opcode (0x8D) and 0x83, require a flag (so lea is doubly out),
    # and mark every possible scratch live: no candidate can satisfy it.
    all_regs = frozenset({"eax", "ecx", "edx", "ebx", "esi", "edi"})
    with pytest.raises(InstructionSelectionError):
        select_sub_imm(
            "eax", 0x10, badchars={0x83, 0x8D}, live=all_regs - {"eax"},
            flags_needed=frozenset({"CF"}),
        )


# ---------------------------------------------------------------------------
# 5. Functional equivalence of the chosen encodings.
# ---------------------------------------------------------------------------

def test_lea_substitution_preserves_final_register_value():
    start = {"esp": 0x1000, "ebp": 0xdead}
    lines = select_add_imm("esp", 0xC, badchars=FIELD, live=frozenset({"ebp"}))
    regs, _ = _emulate(lines, start)
    assert regs["esp"] == 0x1000 + 0xC
    assert regs["ebp"] == 0xdead  # untouched


def test_regtemp_substitution_preserves_value_and_zf():
    start = {"eax": 0x40, "ecx": 0, "edx": 0}
    lines = select_sub_imm(
        "eax", 0x40, badchars=FIELD, live=frozenset(),
        flags_needed=frozenset({"ZF"}),
    )
    regs, zf = _emulate(lines, start)
    assert regs["eax"] == 0  # 0x40 - 0x40
    assert zf is True  # native 'sub eax,0x40' would also set ZF here


@pytest.mark.parametrize("word,value", [(0x4b, 0x4b), (0x4c, 0x4b), (0x0, 0x4b), (0x45, 0x45)])
def test_cmp_substitution_reproduces_zf_equality(word, value):
    lines = select_cmp_word_eq(
        "esi", 0, value, badchars=FIELD, live=frozenset({"eax", "esi"}),
        flags_needed=frozenset({"ZF"}),
    )
    # Native cmp path is dirty under FIELD, so the substitution must be chosen.
    assert any(ln.strip().startswith("movzx") for ln in lines)
    _, zf = _emulate(lines, {"eax": 0, "ecx": 0, "edx": 0, "esi": 0x9000}, mem_word=word)
    assert zf == (word == value)
    assert 0x83 not in _bytes(lines)


# ---------------------------------------------------------------------------
# 6. Final-binary validation of a complete build.
# ---------------------------------------------------------------------------

@requires_assembler
def test_full_build_is_clean_under_field_badchars(manifest_dir, tmp_path):
    from emitrion.build import build
    result = build(
        str(manifest_dir / "revshell.yaml"),
        out_dir=str(tmp_path),
        assemble=True,
        extra_badchars=FIELD,
    )
    assert result.shellcode_bytes is not None
    assert not result.badchar_violations, result.badchar_violations
    for forbidden in FIELD:
        assert forbidden not in result.shellcode_bytes, (
            f"0x{forbidden:02x} present in assembled payload"
        )


@requires_assembler
def test_build_records_violations_when_unavoidable(manifest_dir, tmp_path):
    # 0xFF appears in the payload (indirect call/jmp, negative displacements)
    # and is not selector-managed, so it must surface as a recorded validation
    # failure rather than a silent pass.
    from emitrion.build import build
    result = build(
        str(manifest_dir / "revshell.yaml"),
        out_dir=str(tmp_path),
        assemble=True,
        extra_badchars={0xFF},
    )
    assert result.shellcode_bytes is not None  # generation still succeeds
    assert result.badchar_violations  # but validation records the problem
    # 0xFF is unavoidable and selector-unmanaged, so it must be among the
    # recorded violations (extra_badchars merges with the manifest's own set).
    assert any(v == 0xFF for _, v in result.badchar_violations)


# ---------------------------------------------------------------------------
# 7. Bad-character-aware xor-mask encoding (class A: opcode 0x80 / 0x81).
# ---------------------------------------------------------------------------

from emitrion.insn_select import select_xor_mask  # noqa: E402

NEW_MODEL_LINES = [
    "xor eax, 0x01010101", "xor edx, 0x01010101", "xor cl, 0x01", "xor al, 0x01",
    "xchg eax, edx", "xchg eax, ecx", "xor ax, 0x1234", "xor cx, 0x1234",
    "mov cl, 0x10", "mov ax, 0x1234", "add eax, 0x12345678", "sub ecx, 0x11223344",
    "xor ecx, 0x7f",
]


@requires_assembler
@pytest.mark.parametrize("line", NEW_MODEL_LINES)
def test_extended_byte_model_matches_nasm(line):
    from emitrion.build_common import _try_assemble_nasm
    raw, err, _ = _try_assemble_nasm("bits 32\n" + line + "\n")
    assert raw is not None, err
    assert bytes(assemble_line(line)) == raw, f"model disagrees with nasm for {line!r}"


_P8 = {"al": "eax", "cl": "ecx", "dl": "edx", "bl": "ebx"}
_P16 = {"ax": "eax", "cx": "ecx", "dx": "edx", "bx": "ebx"}


def _run_xor(lines, regs):
    """Interpret the vocabulary select_xor_mask emits: mov / xor / xchg."""
    r = {k: v & 0xFFFFFFFF for k, v in regs.items()}

    def rd(t):
        t = t.strip()
        if t in r:
            return r[t]
        if t in _P8:
            return r[_P8[t]] & 0xFF
        if t in _P16:
            return r[_P16[t]] & 0xFFFF
        return int(t, 0)

    def wr(t, val):
        if t in r:
            r[t] = val & 0xFFFFFFFF
        elif t in _P8:
            p = _P8[t]; r[p] = (r[p] & ~0xFF) | (val & 0xFF)
        elif t in _P16:
            p = _P16[t]; r[p] = (r[p] & ~0xFFFF) | (val & 0xFFFF)

    for ln in lines:
        s = ln.split(";", 1)[0].strip()
        if not s:
            continue
        s = re.sub(r"\s+", " ", s)
        mn, _, rest = s.partition(" ")
        ops = [o.strip() for o in rest.split(",")]
        if mn == "mov":
            wr(ops[0], rd(ops[1]))
        elif mn == "xchg":
            r[ops[0]], r[ops[1]] = r[ops[1]], r[ops[0]]
        elif mn == "xor":
            wr(ops[0], rd(ops[0]) ^ rd(ops[1]))
        else:
            raise AssertionError(f"_run_xor missing: {mn!r}")
    return r


# A set that forbids the immediate-xor opcodes but leaves 0x34/0x35/0x9x clean.
XOR_BAN = {0x80, 0x81}


@pytest.mark.parametrize("reg,mask,width", [
    ("eax", 0x01010101, 4), ("edx", 0x01010101, 4), ("ecx", 0x11223344, 4),
    ("cl", 0x01, 1), ("dl", 0x7f, 1), ("cx", 0x1234, 2),
])
def test_xor_mask_is_clean_and_equivalent(reg, mask, width):
    lines = select_xor_mask(reg, mask, width=width, badchars=XOR_BAN)
    raw = bytes(assemble_lines(lines))
    assert 0x80 not in raw and 0x81 not in raw

    sentinel = {"eax": 0xAAAAAAAA, "ecx": 0xBBBBBBBB, "edx": 0xCCCCCCCC,
                "ebx": 0xDDDDDDDD, "esi": 0xEEEEEEEE, "edi": 0x99999999}
    parent = _P8.get(reg) or _P16.get(reg) or reg
    before = dict(sentinel)
    after = _run_xor(lines, sentinel)

    # Target reg's value is xored by the mask at the right width.
    w = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF}[width]
    assert (after[parent] & w) == ((before[parent] ^ mask) & w)
    # Every register except the target parent is preserved (EAX included:
    # the xchg form borrows and restores it).
    for rname, val in before.items():
        if rname == parent:
            continue
        assert after[rname] == val, f"{rname} clobbered"


def test_xor_mask_native_when_opcode_clean():
    # 0x81 permitted -> compact native xor kept.
    assert select_xor_mask("edx", 0x01010101, width=4, badchars={0x0A}) == \
        ["    xor  edx, 0x01010101"]


@requires_assembler
def test_full_build_clean_with_xor_opcodes_banned(manifest_dir, tmp_path):
    # Realistic set that forces encode_dword/encode_byte masking and the
    # on-stack string xor, all of whose compact forms use opcode 0x80/0x81.
    from emitrion.build import build
    ban = {0x00, 0x0A, 0x11, 0x20, 0x28, 0x80, 0x81}
    result = build(
        str(manifest_dir / "revshell.yaml"),
        out_dir=str(tmp_path), assemble=True, extra_badchars=ban,
    )
    assert result.shellcode_bytes is not None
    assert not result.badchar_violations, result.badchar_violations
    assert 0x80 not in result.shellcode_bytes
    assert 0x81 not in result.shellcode_bytes
