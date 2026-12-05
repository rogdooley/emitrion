"""Tests for the symbol map module."""
from __future__ import annotations

import hashlib
import json

import pytest

from emitrion.symbol_map import (
    SCHEMA_VERSION,
    Symbol,
    SymbolMap,
    build_symbol_map,
    parse_nasm_listing,
)


# ---------------------------------------------------------------------------
# NASM listing fixtures
# ---------------------------------------------------------------------------

SIMPLE_LISTING = """\
     1                                  BITS 32
     2                                  _start:
     3 00000000 89E5                        mov ebp, esp
     4 00000002 81C4F0F9FFFF                add esp, 0xfffff9f0
     5                                  find_kernel32:
     6 00000008 31C9                        xor ecx, ecx
     7 0000000A 648B7130                    mov esi, [fs:ecx+0x30]
     8 0000000E 8B760C                      mov esi, [esi+0x0C]
     9                                  next_module:
    10 00000011 8B5E08                      mov ebx, [esi+0x08]
    11 00000014 EB00                        jmp short done
    12                                  done:
    13 00000016 90                          nop
    14 00000017 C3                          ret
"""

FORWARD_BACKWARD_LISTING = """\
     1                                  BITS 32
     2                                  entry:
     3 00000000 EB04                        jmp short forward_target
     4 00000002 90                          nop
     5 00000003 90                          nop
     6                                  forward_target:
     7 00000004 EBFA                        jmp short entry
     8 00000006 C3                          ret
"""

MULTI_LABEL_LISTING = """\
     1                                  BITS 32
     2                                  label_a:
     3                                  label_b:
     4 00000000 90                          nop
     5                                  label_c:
     6 00000001 C3                          ret
"""

LABEL_AT_END_LISTING = """\
     1                                  BITS 32
     2                                  start:
     3 00000000 90                          nop
     4                                  end_label:
"""


# ---------------------------------------------------------------------------
# parse_nasm_listing
# ---------------------------------------------------------------------------

class TestParseNasmListing:
    def test_simple_labels(self):
        symbols = parse_nasm_listing(SIMPLE_LISTING)
        names = [s.name for s in symbols]
        assert "_start" in names
        assert "find_kernel32" in names
        assert "next_module" in names
        assert "done" in names

    def test_simple_offsets(self):
        symbols = parse_nasm_listing(SIMPLE_LISTING)
        by_name = {s.name: s.offset for s in symbols}
        assert by_name["_start"] == 0
        assert by_name["find_kernel32"] == 8
        assert by_name["next_module"] == 0x11
        assert by_name["done"] == 0x16

    def test_forward_backward_branches(self):
        symbols = parse_nasm_listing(FORWARD_BACKWARD_LISTING)
        by_name = {s.name: s.offset for s in symbols}
        assert by_name["entry"] == 0
        assert by_name["forward_target"] == 4

    def test_multiple_labels_at_same_offset(self):
        symbols = parse_nasm_listing(MULTI_LABEL_LISTING)
        by_name = {s.name: s.offset for s in symbols}
        assert by_name["label_a"] == 0
        assert by_name["label_b"] == 0
        assert by_name["label_c"] == 1

    def test_label_at_end_of_binary(self):
        symbols = parse_nasm_listing(LABEL_AT_END_LISTING)
        by_name = {s.name: s.offset for s in symbols}
        assert by_name["start"] == 0
        assert "end_label" not in by_name or by_name.get("end_label") is not None

    def test_bits_directive_not_a_label(self):
        symbols = parse_nasm_listing(SIMPLE_LISTING)
        names = [s.name for s in symbols]
        assert "BITS" not in names

    def test_empty_listing(self):
        symbols = parse_nasm_listing("")
        assert symbols == []


# ---------------------------------------------------------------------------
# SymbolMap
# ---------------------------------------------------------------------------

class TestSymbolMap:
    @pytest.fixture
    def sample_map(self):
        return SymbolMap(
            assembler="nasm",
            assembler_version="2.16.01",
            architecture="x86",
            binary_size=100,
            binary_sha256="abcd1234" * 8,
            symbols=[
                Symbol("_start", 0),
                Symbol("main", 50),
                Symbol("exit", 90),
            ],
        )

    def test_to_json_roundtrip(self, sample_map):
        j = sample_map.to_json()
        data = json.loads(j)
        assert data["schema_version"] == SCHEMA_VERSION
        assert data["assembler"] == "nasm"
        assert data["assembler_version"] == "2.16.01"
        assert data["architecture"] == "x86"
        assert data["binary_size"] == 100
        assert len(data["symbols"]) == 3
        assert data["symbols"][0] == {"name": "_start", "offset": 0}

    def test_to_text_contains_labels(self, sample_map):
        txt = sample_map.to_text()
        assert "_start" in txt
        assert "main" in txt
        assert "exit" in txt
        assert "0x0032" in txt  # main at offset 50

    def test_to_text_contains_metadata(self, sample_map):
        txt = sample_map.to_text()
        assert "nasm" in txt
        assert "x86" in txt
        assert "100 bytes" in txt

    def test_to_windbg_script(self, sample_map):
        script = sample_map.to_windbg_script()
        assert "bp @$t0" in script
        assert "bp @$t0+0x32" in script
        assert "_start" in script
        assert "main" in script

    def test_sha256_in_json(self, sample_map):
        j = json.loads(sample_map.to_json())
        assert j["binary_sha256"] == "abcd1234" * 8


# ---------------------------------------------------------------------------
# build_symbol_map
# ---------------------------------------------------------------------------

class TestBuildSymbolMap:
    def test_builds_from_listing_and_bytes(self):
        shellcode = b"\x89\xe5" + b"\x90" * 20
        smap = build_symbol_map(
            SIMPLE_LISTING, shellcode,
            architecture="x86", assembler_version="2.16.01",
        )
        assert smap.binary_size == len(shellcode)
        assert smap.binary_sha256 == hashlib.sha256(shellcode).hexdigest()
        assert smap.architecture == "x86"
        assert smap.assembler == "nasm"
        assert len(smap.symbols) > 0

    def test_sha256_matches_bytes(self):
        shellcode = b"\xcc" * 10
        smap = build_symbol_map(SIMPLE_LISTING, shellcode)
        assert smap.binary_sha256 == hashlib.sha256(shellcode).hexdigest()


# ---------------------------------------------------------------------------
# Stale map detection
# ---------------------------------------------------------------------------

class TestStaleMapDetection:
    def test_different_bytes_different_hash(self):
        smap1 = build_symbol_map(SIMPLE_LISTING, b"\x90" * 10)
        smap2 = build_symbol_map(SIMPLE_LISTING, b"\xcc" * 10)
        assert smap1.binary_sha256 != smap2.binary_sha256

    def test_json_hash_enables_verification(self):
        shellcode = b"\x90\x90\x90"
        smap = build_symbol_map(SIMPLE_LISTING, shellcode)
        j = json.loads(smap.to_json())
        assert j["binary_sha256"] == hashlib.sha256(shellcode).hexdigest()
        assert j["binary_sha256"] != hashlib.sha256(b"\xcc\xcc\xcc").hexdigest()


# ---------------------------------------------------------------------------
# End-to-end: real NASM assembly
# ---------------------------------------------------------------------------

class TestEndToEndWithNasm:
    @pytest.mark.skipif(
        not __import__("shutil").which("nasm"),
        reason="NASM required",
    )
    def test_build_produces_symbol_map(self, tmp_path):
        from emitrion.build import build
        from emitrion.payload_templates.base import TemplateConfig
        result = build(
            "emitrion/manifests/win-x86/ir_copy_then_run.yaml",
            template_name="ir_copy_then_run",
            config=TemplateConfig(),
            out_dir=str(tmp_path),
            assemble=True,
        )
        assert result.shellcode_bytes is not None
        assert result.nasm_listing is not None
        assert result.symbol_map_json is not None
        assert result.symbol_map_txt is not None

        data = json.loads(result.symbol_map_json)
        assert data["schema_version"] == SCHEMA_VERSION
        assert data["binary_size"] == len(result.shellcode_bytes)
        assert data["binary_sha256"] == hashlib.sha256(
            result.shellcode_bytes
        ).hexdigest()
        assert len(data["symbols"]) > 0

        names = [s["name"] for s in data["symbols"]]
        assert "_start" in names
        assert "main" in names

    @pytest.mark.skipif(
        not __import__("shutil").which("nasm"),
        reason="NASM required",
    )
    def test_symbol_map_files_written(self, tmp_path):
        from emitrion.build import build
        from emitrion.payload_templates.base import TemplateConfig
        result = build(
            "emitrion/manifests/win-x86/ir_copy_then_run.yaml",
            template_name="ir_copy_then_run",
            config=TemplateConfig(),
            out_dir=str(tmp_path),
            assemble=True,
        )
        from emitrion.build_common import write_outputs
        write_outputs(result, str(tmp_path))

        assert (tmp_path / "asm" / "symbols.json").exists()
        assert (tmp_path / "asm" / "symbols.txt").exists()
        assert (tmp_path / "asm" / "listing.lst").exists()

        data = json.loads((tmp_path / "asm" / "symbols.json").read_text())
        assert data["binary_sha256"] == hashlib.sha256(
            result.shellcode_bytes
        ).hexdigest()

    @pytest.mark.skipif(
        not __import__("shutil").which("nasm"),
        reason="NASM required",
    )
    def test_map_agrees_with_listing(self, tmp_path):
        """Symbol offsets in the map must match those in the listing."""
        from emitrion.build import build
        from emitrion.payload_templates.base import TemplateConfig
        result = build(
            "emitrion/manifests/win-x86/ir_copy_then_run.yaml",
            template_name="ir_copy_then_run",
            config=TemplateConfig(),
            out_dir=str(tmp_path),
            assemble=True,
        )
        data = json.loads(result.symbol_map_json)
        listing_symbols = parse_nasm_listing(result.nasm_listing)
        listing_by_name = {s.name: s.offset for s in listing_symbols}
        for sym in data["symbols"]:
            assert sym["name"] in listing_by_name
            assert sym["offset"] == listing_by_name[sym["name"]]
