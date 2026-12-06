"""Regression tests for checkpoint metadata and label placement.

Verifies that:
- Kernel32 base is stored into the declared module-base slot before ckpt_peb_done
- SC-06 limitations acknowledge uninitialized output buffers
- SC-07 does not claim workflow variables are populated
- All metadata files share consistent architecture and binary identity
- Checkpoint labels appear in NASM symbol map when assembled
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil

import pytest

from emitrion.build import build
from emitrion.checkpoints import generate_checkpoints_json


_MANIFEST_DIR = os.path.join(os.path.dirname(__file__), "..", "manifests", "win-x86")


@pytest.fixture(autouse=True)
def _reproducible(monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")


class TestKernel32SlotPopulation:
    """The kernel32.dll module-base slot must be populated before ckpt_peb_done."""

    def test_kernel32_store_before_checkpoint(self):
        result = build(
            os.path.join(_MANIFEST_DIR, "calc.yaml"),
            template_name="ir_run_command",
            out_dir="/dev/null",
            assemble=False,
        )
        lines = result.asm.split("\n")
        peb_done_idx = None
        store_idx = None
        for i, line in enumerate(lines):
            if "ckpt_peb_done:" in line:
                peb_done_idx = i
            if "kernel32" in line.lower() and "module-base slot" in line.lower():
                store_idx = i
        assert store_idx is not None, "No kernel32 module-base store found"
        assert peb_done_idx is not None, "ckpt_peb_done label missing"
        assert store_idx < peb_done_idx, (
            f"kernel32 store (line {store_idx}) must precede "
            f"ckpt_peb_done (line {peb_done_idx})"
        )

    @pytest.mark.skipif(not shutil.which("nasm"), reason="NASM required")
    def test_kernel32_slot_in_assembled_binary(self):
        result = build(
            os.path.join(_MANIFEST_DIR, "calc.yaml"),
            template_name="ir_run_command",
            out_dir="/dev/null",
            assemble=True,
        )
        assert result.symbol_map_json is not None
        smap = json.loads(result.symbol_map_json)
        sym_names = {s["name"] for s in smap["symbols"]}
        assert "ckpt_peb_done" in sym_names


class TestCheckpointMetadataSemantics:
    """Checkpoint evidence claims must match runtime behavior."""

    def test_sc06_acknowledges_uninitialized_buffers(self):
        cp_json = generate_checkpoints_json(arch="x86", frame_size=0x400)
        cp = json.loads(cp_json)
        sc06 = next(c for c in cp["checkpoints"] if c["id"] == "SC-06")
        assert "uninitialized" in sc06["limitations"].lower(), (
            "SC-06 must acknowledge that output buffers may be uninitialized"
        )

    def test_sc06_lists_only_initialized_structures(self):
        structs = ["STARTUPINFOA", "PROCESS_INFORMATION", "CHAR_BUFFER_128"]
        cp_json = generate_checkpoints_json(
            arch="x86", frame_size=0x400,
            structure_slots=structs,
        )
        cp = json.loads(cp_json)
        sc06 = next(c for c in cp["checkpoints"] if c["id"] == "SC-06")
        obs = next(o for o in sc06["observations"] if o["type"] == "slot_inspect")
        assert "STARTUPINFOA" in obs["slots"]
        assert "PROCESS_INFORMATION" in obs["slots"]
        assert "CHAR_BUFFER_128" not in obs["slots"], (
            "SC-06 must not include uninitialized output buffers"
        )

    def test_sc07_does_not_claim_all_populated(self):
        cp_json = generate_checkpoints_json(arch="x86", frame_size=0x400)
        cp = json.loads(cp_json)
        sc07 = next(c for c in cp["checkpoints"] if c["id"] == "SC-07")
        assert "all slots populated" not in sc07["evidence"].lower(), (
            "SC-07 must not claim all slots are populated at wf_entry"
        )
        assert "variable" not in [
            o.get("category") for o in sc07["observations"]
        ], "SC-07 should not inspect variable slots (not yet populated)"

    def test_sc07_acknowledges_workflow_variables_zero(self):
        cp_json = generate_checkpoints_json(arch="x86", frame_size=0x400)
        cp = json.loads(cp_json)
        sc07 = next(c for c in cp["checkpoints"] if c["id"] == "SC-07")
        evidence_lower = sc07["evidence"].lower()
        assert "variable" in evidence_lower or "zero" in evidence_lower, (
            "SC-07 evidence should mention workflow variables are zero"
        )


class TestMetadataConsistency:
    """All metadata files must share architecture and binary identity."""

    @pytest.mark.skipif(not shutil.which("nasm"), reason="NASM required")
    def test_metadata_identity_agreement(self):
        result = build(
            os.path.join(_MANIFEST_DIR, "calc.yaml"),
            template_name="ir_run_command",
            out_dir="/dev/null",
            assemble=True,
        )
        assert result.symbol_map_json is not None
        assert result.stack_layout_json is not None
        assert result.checkpoints_json is not None
        assert result.shellcode_bytes is not None

        smap = json.loads(result.symbol_map_json)
        layout = json.loads(result.stack_layout_json)
        ckpts = json.loads(result.checkpoints_json)

        assert smap["architecture"] == layout["arch"] == ckpts["arch"]

        actual_sha = hashlib.sha256(result.shellcode_bytes).hexdigest()
        assert smap["binary_sha256"] == actual_sha
        if "binary_sha256" in ckpts:
            assert ckpts["binary_sha256"] == actual_sha

        actual_size = len(result.shellcode_bytes)
        assert smap["binary_size"] == actual_size
        if "binary_size" in ckpts:
            assert ckpts["binary_size"] == actual_size

    def test_metadata_arch_agreement_no_assemble(self):
        result = build(
            os.path.join(_MANIFEST_DIR, "calc.yaml"),
            template_name="ir_run_command",
            out_dir="/dev/null",
            assemble=False,
        )
        layout = json.loads(result.stack_layout_json)
        ckpts = json.loads(result.checkpoints_json)
        assert layout["arch"] == ckpts["arch"] == "x86"


class TestCheckpointLabelsInSymbols:
    """All ckpt_ labels must appear in the NASM symbol map."""

    EXPECTED_CKPT_LABELS = {
        "ckpt_stack_ready",
        "ckpt_peb_done",
        "ckpt_api_ready",
        "ckpt_strings_done",
        "ckpt_structs_done",
    }

    @pytest.mark.skipif(not shutil.which("nasm"), reason="NASM required")
    def test_all_checkpoint_labels_in_symbol_map(self):
        result = build(
            os.path.join(_MANIFEST_DIR, "calc.yaml"),
            template_name="ir_run_command",
            out_dir="/dev/null",
            assemble=True,
        )
        smap = json.loads(result.symbol_map_json)
        sym_names = {s["name"] for s in smap["symbols"]}
        missing = self.EXPECTED_CKPT_LABELS - sym_names
        assert not missing, f"Checkpoint labels missing from symbol map: {missing}"

    def test_all_checkpoint_labels_in_assembly(self):
        result = build(
            os.path.join(_MANIFEST_DIR, "calc.yaml"),
            template_name="ir_run_command",
            out_dir="/dev/null",
            assemble=False,
        )
        for label in self.EXPECTED_CKPT_LABELS:
            assert f"{label}:" in result.asm, f"Label {label}: missing from assembly"

    @pytest.mark.skipif(not shutil.which("nasm"), reason="NASM required")
    def test_checkpoint_offsets_within_binary(self):
        result = build(
            os.path.join(_MANIFEST_DIR, "calc.yaml"),
            template_name="ir_run_command",
            out_dir="/dev/null",
            assemble=True,
        )
        smap = json.loads(result.symbol_map_json)
        binary_size = smap["binary_size"]
        for sym in smap["symbols"]:
            if sym["name"].startswith("ckpt_"):
                assert sym["offset"] < binary_size, (
                    f"Checkpoint {sym['name']} offset {sym['offset']} "
                    f"exceeds binary size {binary_size}"
                )
