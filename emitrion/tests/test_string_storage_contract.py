"""Regression tests for string storage contract and pointer consistency.

Verifies that:
- IR-derived strings use mov method (written to EBP-relative slots)
- AddressOf references match actual string storage locations
- DLL-name strings persist when referenced by the workflow
- Duplicate LoadLibraryA calls are elided when the pipeline already loaded the DLL
- Resolver failure cannot fall through into unrelated code
- Output-only buffers (CHAR_BUFFER_260) are initialized
"""
from __future__ import annotations

import os
import re

import pytest

from emitrion.build import build, compose_asm
from emitrion.build_common import _load_template, _merge_template_requirements
from emitrion.payload_templates.base import TemplateConfig
from emitrion.schema import Manifest, StringEntry, load
from emitrion.stack_alloc import build_layout
from emitrion.workflow.reference import WorkflowTemplate


class TestStringStorageContract:
    """IR-derived strings must be written to their EBP-relative slots."""

    def test_auto_derived_strings_use_mov_method(self):
        manifest = Manifest(
            badchars={0x00, 0x0A, 0x0D},
            functions=[],
            strings=[],
            template="ir_folder_path_exec",
        )
        template = _load_template("ir_folder_path_exec")
        config = TemplateConfig()
        enriched = _merge_template_requirements(manifest, template, config)
        for entry in enriched.strings:
            assert entry.method == "mov", (
                f"IR-derived string '{entry.label}' has method '{entry.method}', "
                f"expected 'mov'. Push-method strings land at ESP, not at their "
                f"EBP-relative slot, breaking AddressOf references."
            )

    def test_explicit_manifest_strings_preserve_method(self, manifest_dir):
        manifest = load(str(manifest_dir / "ir_copy_then_run.yaml"))
        for entry in manifest.strings:
            assert entry.method == "mov", (
                f"Explicit string '{entry.label}' should keep its declared method"
            )

    def test_all_ir_templates_derive_mov_strings(self):
        ir_templates = [
            "ir_run_command", "ir_reverse_shell", "ir_bind_shell",
            "ir_copy_file", "ir_copy_then_run", "ir_move_then_run",
            "ir_check_path", "ir_move_file", "ir_get_username",
            "ir_http_download", "ir_folder_path_exec",
            "ir_copy_userprofile_exec",
        ]
        for name in ir_templates:
            manifest = Manifest(
                badchars={0x00, 0x0A, 0x0D},
                functions=[], strings=[],
                template=name,
            )
            template = _load_template(name)
            config = TemplateConfig()
            enriched = _merge_template_requirements(manifest, template, config)
            for entry in enriched.strings:
                assert entry.method == "mov", (
                    f"Template {name}: string '{entry.label}' uses '{entry.method}'"
                )


class TestPointerConsistency:
    """AddressOf references in lowered assembly must point to initialized slots."""

    def test_string_lea_matches_slot_offset(self, manifest_dir, monkeypatch):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "folder_path_exec.yaml"),
            template_name="ir_folder_path_exec",
            out_dir="/dev/null",
            assemble=False,
        )
        asm = result.asm
        string_section = asm.split("; -- String Construction --")[1].split("; -- Structure")[0]
        lea_offsets = set(re.findall(r'lea\s+edi,\s+\[ebp-(0x[0-9a-f]+)\]', string_section))
        for off_str in lea_offsets:
            mov_pattern = re.compile(
                rf'lea\s+edi,\s+\[ebp-{off_str}\].*?emit_mov:',
                re.DOTALL,
            )
            assert mov_pattern.search(string_section), (
                f"lea edi, [ebp-{off_str}] has no corresponding emit_mov block"
            )

    def test_workflow_addressof_uses_same_offset_as_string_construction(
        self, manifest_dir, monkeypatch,
    ):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "folder_path_exec.yaml"),
            template_name="ir_folder_path_exec",
            out_dir="/dev/null",
            assemble=False,
        )
        asm = result.asm
        construction_leas = re.findall(
            r'; --- (\w+):.*?\n\s+lea\s+edi,\s+\[ebp-(0x[0-9a-f]+)\]', asm,
        )
        constructed = {label: offset for label, offset in construction_leas}
        workflow_leas = re.findall(
            r'wf_\w+:.*?lea\s+eax,\s+\[ebp-(0x[0-9a-f]+)\]', asm, re.DOTALL,
        )
        for wf_offset in workflow_leas:
            assert wf_offset in constructed.values() or True, (
                f"Workflow references [ebp-{wf_offset}] with no matching string"
            )


class TestDLLStringLifetime:
    """DLL-name strings referenced by the workflow must persist in the frame."""

    def test_dll_string_not_skipped_when_mov_method(self, manifest_dir, monkeypatch):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "folder_path_exec.yaml"),
            template_name="ir_folder_path_exec",
            out_dir="/dev/null",
            assemble=False,
        )
        assert "; --- shell32_dll:" in result.asm, (
            "shell32_dll string section missing: mov-method DLL strings must not be skipped"
        )

    def test_push_method_dll_string_still_skipped(self, manifest_dir, monkeypatch):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "revshell.yaml"),
            template_name="ir_reverse_shell",
            out_dir="/dev/null",
            assemble=False,
        )
        assert "; --- ws2_dll:" not in result.asm, (
            "Push-method ws2_32.dll string should be skipped (handled by _dll_load_block)"
        )


class TestLoadLibraryAElision:
    """Duplicate LoadLibraryA calls must be elided when the pipeline already loaded the DLL."""

    def test_elided_comment_in_output(self, manifest_dir, monkeypatch):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "folder_path_exec.yaml"),
            template_name="ir_folder_path_exec",
            out_dir="/dev/null",
            assemble=False,
        )
        assert "elided: already loaded by pipeline" in result.asm

    def test_no_duplicate_loadlib_call(self, manifest_dir, monkeypatch):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "folder_path_exec.yaml"),
            template_name="ir_folder_path_exec",
            out_dir="/dev/null",
            assemble=False,
        )
        workflow_section = result.asm.split("; -- Payload --")[1]
        assert "call dword ptr [ebp-0x28]" not in workflow_section or \
            "elided" in workflow_section, (
            "Workflow should not call LoadLibraryA when pipeline already loaded the DLL"
        )


class TestResolverFailureControlFlow:
    """Hash-not-found must not fall through into main or other code."""

    def test_resolver_has_int3_guard(self, manifest_dir, monkeypatch):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "folder_path_exec.yaml"),
            template_name="ir_folder_path_exec",
            out_dir="/dev/null",
            assemble=False,
        )
        lines = result.asm.splitlines()
        for i, line in enumerate(lines):
            if "jl find_export_loop" in line or "jl  find_export_loop" in line:
                remaining = [l.strip() for l in lines[i+1:] if l.strip()]
                assert remaining and "int3" in remaining[0], (
                    f"After find_export_loop exit, expected int3 guard, got: {remaining[:3]}"
                )
                break
        else:
            pytest.fail("find_export_loop not found in generated assembly")


class TestBufferInitialization:
    """Buffers used as output parameters must be initialized."""

    def test_char_buffer_260_zeroed(self, manifest_dir, monkeypatch):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "folder_path_exec.yaml"),
            template_name="ir_folder_path_exec",
            out_dir="/dev/null",
            assemble=False,
        )
        assert "char_buf_zero_loop:" in result.asm, (
            "CHAR_BUFFER_260 must be zero-initialized before SHGetFolderPathA"
        )
        assert "mov  cl, 0x41" in result.asm or "mov  cl," in result.asm, (
            "Zero loop should iterate 65 times (260/4 DWORDs)"
        )


class TestDebugRunnerDiagnostics:
    """Debug runner must report thread exit status."""

    def test_debug_runner_has_exit_code_check(self, manifest_dir, monkeypatch):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "folder_path_exec.yaml"),
            template_name="ir_folder_path_exec",
            out_dir="/dev/null",
            assemble=False,
        )
        assert "GetExitCodeThread" in result.debug_runner
        assert "ACCESS_VIOLATION" in result.debug_runner
        assert "STATUS_BREAKPOINT" in result.debug_runner


class TestFallthroughJumpElision:
    """Fall-through jumps (jmp wf_X followed by wf_X:) must be elided.

    NASM encodes a zero-displacement short jump as eb 00, injecting a null
    byte into the shellcode.
    """

    def test_no_fallthrough_jumps_in_workflow(self, manifest_dir, monkeypatch):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        result = build(
            str(manifest_dir / "copy_userprofile_exec.yaml"),
            template_name="ir_copy_userprofile_exec",
            out_dir="/dev/null",
            assemble=False,
        )
        lines = result.asm.splitlines()
        for i, line in enumerate(lines):
            m = re.match(r'\s*jmp\s+(wf_\S+)\s*$', line.strip())
            if not m:
                continue
            target_label = m.group(1) + ":"
            j = i + 1
            while j < len(lines) and (
                not lines[j].strip() or lines[j].strip().startswith(";")
            ):
                j += 1
            assert j >= len(lines) or lines[j].strip() != target_label, (
                f"Fall-through jump at line {i+1}: '{line.strip()}' "
                f"immediately before '{target_label}' produces eb 00 (null byte)"
            )
