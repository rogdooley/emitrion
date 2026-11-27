"""Tests for schema.py manifest loading and validation."""
from __future__ import annotations

import pytest

from ..arch import Arch, CallingConvention, TargetOS
from ..build_common import _apply_config_overrides
from ..payload_templates.base import TemplateConfig
from ..schema import Manifest, StringEntry, load


def test_load_revshell(manifest_dir):
    m = load(str(manifest_dir / "revshell.yaml"))
    assert "CreateProcessA" in m.functions
    assert "WSAStartup" in m.functions
    assert 0x00 in m.badchars
    assert 0x0a in m.badchars


def test_load_calc(manifest_dir):
    m = load(str(manifest_dir / "calc.yaml"))
    assert m.functions == ["WinExec", "ExitProcess"]
    assert 0x00 in m.badchars
    assert len(m.strings) == 1
    assert m.strings[0].label == "cmd"
    assert m.strings[0].value == "calc.exe"
    assert m.strings[0].method == "mov"


def test_manifest_defaults_to_windows_x86_target(manifest_dir):
    manifest = load(str(manifest_dir / "calc.yaml"))

    assert manifest.target.os is TargetOS.WINDOWS
    assert manifest.target.arch is Arch.X86
    assert manifest.target.calling_convention is CallingConvention.WINDOWS_X86_STDCALL


def test_manifest_x64_target_selects_windows_x64_abi(tmp_path):
    manifest_file = tmp_path / "x64.yaml"
    manifest_file.write_text("arch: x64\nbadchars: ['00']\nfunctions: []\nstrings: []\n")

    manifest = load(str(manifest_file))

    assert manifest.target.arch is Arch.X64
    assert manifest.target.calling_convention is CallingConvention.WINDOWS_X64


def test_macos_manifest_loads(tmp_path):
    manifest_file = tmp_path / "macos.yaml"
    manifest_file.write_text(
        "os: macos\narch: x64\nbadchars: ['00']\n"
        "template: ir_macos_execve_shell\n"
    )
    m = load(str(manifest_file))
    assert m.os == "macos"
    assert m.arch == "x64"
    assert m.template == "ir_macos_execve_shell"


def test_macos_rejects_win32_functions(tmp_path):
    manifest_file = tmp_path / "macos_bad.yaml"
    manifest_file.write_text(
        "os: macos\narch: x64\nbadchars: ['00']\n"
        "functions: [CreateProcessA]\n"
    )
    with pytest.raises(ValueError, match="should not declare"):
        load(str(manifest_file))


def test_macos_rejects_linux_template(tmp_path):
    manifest_file = tmp_path / "macos_linux_tpl.yaml"
    manifest_file.write_text(
        "os: macos\narch: x64\nbadchars: ['00']\n"
        "template: ir_linux_reverse_shell\n"
    )
    with pytest.raises(ValueError, match="Unknown macOS template"):
        load(str(manifest_file))


def test_unix_requires_x64(tmp_path):
    for os_name in ("linux", "macos"):
        manifest_file = tmp_path / f"{os_name}_x86.yaml"
        manifest_file.write_text(
            f"os: {os_name}\narch: x86\nbadchars: ['00']\nfunctions: []\nstrings: []\n"
        )
        with pytest.raises(ValueError, match="x64 only"):
            load(str(manifest_file))


def test_manifest_target_survives_config_override():
    manifest = Manifest(
        badchars={0x00},
        functions=[],
        strings=[StringEntry(label="cmd", value="cmd.exe", method="push", dest="rdi")],
        arch="x64",
    )

    rebuilt = _apply_config_overrides(manifest, TemplateConfig(command="calc.exe"))

    assert rebuilt.target == manifest.target


def test_unknown_api_raises(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("badchars: ['00']\nfunctions:\n  - FakeAPI\nstrings: []\n")
    with pytest.raises(ValueError, match="Unknown API"):
        load(str(bad))


def test_duplicate_function_raises(tmp_path):
    bad = tmp_path / "dup.yaml"
    bad.write_text("badchars: ['00']\nfunctions:\n  - WinExec\n  - WinExec\nstrings: []\n")
    with pytest.raises(ValueError, match="Duplicate function"):
        load(str(bad))


def test_unknown_string_method_raises(tmp_path):
    bad = tmp_path / "badmethod.yaml"
    content = (
        "badchars: ['00']\nfunctions:\n  - WinExec\n"
        "strings:\n  - label: x\n    value: x.exe\n    method: magic\n"
    )
    bad.write_text(content)
    with pytest.raises(ValueError, match="Unknown string method"):
        load(str(bad))


def test_duplicate_string_label_raises(tmp_path):
    bad = tmp_path / "duplabel.yaml"
    content = (
        "badchars: ['00']\nfunctions:\n  - WinExec\n"
        "strings:\n"
        "  - label: cmd\n    value: cmd.exe\n    method: push\n"
        "  - label: cmd\n    value: other.exe\n    method: push\n"
    )
    bad.write_text(content)
    with pytest.raises(ValueError, match="Duplicate string label"):
        load(str(bad))


def test_invalid_dest_register_raises(tmp_path):
    bad = tmp_path / "badreg.yaml"
    content = (
        "badchars: ['00']\nfunctions:\n  - WinExec\n"
        "strings:\n  - label: x\n    value: x.exe\n    method: mov\n    dest: r8\n"
    )
    bad.write_text(content)
    with pytest.raises(ValueError, match="Invalid dest register"):
        load(str(bad))


def test_multiple_errors_reported_together(tmp_path):
    bad = tmp_path / "multi.yaml"
    content = (
        "badchars: ['00']\nfunctions:\n  - FakeAPI\n  - FakeAPI2\n"
        "strings: []\n"
    )
    bad.write_text(content)
    with pytest.raises(ValueError) as exc_info:
        load(str(bad))
    msg = str(exc_info.value)
    assert "FakeAPI" in msg
    assert "FakeAPI2" in msg


def test_no_silent_fallback_for_orphan_module(tmp_path):
    # covered by test_api_database.py::test_all_modules_are_known
    pass


# ---------------------------------------------------------------------------
# Variable validation (emitter-v1 schema extension)
# ---------------------------------------------------------------------------

def test_variables_loaded(manifest_dir):
    m = load(str(manifest_dir / "revshell.yaml"))
    names = [v.name for v in m.variables]
    assert "socket_handle" in names


def test_no_variables_defaults_empty(manifest_dir):
    m = load(str(manifest_dir / "calc.yaml"))
    assert m.variables == []


def test_duplicate_variable_raises(tmp_path):
    bad = tmp_path / "dupvar.yaml"
    bad.write_text(
        "badchars: ['00']\nfunctions:\n  - WinExec\nstrings: []\n"
        "variables:\n  - socket_handle\n  - socket_handle\n"
    )
    with pytest.raises(ValueError, match="Duplicate variable"):
        load(str(bad))


def test_variable_slot_allocated(revshell_layout):
    slot = revshell_layout.slot("socket_handle")
    assert slot.category == "variable"
    assert slot.size == 4


def test_variable_slot_after_api_slots(revshell_layout):
    connect_slot = revshell_layout.slot("connect")
    socket_slot = revshell_layout.slot("socket_handle")
    assert socket_slot.offset > connect_slot.offset


def test_variable_slot_before_struct_zone(revshell_layout):
    from emitrion.stack_alloc import STRUCT_ZONE_START
    socket_slot = revshell_layout.slot("socket_handle")
    assert socket_slot.offset + socket_slot.size <= STRUCT_ZONE_START


# ---------------------------------------------------------------------------
# Manifest template field
# ---------------------------------------------------------------------------

def test_template_loaded_from_manifest(manifest_dir):
    m = load(str(manifest_dir / "calc.yaml"))
    assert m.template == "ir_run_command"


def test_template_defaults_none(tmp_path):
    f = tmp_path / "no_tmpl.yaml"
    f.write_text("badchars: ['00']\nfunctions:\n  - WinExec\nstrings: []\n")
    m = load(str(f))
    assert m.template is None


def test_unknown_template_raises(tmp_path):
    f = tmp_path / "bad_tmpl.yaml"
    f.write_text(
        "template: fake_template\nbadchars: ['00']\n"
        "functions:\n  - WinExec\nstrings: []\n"
    )
    with pytest.raises(ValueError, match="Unknown template"):
        load(str(f))


def test_all_valid_templates_are_ir():
    from emitrion.schema import _VALID_TEMPLATES
    for name in _VALID_TEMPLATES:
        assert name.startswith("ir_"), f"Template '{name}' lacks ir_ prefix"


def test_registry_covers_all_valid_templates():
    from emitrion.build import _load_template
    from emitrion.schema import _VALID_TEMPLATES
    for name in _VALID_TEMPLATES:
        tmpl = _load_template(name)
        assert tmpl is not None
