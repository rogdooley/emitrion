"""Tests for macOS x64 workflows and build pipeline."""
from __future__ import annotations

import os
import pytest

from emitrion.arch import Arch, TargetOS, TargetSpec
from emitrion.build_common import BuildResult
from emitrion.build_macos_x64 import build_macos_x64
from emitrion.macos_syscall_database import (
    MACOS_SYSCALL_CLASS,
    MACOS_SYSCALL_DATABASE,
)
from emitrion.payload_templates.base import TemplateConfig
from emitrion.stack_alloc_linux_x64 import (
    LinuxManifestInfo,
    build_layout_linux_x64,
)
from emitrion.workflow.ir import (
    CallBuffer,
    ConstructString,
    Immediate,
    NameRef,
    Syscall,
    Terminate,
)
from emitrion.workflow.macos_reference import (
    IRMacOSBindShellTemplate,
    IRMacOSExecCommandTemplate,
    IRMacOSExecveShellTemplate,
    IRMacOSFileWriteTemplate,
    IRMacOSReverseShellTemplate,
    build_macos_bind_shell_workflow,
    build_macos_exec_command_workflow,
    build_macos_execve_shell_workflow,
    build_macos_file_write_workflow,
    build_macos_reverse_shell_workflow,
)
from emitrion.workflow.validator import validate


MANIFEST_DIR = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "manifests", "macos-x64",
)


class TestMacOSSyscallDatabase:
    def test_all_syscalls_have_bsd_class_prefix(self):
        for name, rec in MACOS_SYSCALL_DATABASE.items():
            assert rec.number & MACOS_SYSCALL_CLASS == MACOS_SYSCALL_CLASS, (
                f"{name} missing BSD class prefix"
            )

    def test_key_syscalls_present(self):
        expected = {"exit", "read", "write", "open", "close", "socket",
                    "connect", "bind", "listen", "accept", "dup2", "execve", "mmap"}
        assert expected.issubset(MACOS_SYSCALL_DATABASE.keys())

    def test_bsd_numbers_differ_from_linux(self):
        from emitrion.syscall_database import SYSCALL_DATABASE
        for name in ("socket", "bind", "accept", "dup2"):
            if name in SYSCALL_DATABASE and name in MACOS_SYSCALL_DATABASE:
                assert MACOS_SYSCALL_DATABASE[name].number != SYSCALL_DATABASE[name].number


class TestMacOSExecveShellWorkflow:
    def test_builds_valid_workflow(self):
        wf = build_macos_execve_shell_workflow()
        result = validate(wf)
        assert result.valid, f"Errors: {result.errors}"

    def test_uses_bsd_execve(self):
        wf = build_macos_execve_shell_workflow()
        syscalls = [
            op for b in wf.blocks for op in b.operations
            if isinstance(op, Syscall)
        ]
        assert any(s.number == MACOS_SYSCALL_DATABASE["execve"].number for s in syscalls)


class TestMacOSReverseShellWorkflow:
    def test_builds_valid_workflow(self):
        wf = build_macos_reverse_shell_workflow()
        result = validate(wf)
        assert result.valid, f"Errors: {result.errors}"

    def test_uses_bsd_syscall_numbers(self):
        wf = build_macos_reverse_shell_workflow()
        all_syscalls = set()
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, Syscall):
                    all_syscalls.add(op.number)
        assert MACOS_SYSCALL_DATABASE["socket"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["connect"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["dup2"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["execve"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["exit"].number in all_syscalls

    def test_has_five_blocks(self):
        wf = build_macos_reverse_shell_workflow()
        assert len(wf.blocks) == 5


class TestMacOSBindShellWorkflow:
    def test_builds_valid_workflow(self):
        wf = build_macos_bind_shell_workflow()
        result = validate(wf)
        assert result.valid, f"Errors: {result.errors}"

    def test_uses_bsd_syscall_numbers(self):
        wf = build_macos_bind_shell_workflow()
        all_syscalls = set()
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, Syscall):
                    all_syscalls.add(op.number)
        assert MACOS_SYSCALL_DATABASE["socket"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["bind"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["listen"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["accept"].number in all_syscalls

    def test_has_seven_blocks(self):
        wf = build_macos_bind_shell_workflow()
        assert len(wf.blocks) == 7


class TestMacOSExecCommandWorkflow:
    def test_builds_valid_workflow(self):
        wf = build_macos_exec_command_workflow("whoami")
        result = validate(wf)
        assert result.valid, f"Errors: {result.errors}"

    def test_has_execve_syscall(self):
        wf = build_macos_exec_command_workflow("ls -la")
        all_syscalls = set()
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, Syscall):
                    all_syscalls.add(op.number)
        assert MACOS_SYSCALL_DATABASE["execve"].number in all_syscalls

    def test_constructs_three_strings(self):
        wf = build_macos_exec_command_workflow("cat /etc/passwd")
        strings = [
            op for b in wf.blocks for op in b.operations
            if isinstance(op, ConstructString)
        ]
        assert len(strings) == 3
        names = {s.name for s in strings}
        assert "shell" in names
        assert "dash_c" in names
        assert "cmd" in names

    def test_single_block(self):
        wf = build_macos_exec_command_workflow()
        assert len(wf.blocks) == 1


class TestMacOSFileWriteWorkflow:
    def test_builds_valid_workflow(self):
        wf = build_macos_file_write_workflow("/tmp/test", "hello\n")
        result = validate(wf)
        assert result.valid, f"Errors: {result.errors}"

    def test_uses_macos_open_flags(self):
        wf = build_macos_file_write_workflow()
        from emitrion.workflow.ir import DefineConstant
        consts = {}
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, DefineConstant):
                    consts[op.name] = op.value
        assert consts["open_flags"] == 0x601

    def test_uses_bsd_syscall_numbers(self):
        wf = build_macos_file_write_workflow()
        all_syscalls = set()
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, Syscall):
                    all_syscalls.add(op.number)
        assert MACOS_SYSCALL_DATABASE["open"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["write"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["close"].number in all_syscalls
        assert MACOS_SYSCALL_DATABASE["exit"].number in all_syscalls

    def test_has_three_blocks(self):
        wf = build_macos_file_write_workflow()
        assert len(wf.blocks) == 3


class TestMacOSBackendLowering:
    def _make_config(self, **kwargs) -> TemplateConfig:
        cfg = TemplateConfig(arch="x64", **kwargs)
        cfg.target = TargetSpec(os=TargetOS.MACOS, arch=Arch.X64)
        cfg.badchars = {0x00, 0x0A, 0x0D}
        return cfg

    def test_carry_normalization_emitted(self):
        t = IRMacOSReverseShellTemplate()
        cfg = self._make_config(lhost="10.0.0.1", lport=9001)
        info = LinuxManifestInfo(
            variables=["sockfd", "conn_ret"],
            structs=[("sockaddr_in", 16)],
            strings=[("shell", 8)],
        )
        layout = build_layout_linux_x64(info)
        asm = t.emit(layout, cfg)
        assert "jnc" in asm
        assert "neg  rax" in asm

    def test_macos_label_prefix(self):
        t = IRMacOSExecveShellTemplate()
        cfg = self._make_config()
        info = LinuxManifestInfo(
            variables=[],
            structs=[],
            strings=[("shell", 8)],
        )
        layout = build_layout_linux_x64(info)
        asm = t.emit(layout, cfg)
        assert "macos-x64" in asm

    def test_execve_shell_emits_syscall(self):
        t = IRMacOSExecveShellTemplate()
        cfg = self._make_config()
        info = LinuxManifestInfo(
            variables=[],
            structs=[],
            strings=[("shell", 8)],
        )
        layout = build_layout_linux_x64(info)
        asm = t.emit(layout, cfg)
        assert "syscall" in asm

    def test_bind_shell_emits_multiple_syscalls(self):
        t = IRMacOSBindShellTemplate()
        cfg = self._make_config(lport=4444)
        info = LinuxManifestInfo(
            variables=["srvfd", "bind_ret", "listen_ret", "clifd"],
            structs=[("sockaddr_in", 16)],
            strings=[("shell", 8)],
        )
        layout = build_layout_linux_x64(info)
        asm = t.emit(layout, cfg)
        assert asm.count("syscall") >= 8


class TestMacOSEndToEnd:
    def test_execve_shell_manifest(self):
        path = os.path.join(MANIFEST_DIR, "execve_shell_x64.yaml")
        result = build_macos_x64(path, assemble=False)
        assert isinstance(result, BuildResult)
        assert "syscall" in result.asm
        assert "macos-x64" in result.asm
        assert "macOS x64" in result.contract_md

    def test_revshell_manifest(self):
        path = os.path.join(MANIFEST_DIR, "revshell_x64.yaml")
        result = build_macos_x64(path, assemble=False)
        assert isinstance(result, BuildResult)
        assert "jnc" in result.asm

    def test_bind_shell_manifest(self):
        path = os.path.join(MANIFEST_DIR, "bind_shell_x64.yaml")
        result = build_macos_x64(path, assemble=False)
        assert isinstance(result, BuildResult)
        assert "syscall" in result.asm

    def test_exec_command_manifest(self):
        path = os.path.join(MANIFEST_DIR, "exec_command_x64.yaml")
        cfg = TemplateConfig(command="uname -a")
        result = build_macos_x64(path, config=cfg, assemble=False)
        assert isinstance(result, BuildResult)
        assert "syscall" in result.asm

    def test_file_write_manifest(self):
        path = os.path.join(MANIFEST_DIR, "file_write_x64.yaml")
        cfg = TemplateConfig(dst_path="/tmp/test", command="hello\n")
        result = build_macos_x64(path, config=cfg, assemble=False)
        assert isinstance(result, BuildResult)
        assert result.asm.count("syscall") >= 4

    def test_all_macos_manifests_build(self):
        manifests = [
            "execve_shell_x64.yaml",
            "revshell_x64.yaml",
            "bind_shell_x64.yaml",
            "exec_command_x64.yaml",
            "file_write_x64.yaml",
        ]
        for name in manifests:
            path = os.path.join(MANIFEST_DIR, name)
            result = build_macos_x64(path, assemble=False)
            assert result.asm is not None, f"{name} failed to produce ASM"
            assert result.contract_md is not None, f"{name} failed to produce contract"
            assert result.debug_runner is not None, f"{name} failed to produce debug runner"

    def test_contract_has_lldb_cheatsheet(self):
        path = os.path.join(MANIFEST_DIR, "revshell_x64.yaml")
        result = build_macos_x64(path, assemble=False)
        assert "LLDB" in result.contract_md
        assert "0x2000000" in result.contract_md

    def test_debug_runner_has_lldb_instructions(self):
        path = os.path.join(MANIFEST_DIR, "execve_shell_x64.yaml")
        result = build_macos_x64(path, assemble=False)
        assert "lldb" in result.debug_runner.lower()

    def test_build_routing_from_generic_build(self):
        from emitrion.build import build
        path = os.path.join(MANIFEST_DIR, "execve_shell_x64.yaml")
        result = build(path, assemble=False)
        assert isinstance(result, BuildResult)
        assert "macos-x64" in result.asm

    def test_macos_rejects_linux_manifest(self):
        linux_path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "manifests", "linux-x64", "execve_shell_x64.yaml",
        )
        with pytest.raises(ValueError, match="macOS manifest"):
            build_macos_x64(linux_path, assemble=False)
