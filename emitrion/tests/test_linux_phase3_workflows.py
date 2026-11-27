"""Tests for Phase 3 Linux x64 workflows: bind_shell, staged_socket,
exec_command, file_write."""
from __future__ import annotations

import os
import pytest

from emitrion.arch import Arch, TargetOS, TargetSpec
from emitrion.build_common import BuildResult
from emitrion.build_linux_x64 import build_linux_x64
from emitrion.payload_templates.base import TemplateConfig
from emitrion.stack_alloc_linux_x64 import (
    LinuxManifestInfo,
    build_layout_linux_x64,
)
from emitrion.workflow.ir import (
    CallBuffer,
    Immediate,
    NameRef,
    Syscall,
    Terminate,
)
from emitrion.workflow.linux_reference import (
    IRLinuxBindShellTemplate,
    IRLinuxExecCommandTemplate,
    IRLinuxFileWriteTemplate,
    IRLinuxStagedSocketTemplate,
    build_linux_bind_shell_workflow,
    build_linux_exec_command_workflow,
    build_linux_file_write_workflow,
    build_linux_staged_socket_workflow,
)
from emitrion.workflow.validator import validate


MANIFEST_DIR = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "manifests", "linux-x64",
)


class TestBindShellWorkflow:
    def test_builds_valid_workflow(self):
        wf = build_linux_bind_shell_workflow()
        result = validate(wf)
        assert result.valid, f"Errors: {result.errors}"

    def test_contains_expected_syscalls(self):
        wf = build_linux_bind_shell_workflow()
        all_syscalls = []
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, Syscall):
                    all_syscalls.append(op.number)
        assert 41 in all_syscalls  # socket
        assert 49 in all_syscalls  # bind
        assert 50 in all_syscalls  # listen
        assert 43 in all_syscalls  # accept
        assert 33 in all_syscalls  # dup2
        assert 59 in all_syscalls  # execve
        assert 60 in all_syscalls  # exit

    def test_has_seven_blocks(self):
        wf = build_linux_bind_shell_workflow()
        assert len(wf.blocks) == 7

    def test_template_resolves_port(self):
        t = IRLinuxBindShellTemplate()
        cfg = TemplateConfig(lport=8080)
        wf = t._resolve_workflow(cfg)
        assert wf.name == "ir_linux_bind_shell"

    def test_binds_to_inaddr_any(self):
        wf = build_linux_bind_shell_workflow()
        bind_block = next(b for b in wf.blocks if b.name == "bind_phase")
        from emitrion.workflow.ir import WriteStructField
        sin_addr_writes = [
            op for op in bind_block.operations
            if isinstance(op, WriteStructField) and op.field_name == "sin_addr"
        ]
        assert len(sin_addr_writes) == 1
        assert sin_addr_writes[0].value == Immediate(0)


class TestStagedSocketWorkflow:
    def test_builds_valid_workflow(self):
        wf = build_linux_staged_socket_workflow("10.0.0.1", 9001)
        result = validate(wf)
        assert result.valid, f"Errors: {result.errors}"

    def test_contains_expected_syscalls(self):
        wf = build_linux_staged_socket_workflow()
        all_syscalls = []
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, Syscall):
                    all_syscalls.append(op.number)
        assert 41 in all_syscalls  # socket
        assert 42 in all_syscalls  # connect
        assert 9 in all_syscalls   # mmap
        assert 0 in all_syscalls   # read
        assert 60 in all_syscalls  # exit

    def test_has_call_buffer(self):
        wf = build_linux_staged_socket_workflow()
        exec_block = next(b for b in wf.blocks if b.name == "exec_stage")
        assert any(isinstance(op, CallBuffer) for op in exec_block.operations)

    def test_has_six_blocks(self):
        wf = build_linux_staged_socket_workflow()
        assert len(wf.blocks) == 6

    def test_template_resolves_config(self):
        t = IRLinuxStagedSocketTemplate()
        cfg = TemplateConfig(lhost="10.0.0.1", lport=9001)
        wf = t._resolve_workflow(cfg)
        assert wf.name == "ir_linux_staged_socket"


class TestExecCommandWorkflow:
    def test_builds_valid_workflow(self):
        wf = build_linux_exec_command_workflow("whoami")
        result = validate(wf)
        assert result.valid, f"Errors: {result.errors}"

    def test_has_execve_syscall(self):
        wf = build_linux_exec_command_workflow("ls -la")
        all_syscalls = []
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, Syscall):
                    all_syscalls.append(op.number)
        assert 59 in all_syscalls

    def test_constructs_three_strings(self):
        from emitrion.workflow.ir import ConstructString
        wf = build_linux_exec_command_workflow("cat /etc/passwd")
        strings = [
            op for b in wf.blocks for op in b.operations
            if isinstance(op, ConstructString)
        ]
        assert len(strings) == 3
        names = {s.name for s in strings}
        assert "shell" in names
        assert "dash_c" in names
        assert "cmd" in names

    def test_has_argv_array(self):
        from emitrion.workflow.ir import AllocateLocal, StoreLocal
        wf = build_linux_exec_command_workflow()
        ops = wf.blocks[0].operations
        allocs = [op for op in ops if isinstance(op, AllocateLocal)]
        stores = [op for op in ops if isinstance(op, StoreLocal)]
        assert len(allocs) == 4  # argv0, argv1, argv2, argv3
        assert len(stores) == 4

    def test_single_block(self):
        wf = build_linux_exec_command_workflow()
        assert len(wf.blocks) == 1

    def test_template_resolves_command(self):
        t = IRLinuxExecCommandTemplate()
        cfg = TemplateConfig(command="uname -a")
        wf = t._resolve_workflow(cfg)
        from emitrion.workflow.ir import ConstructString
        cmd_strings = [
            op for b in wf.blocks for op in b.operations
            if isinstance(op, ConstructString) and op.name == "cmd"
        ]
        assert cmd_strings[0].value == "uname -a"


class TestFileWriteWorkflow:
    def test_builds_valid_workflow(self):
        wf = build_linux_file_write_workflow("/tmp/test", "hello\n")
        result = validate(wf)
        assert result.valid, f"Errors: {result.errors}"

    def test_contains_expected_syscalls(self):
        wf = build_linux_file_write_workflow()
        all_syscalls = []
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, Syscall):
                    all_syscalls.append(op.number)
        assert 2 in all_syscalls   # open
        assert 1 in all_syscalls   # write
        assert 3 in all_syscalls   # close
        assert 60 in all_syscalls  # exit

    def test_has_three_blocks(self):
        wf = build_linux_file_write_workflow()
        assert len(wf.blocks) == 3

    def test_constructs_path_and_content_strings(self):
        from emitrion.workflow.ir import ConstructString
        wf = build_linux_file_write_workflow("/etc/cron.d/job", "* * * * * root id\n")
        strings = [
            op for b in wf.blocks for op in b.operations
            if isinstance(op, ConstructString)
        ]
        names = {s.name: s.value for s in strings}
        assert names["fpath"] == "/etc/cron.d/job"
        assert names["fcontent"] == "* * * * * root id\n"

    def test_template_resolves_config(self):
        t = IRLinuxFileWriteTemplate()
        cfg = TemplateConfig(dst_path="/tmp/out.txt", command="data\n")
        wf = t._resolve_workflow(cfg)
        from emitrion.workflow.ir import ConstructString
        path_str = next(
            op for b in wf.blocks for op in b.operations
            if isinstance(op, ConstructString) and op.name == "fpath"
        )
        assert path_str.value == "/tmp/out.txt"


class TestPhase3BackendLowering:
    def _make_config(self, **kwargs) -> TemplateConfig:
        cfg = TemplateConfig(arch="x64", **kwargs)
        cfg.target = TargetSpec(os=TargetOS.LINUX, arch=Arch.X64)
        cfg.badchars = {0x00, 0x0A, 0x0D}
        return cfg

    def test_bind_shell_emits_syscalls(self):
        t = IRLinuxBindShellTemplate()
        cfg = self._make_config(lport=4444)
        info = LinuxManifestInfo(
            variables=["srvfd", "bind_ret", "listen_ret", "clifd"],
            structs=[("sockaddr_in", 16)],
            strings=[("shell", 8)],
        )
        layout = build_layout_linux_x64(info)
        asm = t.emit(layout, cfg)
        assert asm.count("syscall") >= 8

    def test_staged_socket_emits_mmap(self):
        t = IRLinuxStagedSocketTemplate()
        cfg = self._make_config(lhost="10.0.0.1", lport=9001)
        info = LinuxManifestInfo(
            variables=["sockfd", "conn_ret", "buf", "nread"],
            structs=[("sockaddr_in", 16)],
            strings=[],
        )
        layout = build_layout_linux_x64(info)
        asm = t.emit(layout, cfg)
        assert "syscall" in asm
        assert "jmp  rax" in asm

    def test_exec_command_emits_argv(self):
        t = IRLinuxExecCommandTemplate()
        cfg = self._make_config(command="whoami")
        info = LinuxManifestInfo(
            variables=["argv0", "argv1", "argv2", "argv3"],
            structs=[],
            strings=[("shell", 8), ("dash_c", 3), ("cmd", 7)],
        )
        layout = build_layout_linux_x64(info)
        asm = t.emit(layout, cfg)
        assert "syscall" in asm
        assert "argv0" in asm or "store" in asm

    def test_file_write_emits_open_write_close(self):
        t = IRLinuxFileWriteTemplate()
        cfg = self._make_config(dst_path="/tmp/x", command="data\n")
        info = LinuxManifestInfo(
            variables=["fd"],
            structs=[],
            strings=[("fpath", 7), ("fcontent", 6)],
        )
        layout = build_layout_linux_x64(info)
        asm = t.emit(layout, cfg)
        assert asm.count("syscall") >= 4


class TestPhase3EndToEnd:
    def test_bind_shell_manifest(self):
        path = os.path.join(MANIFEST_DIR, "bind_shell_x64.yaml")
        result = build_linux_x64(path, assemble=False)
        assert isinstance(result, BuildResult)
        assert "syscall" in result.asm
        assert "Syscall Table" in result.contract_md

    def test_staged_socket_manifest(self):
        path = os.path.join(MANIFEST_DIR, "staged_socket_x64.yaml")
        cfg = TemplateConfig(lhost="192.168.1.100", lport=4444)
        result = build_linux_x64(path, config=cfg, assemble=False)
        assert isinstance(result, BuildResult)
        assert "jmp  rax" in result.asm

    def test_exec_command_manifest(self):
        path = os.path.join(MANIFEST_DIR, "exec_command_x64.yaml")
        cfg = TemplateConfig(command="uname -a")
        result = build_linux_x64(path, config=cfg, assemble=False)
        assert isinstance(result, BuildResult)
        assert "syscall" in result.asm

    def test_file_write_manifest(self):
        path = os.path.join(MANIFEST_DIR, "file_write_x64.yaml")
        cfg = TemplateConfig(dst_path="/tmp/test", command="hello\n")
        result = build_linux_x64(path, config=cfg, assemble=False)
        assert isinstance(result, BuildResult)
        assert result.asm.count("syscall") >= 4

    def test_all_linux_manifests_build(self):
        manifests = [
            "execve_shell_x64.yaml",
            "revshell_x64.yaml",
            "bind_shell_x64.yaml",
            "staged_socket_x64.yaml",
            "exec_command_x64.yaml",
            "file_write_x64.yaml",
        ]
        for name in manifests:
            path = os.path.join(MANIFEST_DIR, name)
            result = build_linux_x64(path, assemble=False)
            assert result.asm is not None, f"{name} failed to produce ASM"
            assert result.contract_md is not None, f"{name} failed to produce contract"
            assert result.debug_runner is not None, f"{name} failed to produce debug runner"
