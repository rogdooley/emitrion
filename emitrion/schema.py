"""Manifest loading and validation for the shellcode emitter."""
from __future__ import annotations

from dataclasses import dataclass, field

import yaml

from .api_database import API_DATABASE, MODULE_LOAD_ORDER
from .arch import Arch, TargetOS, TargetSpec

_VALID_METHODS = {"mov", "shiftor", "push", "xor"}
_VALID_REGS = {"eax", "ebx", "ecx", "edx", "esi", "edi"}
_VALID_REGS_X64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
_VALID_ARCHES = {arch.value for arch in Arch}
_VALID_TARGET_OSES = {target_os.value for target_os in TargetOS}
CANONICAL_TEMPLATES = {
    "ir_run_command",
    "ir_reverse_shell",
    "ir_bind_shell",
    "ir_copy_file",
    "ir_copy_then_run",
    "ir_move_then_run",
    "ir_move_file",
    "ir_check_path",
    "ir_get_username",
    "ir_http_download",
    "ir_copy_to_userdir",
    "ir_copy_to_userdir_ex",
    "ir_move_to_userdir",
    "ir_http_download_to_userdir",
    "ir_url_download",
    "ir_url_download_to_userdir",
    "ir_registry_persistence",
    "ir_create_process",
    "ir_service_persist",

    "ir_messagebox",
    "ir_file_write",
    "ir_folder_path_exec",
    "ir_profile_dir_exec",
    "ir_staged_socket",
    "ir_download_persist",
    "ir_url_download_move_exec",
    "ir_copy_userprofile_exec",
}

CANONICAL_LINUX_TEMPLATES = {
    "ir_linux_execve_shell",
    "ir_linux_reverse_shell",
    "ir_linux_bind_shell",
    "ir_linux_staged_socket",
    "ir_linux_exec_command",
    "ir_linux_file_write",
}

CANONICAL_MACOS_TEMPLATES = {
    "ir_macos_execve_shell",
    "ir_macos_reverse_shell",
    "ir_macos_bind_shell",
    "ir_macos_exec_command",
    "ir_macos_file_write",
}

_VALID_TEMPLATES = CANONICAL_TEMPLATES | CANONICAL_LINUX_TEMPLATES | CANONICAL_MACOS_TEMPLATES


@dataclass
class StringEntry:
    label: str
    value: str
    method: str
    dest: str = "edi"


@dataclass
class VariableEntry:
    name: str


@dataclass
class Manifest:
    badchars: set[int]
    functions: list[str]
    strings: list[StringEntry]
    variables: list[VariableEntry] = field(default_factory=list)
    template: str | None = None
    arch: str = "x86"
    os: str = "windows"

    @property
    def target(self) -> TargetSpec:
        """Return the typed build target represented by this manifest."""
        return TargetSpec.from_values(self.os, self.arch)


def load(path: str) -> Manifest:
    """Parse and validate a manifest YAML file. Raises ValueError listing all errors found."""
    with open(path) as fh:
        data = yaml.safe_load(fh)

    errors: list[str] = []

    # --- target ---
    raw_os = data.get("os", "windows")
    if raw_os not in _VALID_TARGET_OSES:
        errors.append(f"Unknown target OS: '{raw_os}'. Available: {sorted(_VALID_TARGET_OSES)}")
    is_linux = raw_os == TargetOS.LINUX.value
    is_macos = raw_os == TargetOS.MACOS.value
    is_windows = raw_os == TargetOS.WINDOWS.value
    is_unix = is_linux or is_macos
    if not is_linux and not is_macos and not is_windows and raw_os in _VALID_TARGET_OSES:
        errors.append(
            f"Target OS '{raw_os}' is not supported yet."
        )

    raw_arch = data.get("arch", "x86")
    if raw_arch not in _VALID_ARCHES:
        errors.append(f"Unknown arch: '{raw_arch}'. Available: {sorted(_VALID_ARCHES)}")
    arch = raw_arch if raw_arch in _VALID_ARCHES else "x86"
    valid_regs = _VALID_REGS_X64 if arch == "x64" else _VALID_REGS

    # --- badchars ---
    raw_badchars = data.get("badchars", [])
    badchars: set[int] = set()
    for token in raw_badchars:
        try:
            value = int(str(token), 16)
            if not (0 <= value <= 0xFF):
                errors.append(f"Badchar out of byte range: '{token}'.")
            else:
                badchars.add(value)
        except ValueError:
            errors.append(f"Cannot parse badchar as hex byte: '{token}'.")

    # --- functions ---
    raw_functions: list[str] = data.get("functions", [])
    functions: list[str] = []
    seen_funcs: set[str] = set()

    if is_unix:
        if raw_functions:
            errors.append(f"{raw_os.title()} manifests should not declare 'functions' (Win32 APIs).")
    else:
        known_modules = {m.dll for m in MODULE_LOAD_ORDER}
        for name in raw_functions:
            if name not in API_DATABASE:
                errors.append(f"Unknown API: '{name}'. Not in API_DATABASE.")
                continue
            if name in seen_funcs:
                errors.append(f"Duplicate function: '{name}'.")
                continue
            seen_funcs.add(name)
            functions.append(name)
            record = API_DATABASE[name]
            if record.module not in known_modules:
                errors.append(
                    f"API '{name}' belongs to module '{record.module}'"
                    f" which has no entry in MODULE_LOAD_ORDER."
                )

    # --- strings ---
    raw_strings: list[dict] = data.get("strings", [])
    strings: list[StringEntry] = []
    seen_labels: set[str] = set()

    for entry in raw_strings:
        label = entry.get("label", "")
        value = entry.get("value", "")
        method = entry.get("method", "")
        default_dest = "rdi" if arch == "x64" else "edi"
        dest = entry.get("dest", default_dest)

        entry_ok = True

        if method not in _VALID_METHODS:
            errors.append(f"Unknown string method: '{method}'.")
            entry_ok = False

        if label in seen_labels:
            errors.append(f"Duplicate string label: '{label}'.")
            entry_ok = False
        else:
            seen_labels.add(label)

        if dest not in valid_regs:
            errors.append(f"Invalid dest register: '{dest}'.")
            entry_ok = False

        if entry_ok:
            strings.append(StringEntry(label=label, value=value, method=method, dest=dest))

    # --- variables ---
    raw_variables = data.get("variables", [])
    variables: list[VariableEntry] = []
    seen_var_names: set[str] = set()

    for name in raw_variables:
        if name in seen_var_names:
            errors.append(f"Duplicate variable: '{name}'.")
            continue
        if name in seen_funcs:
            errors.append(f"Variable name conflicts with function: '{name}'.")
            continue
        seen_var_names.add(name)
        variables.append(VariableEntry(name=name))

    # --- template ---
    raw_template = data.get("template", None)
    template: str | None = None
    if raw_template is not None:
        if is_linux:
            if raw_template not in CANONICAL_LINUX_TEMPLATES:
                errors.append(
                    f"Unknown Linux template: '{raw_template}'. "
                    f"Available: {sorted(CANONICAL_LINUX_TEMPLATES)}"
                )
            else:
                template = raw_template
        elif is_macos:
            if raw_template not in CANONICAL_MACOS_TEMPLATES:
                errors.append(
                    f"Unknown macOS template: '{raw_template}'. "
                    f"Available: {sorted(CANONICAL_MACOS_TEMPLATES)}"
                )
            else:
                template = raw_template
        else:
            if raw_template not in _VALID_TEMPLATES:
                errors.append(
                    f"Unknown template: '{raw_template}'. "
                    f"Available: {sorted(_VALID_TEMPLATES)}"
                )
            else:
                template = raw_template

    if is_unix and arch != "x64":
        errors.append(f"{raw_os.title()} shellcode currently supports x64 only.")

    if errors:
        raise ValueError("\n".join(errors))

    return Manifest(
        badchars=badchars, functions=functions, strings=strings,
        variables=variables, template=template, arch=arch, os=raw_os,
    )
