"""API resolution stub emitter for the shellcode emitter toolkit.

Generates the three-instruction per-function block that resolves Win32 API
addresses by ROR13 export hash and stores each pointer to its stack slot.

Non-PEB DLLs (loaded via LoadLibraryA) use GetProcAddress for resolution
instead of hash-based export walking, because modern Windows versions
remove some exports from DLL name tables and route them through API sets.
GetProcAddress handles this transparently.
"""
from __future__ import annotations

from .api_database import API_DATABASE, MODULE_LOAD_ORDER
from .encode import encode_dword, safe_add_imm, safe_call_mem, safe_mem_load, safe_mem_store
from .hash_gen import ror13
from .schema import Manifest
from .stack_alloc import StackLayout
from .strings import emit_push, to_dwords

_TOTAL_COLS = 68
_HEADER_PREFIX = "; -- "


def _module_header(dll: str, load_via: str) -> str:
    """Return the section comment header line for a module, filled to _TOTAL_COLS."""
    body = f"{_HEADER_PREFIX}{dll} ({load_via}) "
    fill = _TOTAL_COLS - len(body)
    if fill < 0:
        fill = 0
    return body + "-" * fill


def emit_api_resolution(manifest: Manifest, layout: StackLayout) -> str:
    """Generate API resolution stubs for every function in the manifest.

    Output is grouped by module in MODULE_LOAD_ORDER sequence.
    Per function, emits the hash load (badchar-safe), call, and store.
    Returns a single string of assembly text.
    """
    module_funcs: dict[str, list[str]] = {}
    for name in manifest.functions:
        dll = API_DATABASE[name].module
        module_funcs.setdefault(dll, []).append(name)

    lines: list[str] = []

    for mi in MODULE_LOAD_ORDER:
        dll = mi.dll
        if dll not in module_funcs:
            continue

        lines.append(_module_header(dll, mi.load_via))
        lines.append("")

        funcs = module_funcs[dll]
        for name in funcs:
            slot = layout.slot(name)
            hash_val = ror13(name)
            offset = -slot.offset

            lines.append(f"    ; {name}  {slot.ebp_ref}")
            lines.extend(encode_dword(hash_val, manifest.badchars, "eax"))
            lines.append("    call resolve_export_by_hash")
            lines.extend(safe_mem_store("ebp", offset, "eax", manifest.badchars))
            lines.append("")

    while lines and lines[-1] == "":
        lines.pop()
    lines.append("")

    return "\n".join(lines)


def emit_module_resolution(manifest: Manifest, layout: StackLayout, dll: str) -> str:
    """Emit resolution stubs for functions belonging to `dll` only.

    Returns empty string if no manifest functions belong to this dll.
    Used by build.py to interleave module-loading code between resolution blocks.
    """
    module_funcs = [n for n in manifest.functions if API_DATABASE[n].module == dll]
    if not module_funcs:
        return ""

    mi = next(m for m in MODULE_LOAD_ORDER if m.dll == dll)
    lines: list[str] = []
    lines.append(_module_header(dll, mi.load_via))
    lines.append("")

    for name in module_funcs:
        slot = layout.slot(name)
        hash_val = ror13(name)
        offset = -slot.offset
        lines.append(f"    ; {name}  {slot.ebp_ref}")
        lines.extend(encode_dword(hash_val, manifest.badchars, "eax"))
        lines.append("    call resolve_export_by_hash")
        lines.extend(safe_mem_store("ebp", offset, "eax", manifest.badchars))
        lines.append("")

    while lines and lines[-1] == "":
        lines.pop()
    lines.append("")

    return "\n".join(lines)


def emit_getprocaddress_resolution(
    manifest: Manifest, layout: StackLayout, dll: str,
) -> str:
    """Emit GetProcAddress-based resolution for functions in a non-PEB DLL.

    For each function, pushes the ASCII name to the stack, calls
    kernel32!GetProcAddress(hModule, lpProcName), and stores the result.
    This handles API set forwarding transparently, unlike hash-based
    export table walking which fails when exports are removed from the
    DLL's name table on modern Windows.
    """
    module_funcs = [n for n in manifest.functions if API_DATABASE[n].module == dll]
    if not module_funcs:
        return ""

    bc = manifest.badchars
    gpa_off = -layout.slot("GetProcAddress").offset
    mod_off = -layout.slot(dll).offset

    lines: list[str] = []
    lines.append(_module_header(dll, "GetProcAddress"))
    lines.append("")

    for name in module_funcs:
        slot = layout.slot(name)
        func_off = -slot.offset
        dwords = to_dwords(name)
        cleanup = len(dwords) * 4

        push_result = emit_push(name, badchars=bc)

        lines.append(f"    ; {name}  {slot.ebp_ref}")
        lines.append(push_result.asm)
        lines.append(f"    push esi                    ; lpProcName")
        lines.extend(safe_mem_load("eax", "ebp", mod_off, bc, tmp="ecx"))
        lines.append(f"    push eax                    ; hModule = {dll}")
        lines.extend(safe_call_mem("ebp", gpa_off, bc))
        lines.extend(safe_mem_store("ebp", func_off, "eax", bc))
        # cdecl cleanup of the pushed proc-name string. The resolved address is
        # already stored to its slot; only EBP (the frame) must survive across
        # iterations, and the arithmetic flags are dead.
        lines.extend(safe_add_imm("esp", cleanup, bc, live=frozenset({"ebp"}),
                                  flags_needed=frozenset(), tmp="ecx"))
        lines.append("")

    while lines and lines[-1] == "":
        lines.pop()
    lines.append("")

    return "\n".join(lines)
