"""Generate checkpoints.json metadata for debugger evidence collection.

Produces structured checkpoint definitions that describe what to observe
at each framework stage boundary. The consumer (osed-windbg) translates
these into architecture-appropriate debugger commands.
"""
from __future__ import annotations

import json
from typing import Any


SCHEMA_VERSION = 1

INITIALIZED_STRUCTURES = {
    "STARTUPINFOA",
    "PROCESS_INFORMATION",
    "WSADATA",
    "sockaddr_in",
    "CHAR_BUFFER_260",
}

FRAMEWORK_CHECKPOINTS: list[dict[str, Any]] = [
    {
        "id": "SC-01",
        "scope": "framework",
        "stage": "entry",
        "symbol": "_start",
        "phase": "before",
        "frame_valid": False,
        "priority": "essential",
        "title": "Shellcode Entry",
        "description": "Shellcode entry and allocation verification",
        "screenshot_caption": "Executable private-memory allocation containing the shellcode",
        "evidence": "Test runner allocated committed memory with executable permissions.",
        "limitations": "Does not independently demonstrate a DEP bypass.",
        "observations": [
            {"type": "allocation_info"},
            {"type": "disassemble", "count": 5},
        ],
    },
    {
        "id": "SC-02",
        "scope": "framework",
        "stage": "stack_frame",
        "symbol": "ckpt_stack_ready",
        "phase": "after",
        "frame_valid": True,
        "priority": "essential",
        "title": "Stack Frame Allocation",
        "description": "Stack frame reservation completed",
        "screenshot_caption": "Verification of stack-frame reservation",
        "evidence": "Encoded constant reconstructed, ESP adjusted by intended amount.",
        "limitations": "Does not establish that every local variable is initialized.",
        "observations": [
            {"type": "registers"},
            {"type": "stack_displacement"},
        ],
    },
    {
        "id": "SC-03",
        "scope": "framework",
        "stage": "peb_resolution",
        "symbol": "ckpt_peb_done",
        "phase": "after",
        "frame_valid": True,
        "priority": "essential",
        "title": "PEB Traversal and Export Context",
        "description": "Kernel32 identified via PEB walk, export tables located",
        "screenshot_caption": "Discovery and storage of kernel32 PE export context",
        "evidence": "Module base and export-table addresses match independent PE header verification.",
        "limitations": "Addresses are session-specific and cannot be compared across runs.",
        "observations": [
            {"type": "registers"},
            {"type": "slot_inspect", "slots": ["kernel32.dll"]},
            {"type": "pe_export_context"},
        ],
    },
    {
        "id": "SC-04",
        "scope": "framework",
        "stage": "api_resolution",
        "symbol": "ckpt_api_ready",
        "phase": "after",
        "frame_valid": True,
        "priority": "essential",
        "title": "API Resolution Complete",
        "description": "All function pointers resolved and stored",
        "screenshot_caption": "Resolved API function addresses in stack slots",
        "evidence": "Each API slot contains a valid function pointer confirmed by symbol lookup.",
        "limitations": "A resolved pointer does not prove the function was subsequently called successfully.",
        "observations": [
            {"type": "slot_category", "category": "module_base"},
            {"type": "slot_category", "category": "api"},
        ],
    },
    {
        "id": "SC-05",
        "scope": "framework",
        "stage": "string_construction",
        "symbol": "ckpt_strings_done",
        "phase": "after",
        "frame_valid": True,
        "priority": "essential",
        "title": "String Construction",
        "description": "Stack-based strings populated",
        "screenshot_caption": "String values present in stack memory",
        "evidence": "String content matches the manifest declaration.",
        "limitations": "Null termination must be verified separately for each string.",
        "observations": [
            {"type": "slot_category", "category": "string"},
        ],
    },
    {
        "id": "SC-06",
        "scope": "framework",
        "stage": "struct_initialization",
        "symbol": "ckpt_structs_done",
        "phase": "after",
        "frame_valid": True,
        "priority": "recommended",
        "title": "Structure Initialization",
        "description": "Framework-initialized structures populated",
        "screenshot_caption": "Initialized structure contents in stack memory",
        "evidence": "Structures with explicit initializers contain expected values.",
        "limitations": (
            "Only covers structures with framework initializers "
            "(STARTUPINFOA, PROCESS_INFORMATION, WSADATA, sockaddr_in, "
            "CHAR_BUFFER_260). Output buffers (CHAR_BUFFER_128) are "
            "intentionally uninitialized at this point and populated "
            "later by API calls."
        ),
        "observations": [
            {
                "type": "slot_inspect",
                "slots": "__INITIALIZED_STRUCTS__",
            },
        ],
    },
    {
        "id": "SC-07",
        "scope": "framework",
        "stage": "payload_entry",
        "symbol": "wf_entry",
        "phase": "before",
        "frame_valid": True,
        "priority": "essential",
        "title": "Payload Entry",
        "description": "Framework initialization complete, workflow logic starts",
        "screenshot_caption": "Framework state at payload entry",
        "evidence": (
            "Valid stack frame, resolved API function pointers, "
            "and loaded module bases. Workflow variables are zero "
            "at this point and populated by subsequent instructions."
        ),
        "limitations": (
            "Workflow-variable slots are not yet populated. "
            "This checkpoint verifies framework state only, "
            "not payload execution outcome."
        ),
        "observations": [
            {"type": "registers"},
            {"type": "stack_displacement"},
            {"type": "slot_category", "category": "api"},
            {"type": "slot_category", "category": "module_base"},
        ],
    },
]

DIAGNOSTIC_TRAPS: list[dict[str, Any]] = [
    {
        "symbol": "forwarded_export",
        "description": "Export address falls within the export directory (API set forwarding)",
        "observations": [
            {"type": "registers"},
            {"type": "relative_offset"},
            {"type": "stack_top", "count": 4},
        ],
    },
    {
        "symbol": "hash_not_found",
        "description": "Export search exhausted without matching the target hash",
        "observations": [
            {"type": "registers"},
            {"type": "relative_offset"},
            {"type": "stack_top", "count": 4},
            {"type": "stack_displacement"},
        ],
    },
]


def generate_checkpoints_json(
    arch: str,
    frame_size: int,
    binary_sha256: str | None = None,
    binary_size: int | None = None,
    symbol_names: set[str] | None = None,
    slot_names: set[str] | None = None,
    structure_slots: list[str] | None = None,
) -> str:
    """Generate checkpoints.json content.

    Validates that referenced symbols and slots exist when those sets are
    provided. Raises ValueError on inconsistency.

    structure_slots: ordered list of structure slot names from the layout.
    Used to resolve SC-06 observations to only the initialized structures.
    """
    initialized = []
    if structure_slots is not None:
        initialized = [s for s in structure_slots if s in INITIALIZED_STRUCTURES]

    checkpoints = []
    for cp in FRAMEWORK_CHECKPOINTS:
        if symbol_names is not None and cp["symbol"] not in symbol_names:
            continue
        entry = dict(cp)
        if entry["stage"] == "stack_frame":
            for obs in entry["observations"]:
                if obs["type"] == "stack_displacement":
                    obs["expected"] = frame_size
        entry["observations"] = _resolve_observations(
            entry["observations"], initialized,
        )
        _validate_slot_refs(entry, slot_names)
        checkpoints.append(entry)

    traps = []
    for trap in DIAGNOSTIC_TRAPS:
        if symbol_names is not None and trap["symbol"] not in symbol_names:
            continue
        traps.append(dict(trap))

    obj: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "arch": arch,
        "frame_size": frame_size,
        "frame_size_hex": f"0x{frame_size:x}",
    }
    if binary_sha256:
        obj["binary_sha256"] = binary_sha256
    if binary_size is not None:
        obj["binary_size"] = binary_size
    obj["checkpoints"] = checkpoints
    obj["diagnostic_traps"] = traps

    return json.dumps(obj, indent=2) + "\n"


def _resolve_observations(
    observations: list[dict[str, Any]],
    initialized_structs: list[str],
) -> list[dict[str, Any]]:
    """Replace __INITIALIZED_STRUCTS__ placeholder with actual slot names."""
    out = []
    for obs in observations:
        obs = dict(obs)
        if obs.get("slots") == "__INITIALIZED_STRUCTS__":
            obs["slots"] = list(initialized_structs) if initialized_structs else []
        out.append(obs)
    return out


def _validate_slot_refs(
    checkpoint: dict[str, Any], slot_names: set[str] | None,
) -> None:
    """Raise ValueError if a checkpoint references a nonexistent slot."""
    if slot_names is None:
        return
    for obs in checkpoint.get("observations", []):
        if obs.get("type") == "slot_inspect":
            for name in obs.get("slots", []):
                if name not in slot_names:
                    raise ValueError(
                        f"Checkpoint {checkpoint['id']} references slot "
                        f"'{name}' which does not exist in the layout."
                    )
