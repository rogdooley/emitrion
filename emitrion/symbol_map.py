"""Symbol map generation from NASM listing files.

Parses NASM listing output to extract label-to-offset mappings and
produces JSON and text symbol maps that correspond to the final
assembled byte sequence.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field

SCHEMA_VERSION = 1

_LISTING_RE = re.compile(
    r"^\s*(\d+)"           # line number
    r"\s+([0-9A-F]{8})"   # hex offset (8 chars, uppercase)
    r"\s+([0-9A-F]+)"     # encoded bytes
    r"\s+(.*)$",           # source line
    re.IGNORECASE,
)

_LABEL_LINE_RE = re.compile(
    r"^\s*(\d+)"           # line number
    r"\s+(.*)$",           # source line (no offset/bytes)
)

_LABEL_DEF_RE = re.compile(r"^(\w+):$")


@dataclass(frozen=True)
class Symbol:
    """A single label in the symbol map."""
    name: str
    offset: int


@dataclass
class SymbolMap:
    """Complete symbol map for an assembled binary."""
    schema_version: int = SCHEMA_VERSION
    assembler: str = "nasm"
    assembler_version: str = ""
    architecture: str = "x86"
    binary_size: int = 0
    binary_sha256: str = ""
    symbols: list[Symbol] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps({
            "schema_version": self.schema_version,
            "assembler": self.assembler,
            "assembler_version": self.assembler_version,
            "architecture": self.architecture,
            "binary_size": self.binary_size,
            "binary_sha256": self.binary_sha256,
            "symbols": [
                {"name": s.name, "offset": s.offset}
                for s in self.symbols
            ],
        }, indent=2)

    def to_text(self) -> str:
        lines = [
            f"Symbol Map  (sha256: {self.binary_sha256[:16]}...)",
            f"Assembler:  {self.assembler} {self.assembler_version}".rstrip(),
            f"Arch:       {self.architecture}",
            f"Binary:     {self.binary_size} bytes (0x{self.binary_size:X})",
            "",
            f"{'Label':<40s} {'Offset':>8s} {'Hex':>8s}",
            "-" * 58,
        ]
        for sym in self.symbols:
            lines.append(
                f"{sym.name:<40s} {sym.offset:>8d} 0x{sym.offset:04X}"
            )
        lines.append("")
        return "\n".join(lines)

    def to_windbg_script(self, base_expr: str = "@$t0") -> str:
        """Generate WinDbg breakpoint commands relative to a base expression."""
        lines = [
            f"$$ Symbol map breakpoints (sha256: {self.binary_sha256[:16]}...)",
            f"$$ Save allocation base first:  r {base_expr} = <address>",
            "",
        ]
        for sym in self.symbols:
            if sym.offset == 0:
                lines.append(f"bp {base_expr}    $$ {sym.name}")
            else:
                lines.append(
                    f"bp {base_expr}+0x{sym.offset:x}    $$ {sym.name}"
                )
        lines.append("")
        return "\n".join(lines)


def parse_nasm_listing(listing_text: str) -> list[Symbol]:
    """Extract label-to-offset mappings from NASM listing output.

    NASM listing format:
        line_num  offset  encoded_bytes  source
        line_num                         label_name:

    Labels appear on lines with no offset/bytes. Their offset is the
    offset of the next instruction that does have one.
    """
    symbols: list[Symbol] = []
    pending_labels: list[str] = []

    for line in listing_text.splitlines():
        m_instr = _LISTING_RE.match(line)
        if m_instr:
            offset = int(m_instr.group(2), 16)
            if pending_labels:
                for label_name in pending_labels:
                    symbols.append(Symbol(name=label_name, offset=offset))
                pending_labels.clear()
            source = m_instr.group(4).strip()
            m_label = _LABEL_DEF_RE.match(source)
            if m_label:
                symbols.append(Symbol(name=m_label.group(1), offset=offset))
            continue

        m_other = _LABEL_LINE_RE.match(line)
        if m_other:
            source = m_other.group(2).strip()
            m_label = _LABEL_DEF_RE.match(source)
            if m_label:
                pending_labels.append(m_label.group(1))

    return symbols


def build_symbol_map(
    listing_text: str,
    shellcode_bytes: bytes,
    architecture: str = "x86",
    assembler_version: str = "",
) -> SymbolMap:
    """Build a complete SymbolMap from a NASM listing and assembled bytes."""
    symbols = parse_nasm_listing(listing_text)
    return SymbolMap(
        assembler="nasm",
        assembler_version=assembler_version,
        architecture=architecture,
        binary_size=len(shellcode_bytes),
        binary_sha256=hashlib.sha256(shellcode_bytes).hexdigest(),
        symbols=symbols,
    )
