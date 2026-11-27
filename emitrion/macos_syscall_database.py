"""Static database of macOS x86_64 (BSD) syscall records for shellcode.

macOS x86_64 syscall convention:
  - Syscall number in RAX (BSD class: number | 0x2000000)
  - Arguments in RDI, RSI, RDX, R10, R8, R9 (up to 6)
  - Return value in RAX (and RDX for 128-bit returns)
  - On error: carry flag is SET, RAX = errno (positive)
  - On success: carry flag is CLEAR, RAX = return value
  - RCX and R11 are clobbered by the kernel

The carry-flag error convention differs from Linux (which returns -errno
in RAX). The backend normalizes this by emitting a jnc/neg sequence after
each syscall that stores a result, so Compare nodes using
SIGNED_NEGATIVE work identically on both platforms.

BSD syscall class 2 (0x2000000) covers all POSIX/BSD syscalls.
"""
from __future__ import annotations

from dataclasses import dataclass

from .workflow.ir import SuccessPredicate

MACOS_SYSCALL_CLASS = 0x2000000

MACOS_SYSCALL_ARG_REGS = ("rdi", "rsi", "rdx", "r10", "r8", "r9")


@dataclass(frozen=True)
class MacOSSyscallArg:
    name: str
    register: str


@dataclass(frozen=True)
class MacOSSyscallReturn:
    type_name: str
    success: SuccessPredicate


@dataclass(frozen=True)
class MacOSSyscallRecord:
    name: str
    number: int
    arguments: tuple[MacOSSyscallArg, ...]
    returns: MacOSSyscallReturn | None = None


def _args(*names: str) -> tuple[MacOSSyscallArg, ...]:
    return tuple(
        MacOSSyscallArg(n, MACOS_SYSCALL_ARG_REGS[i])
        for i, n in enumerate(names)
    )


def _bsd(number: int) -> int:
    return MACOS_SYSCALL_CLASS | number


MACOS_SYSCALL_DATABASE: dict[str, MacOSSyscallRecord] = {
    "exit": MacOSSyscallRecord(
        "exit", _bsd(1),
        _args("status"),
        returns=None,
    ),
    "read": MacOSSyscallRecord(
        "read", _bsd(3),
        _args("fd", "buf", "count"),
        MacOSSyscallReturn("ssize_t", SuccessPredicate.SIGNED_NEGATIVE),
    ),
    "write": MacOSSyscallRecord(
        "write", _bsd(4),
        _args("fd", "buf", "count"),
        MacOSSyscallReturn("ssize_t", SuccessPredicate.SIGNED_NEGATIVE),
    ),
    "open": MacOSSyscallRecord(
        "open", _bsd(5),
        _args("filename", "flags", "mode"),
        MacOSSyscallReturn("int", SuccessPredicate.SIGNED_NEGATIVE),
    ),
    "close": MacOSSyscallRecord(
        "close", _bsd(6),
        _args("fd"),
        MacOSSyscallReturn("int", SuccessPredicate.ZERO),
    ),
    "accept": MacOSSyscallRecord(
        "accept", _bsd(30),
        _args("sockfd", "addr", "addrlen"),
        MacOSSyscallReturn("int", SuccessPredicate.SIGNED_NEGATIVE),
    ),
    "mprotect": MacOSSyscallRecord(
        "mprotect", _bsd(74),
        _args("addr", "len", "prot"),
        MacOSSyscallReturn("int", SuccessPredicate.ZERO),
    ),
    "dup2": MacOSSyscallRecord(
        "dup2", _bsd(90),
        _args("oldfd", "newfd"),
        MacOSSyscallReturn("int", SuccessPredicate.SIGNED_NEGATIVE),
    ),
    "socket": MacOSSyscallRecord(
        "socket", _bsd(97),
        _args("domain", "type", "protocol"),
        MacOSSyscallReturn("int", SuccessPredicate.SIGNED_NEGATIVE),
    ),
    "connect": MacOSSyscallRecord(
        "connect", _bsd(98),
        _args("sockfd", "addr", "addrlen"),
        MacOSSyscallReturn("int", SuccessPredicate.ZERO),
    ),
    "bind": MacOSSyscallRecord(
        "bind", _bsd(104),
        _args("sockfd", "addr", "addrlen"),
        MacOSSyscallReturn("int", SuccessPredicate.ZERO),
    ),
    "listen": MacOSSyscallRecord(
        "listen", _bsd(106),
        _args("sockfd", "backlog"),
        MacOSSyscallReturn("int", SuccessPredicate.ZERO),
    ),
    "execve": MacOSSyscallRecord(
        "execve", _bsd(59),
        _args("filename", "argv", "envp"),
        MacOSSyscallReturn("int", SuccessPredicate.SIGNED_NEGATIVE),
    ),
    "mmap": MacOSSyscallRecord(
        "mmap", _bsd(197),
        _args("addr", "length", "prot", "flags", "fd", "offset"),
        MacOSSyscallReturn("void*", SuccessPredicate.SIGNED_NEGATIVE),
    ),
}
