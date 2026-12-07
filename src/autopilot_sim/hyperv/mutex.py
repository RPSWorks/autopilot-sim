"""Hyper-V execution mutex, server side.

The authoritative cross-process lock is the Windows named mutex
`Global\\AutopilotSim-HyperV`, taken by scripts/Invoke-SimBuild.ps1 (so a run
Antigravity starts from a terminal and a run started via MCP can never overlap).

This module adds:
  * an asyncio.Lock so two sim_run_build calls in this server do not race, and
  * the hyperv_lock lease row so tools can report who holds the VM slot.
A lease left behind by a dead server process is cleared on startup.
"""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.wintypes
import os
import sys
from contextlib import asynccontextmanager
from typing import AsyncIterator

from ..telemetry.db import Telemetry, utcnow

MUTEX_NAME = r"Global\AutopilotSim-HyperV"


class HyperVBusy(RuntimeError):
    pass


def _kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    from ctypes import wintypes as wt

    k32.OpenProcess.restype = wt.HANDLE
    k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.OpenMutexW.restype = wt.HANDLE
    k32.OpenMutexW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
    k32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    k32.WaitForSingleObject.restype = wt.DWORD
    k32.ReleaseMutex.argtypes = [wt.HANDLE]
    k32.CloseHandle.argtypes = [wt.HANDLE]
    return k32


def _pid_alive(pid: int) -> bool:
    # Do not use os.kill(pid, 0) on Windows: signal 0 is CTRL_C_EVENT there.
    if sys.platform != "win32":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    k32 = _kernel32()
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        code = ctypes.wintypes.DWORD()
        ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
        return bool(ok) and code.value == STILL_ACTIVE
    finally:
        k32.CloseHandle(h)


def named_mutex_held() -> bool | None:
    """True if another process holds the PowerShell-side mutex right now (best effort, Windows only)."""
    if sys.platform != "win32":
        return None
    SYNCHRONIZE, MUTEX_MODIFY_STATE = 0x00100000, 0x0001  # modify-state is needed for ReleaseMutex
    k32 = _kernel32()
    h = k32.OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, False, MUTEX_NAME)
    if not h:
        return False  # mutex does not exist -> nobody holds it
    try:
        WAIT_OBJECT_0, WAIT_ABANDONED = 0x0, 0x80
        r = k32.WaitForSingleObject(h, 0)
        if r in (WAIT_OBJECT_0, WAIT_ABANDONED):
            k32.ReleaseMutex(h)
            return False
        return True
    finally:
        k32.CloseHandle(h)


class HyperVLease:
    def __init__(self, tel: Telemetry):
        self._tel = tel
        self._lock = asyncio.Lock()
        self._clear_stale()

    def _clear_stale(self) -> None:
        row = self._tel.query("SELECT pid FROM hyperv_lock WHERE id = 1")[0]
        if row["pid"] and (row["pid"] == os.getpid() or not _pid_alive(row["pid"])):
            self._release_row()

    def _release_row(self) -> None:
        self._tel.execute("UPDATE hyperv_lock SET holder=NULL, run_id=NULL, pid=NULL, acquired_at=NULL WHERE id=1")

    def status(self) -> dict:
        row = self._tel.query("SELECT holder, run_id, pid, acquired_at FROM hyperv_lock WHERE id = 1")[0]
        return {**row, "server_locked": self._lock.locked(), "named_mutex_held": named_mutex_held()}

    @asynccontextmanager
    async def hold(self, run_id: str) -> AsyncIterator[None]:
        if self._lock.locked():
            raise HyperVBusy(f"Hyper-V slot busy: {self.status()}")
        if named_mutex_held():
            raise HyperVBusy("Hyper-V slot busy: a terminal run holds Global\\AutopilotSim-HyperV")
        async with self._lock:
            self._tel.execute(
                "UPDATE hyperv_lock SET holder='mcp-server', run_id=?, pid=?, acquired_at=? WHERE id=1",
                (run_id, os.getpid(), utcnow()),
            )
            try:
                yield
            finally:
                self._release_row()
