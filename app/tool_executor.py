"""
Tool Executor — sandboxed subprocess runner.
Every tool runs through this layer, never directly.
Enforces: scope check, rate limiting, timeout, output capture.
"""
import asyncio
import hashlib
import shutil
import time
from datetime import datetime, timezone
from dataclasses import dataclass, field

from app.scope_engine import check_scope, ScopeViolation
from app.config import settings, BASE_DIR

TOOLS_BIN = BASE_DIR / "tools" / "bin"


@dataclass
class ExecutionResult:
    tool: str
    target: str
    arguments: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    output_hash: str
    timestamp: str
    scope_checked: bool = True


class RateLimiter:
    def __init__(self, max_per_second: int = 50):
        self._max = max_per_second
        self._timestamps: list[float] = []

    def acquire(self) -> bool:
        now = time.monotonic()
        self._timestamps = [t for t in self._timestamps if now - t < 1.0]
        if len(self._timestamps) >= self._max:
            return False
        self._timestamps.append(now)
        return True


_rate_limiter = RateLimiter(settings.max_requests_per_second)
_kill_switch_active = False


def activate_kill_switch():
    global _kill_switch_active
    _kill_switch_active = True


def deactivate_kill_switch():
    global _kill_switch_active
    _kill_switch_active = False


def is_killed() -> bool:
    return _kill_switch_active


def _find_tool(tool_name: str) -> str | None:
    local = TOOLS_BIN / (tool_name + ".exe")
    if local.exists():
        return str(local)
    local_sh = TOOLS_BIN / tool_name
    if local_sh.exists():
        return str(local_sh)
    return shutil.which(tool_name)


def _sanitize_arguments(args: list[str]) -> list[str]:
    """Strip dangerous shell metacharacters from arguments."""
    dangerous = [";", "&", "|", "`", "$", "(", ")", "{", "}", "<", ">", "\\"]
    sanitized = []
    for arg in args:
        clean = arg
        for ch in dangerous:
            clean = clean.replace(ch, "")
        sanitized.append(clean.strip())
    return sanitized


async def execute_tool(
    tool: str,
    target: str,
    arguments: list[str],
    allowlist: dict,
    allowed_tools: list[str],
    timeout: int = 300,
    port: int | None = None,
) -> ExecutionResult:
    """
    Execute a security tool with full safety checks.
    """
    now = datetime.now(timezone.utc).isoformat()

    if _kill_switch_active:
        return ExecutionResult(
            tool=tool, target=target, arguments=arguments,
            exit_code=-1, stdout="", stderr="KILL SWITCH ACTIVE — all execution halted",
            duration_seconds=0, output_hash="", timestamp=now,
        )

    if not _rate_limiter.acquire():
        return ExecutionResult(
            tool=tool, target=target, arguments=arguments,
            exit_code=-2, stdout="", stderr="RATE LIMIT — too many requests per second",
            duration_seconds=0, output_hash="", timestamp=now,
        )

    try:
        check_scope(allowlist, target, tool, allowed_tools, port=port)
    except ScopeViolation as e:
        return ExecutionResult(
            tool=tool, target=target, arguments=arguments,
            exit_code=-3, stdout="", stderr=f"SCOPE VIOLATION: {e.reason}",
            duration_seconds=0, output_hash="", timestamp=now,
        )

    tool_path = _find_tool(tool)
    if not tool_path:
        return ExecutionResult(
            tool=tool, target=target, arguments=arguments,
            exit_code=-4, stdout="",
            stderr=f"Tool '{tool}' not found in PATH. Install it first.",
            duration_seconds=0, output_hash="", timestamp=now,
        )

    safe_args = _sanitize_arguments(arguments)
    cmd = [tool_path] + safe_args + [target]

    start = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )
        exit_code = proc.returncode or 0
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        return ExecutionResult(
            tool=tool, target=target, arguments=safe_args,
            exit_code=-5, stdout="",
            stderr=f"TIMEOUT after {timeout}s — process killed",
            duration_seconds=timeout, output_hash="", timestamp=now,
        )
    except Exception as e:
        return ExecutionResult(
            tool=tool, target=target, arguments=safe_args,
            exit_code=-99, stdout="",
            stderr=f"Execution error: {type(e).__name__}: {e}",
            duration_seconds=time.monotonic() - start, output_hash="", timestamp=now,
        )

    duration = time.monotonic() - start
    stdout_str = stdout_bytes.decode("utf-8", errors="replace")
    stderr_str = stderr_bytes.decode("utf-8", errors="replace")
    output_hash = hashlib.sha256(stdout_bytes).hexdigest()

    return ExecutionResult(
        tool=tool, target=target, arguments=safe_args,
        exit_code=exit_code, stdout=stdout_str, stderr=stderr_str,
        duration_seconds=round(duration, 2), output_hash=output_hash,
        timestamp=now,
    )


async def check_tools_available() -> dict[str, bool]:
    """Check which allowed tools are installed."""
    return {tool: _find_tool(tool) is not None for tool in settings.allowed_tools}
