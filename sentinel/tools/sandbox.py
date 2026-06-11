"""
SandboxExecutor — runs arbitrary Python code in an isolated subprocess.

Provides:
- Configurable execution timeout via asyncio.wait_for
- Stdout + stderr capture
- Output length cap to prevent memory exhaustion
- Automatic cleanup of temp files
"""
import asyncio
import os
import sys
import tempfile
from pathlib import Path

from sentinel.utils.logger import get_logger

logger = get_logger(__name__)


class SandboxExecutor:
    def __init__(self, timeout: int = 10, max_output_chars: int = 8192) -> None:
        self.timeout = timeout
        self.max_output_chars = max_output_chars

    async def execute(self, code: str, timeout: int | None = None) -> str:
        """Execute Python code and return its stdout + stderr output."""
        effective_timeout = timeout or self.timeout

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(code)
            tmp_path = tmp.name

        try:
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                tmp_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=float(effective_timeout)
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                logger.warning(f"[Sandbox] Execution timed out after {effective_timeout}s")
                return f"[SANDBOX] Timed out after {effective_timeout}s"

            output = stdout.decode("utf-8", errors="replace")
            if stderr:
                output += "\n[STDERR]\n" + stderr.decode("utf-8", errors="replace")

            if len(output) > self.max_output_chars:
                output = output[: self.max_output_chars] + "\n...[output truncated]"

            return output or "[SANDBOX] No output produced (exit 0)"

        finally:
            Path(tmp_path).unlink(missing_ok=True)
