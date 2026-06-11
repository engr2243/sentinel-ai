"""Integration tests for SandboxExecutor — runs real subprocess calls."""
import pytest

from sentinel.tools.sandbox import SandboxExecutor


@pytest.mark.asyncio
async def test_execute_prints_output():
    ex = SandboxExecutor(timeout=5)
    result = await ex.execute('print("sentinel-ai")')
    assert "sentinel-ai" in result


@pytest.mark.asyncio
async def test_execute_captures_stderr():
    ex = SandboxExecutor(timeout=5)
    result = await ex.execute("import sys; sys.stderr.write('err-output')")
    assert "err-output" in result


@pytest.mark.asyncio
async def test_execute_timeout():
    ex = SandboxExecutor(timeout=2)
    result = await ex.execute("import time; time.sleep(60)")
    assert "timed out" in result.lower() or "Timed out" in result


@pytest.mark.asyncio
async def test_execute_exception_captured():
    ex = SandboxExecutor(timeout=5)
    result = await ex.execute("raise ValueError('test-exception-12345')")
    assert "test-exception-12345" in result or "ValueError" in result


@pytest.mark.asyncio
async def test_execute_arithmetic():
    ex = SandboxExecutor(timeout=5)
    result = await ex.execute("print(6 * 7)")
    assert "42" in result


@pytest.mark.asyncio
async def test_output_truncation():
    ex = SandboxExecutor(timeout=5, max_output_chars=50)
    result = await ex.execute("print('x' * 10000)")
    assert len(result) <= 100  # truncated + truncation message
    assert "truncated" in result.lower()
