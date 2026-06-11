"""
IngestionAgent — reads and indexes the target codebase.

Walks the repository concurrently, skipping binaries and large files,
detects each file's language, and returns a CodebaseContext ready for analysis.
"""
import asyncio
import os
from pathlib import Path
from typing import Any

import aiofiles
import anthropic

from sentinel.agents.base import BaseAgent
from sentinel.models.schemas import CodebaseContext
from sentinel.utils.logger import get_logger

logger = get_logger(__name__)

SKIP_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__",
    ".mypy_cache", "dist", "build", ".tox", ".eggs",
}
SKIP_EXTENSIONS = {
    ".pyc", ".pyo", ".pyd", ".so", ".dll", ".exe", ".bin",
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot",
    ".zip", ".tar", ".gz", ".bz2",
    ".lock",
}
DEPENDENCY_FILES = {
    "requirements.txt", "requirements-dev.txt", "pyproject.toml",
    "package.json", "go.mod", "Gemfile", "Cargo.toml", "pom.xml",
}
MAX_FILE_BYTES = 100_000  # 100 KB


class IngestionAgent(BaseAgent):
    def __init__(self, client: anthropic.AsyncAnthropic, model: str) -> None:
        super().__init__(client, model)

    async def run(self, repo_path: str) -> CodebaseContext:
        logger.info(f"[Ingestion] Scanning: {repo_path}")
        root = Path(repo_path).resolve()

        file_paths = self._collect_paths(root)
        results = await asyncio.gather(
            *[self._read_file(p, root) for p in file_paths],
            return_exceptions=True,
        )

        source_files: list[dict[str, Any]] = []
        dep_files: list[dict[str, str]] = []
        lang_counts: dict[str, int] = {}

        for result in results:
            if isinstance(result, Exception) or result is None:
                continue
            entry: dict[str, Any] = result
            if entry["name"] in DEPENDENCY_FILES:
                dep_files.append({"path": entry["path"], "content": entry["content"]})
            else:
                source_files.append(entry)
                lang = entry.get("language", "unknown")
                lang_counts[lang] = lang_counts.get(lang, 0) + 1

        logger.info(
            f"[Ingestion] {len(source_files)} source files, "
            f"{len(dep_files)} dependency files, "
            f"languages: {lang_counts}"
        )
        return CodebaseContext(
            root_path=str(root),
            total_files=len(source_files),
            language_breakdown=lang_counts,
            files=source_files,
            dependency_files=dep_files,
        )

    def _collect_paths(self, root: Path) -> list[Path]:
        paths: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fname in filenames:
                p = Path(dirpath) / fname
                if p.suffix.lower() not in SKIP_EXTENSIONS:
                    paths.append(p)
        return paths

    async def _read_file(self, path: Path, root: Path) -> dict[str, Any] | None:
        try:
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                return None
            async with aiofiles.open(path, encoding="utf-8", errors="ignore") as fh:
                content = await fh.read()
            rel = str(path.relative_to(root))
            return {
                "path": rel,
                "name": path.name,
                "content": content,
                "language": _detect_language(path.suffix),
                "lines": content.count("\n") + 1,
                "size_bytes": size,
            }
        except Exception as exc:
            logger.debug(f"[Ingestion] Skip {path}: {exc}")
            return None


def _detect_language(suffix: str) -> str:
    return {
        ".py": "python", ".js": "javascript", ".ts": "typescript",
        ".jsx": "javascript", ".tsx": "typescript", ".go": "go",
        ".rs": "rust", ".java": "java", ".rb": "ruby", ".php": "php",
        ".c": "c", ".cpp": "cpp", ".cs": "csharp", ".sh": "bash",
        ".yaml": "yaml", ".yml": "yaml", ".json": "json",
        ".sql": "sql", ".html": "html", ".xml": "xml",
    }.get(suffix.lower(), "unknown")
