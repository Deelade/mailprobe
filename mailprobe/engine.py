"""File loading and message analysis."""

from __future__ import annotations

from pathlib import Path

from .models import AnalysisResult, MailProbeError, ParsedEmail
from .parser import parse_email
from .rules import evaluate


def analyze_parsed(parsed: ParsedEmail, name: str) -> AnalysisResult:
    """Evaluate every rule against a parsed message."""
    return AnalysisResult(file=name, parsed=parsed, findings=evaluate(parsed))


def analyze_bytes(raw: bytes, name: str = "<memory>") -> AnalysisResult:
    """Parse and analyze one raw message held in memory."""
    return analyze_parsed(parse_email(raw), name)


def analyze_file(path: str | Path) -> AnalysisResult:
    """Read, parse and analyze one .eml file."""
    source = Path(path)
    if not source.exists():
        raise MailProbeError(f"no such file or directory: {path}")
    if source.is_dir():
        raise MailProbeError(f"not a file: {path}")
    try:
        raw = source.read_bytes()
    except OSError as exc:
        raise MailProbeError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        parsed = parse_email(raw)
    except MailProbeError as exc:
        raise MailProbeError(f"{path}: {exc}") from exc
    return analyze_parsed(parsed, str(path))
