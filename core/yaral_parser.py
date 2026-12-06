from __future__ import annotations

import hashlib
import re
from pathlib import Path

from core.models import ParsedRule

_RULE_HEADER_RE = re.compile(r"(?m)^\s*rule\s+([A-Za-z0-9_]+)\s*\{")
_SECTION_RE = re.compile(r"(?m)^\s*(meta|events|match|outcome|condition|options)\s*:")
_META_LINE_RE = re.compile(r'^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$')
_EVENT_TYPE_EQ_RE = re.compile(
    r'\$[A-Za-z0-9_]+\.metadata\.event_type\s*=\s*"([^"]+)"'
)
_EVENT_TYPE_IN_RE = re.compile(
    r'\$[A-Za-z0-9_]+\.metadata\.event_type\s+in\s*\{([^}]+)\}',
    re.IGNORECASE,
)
_QUOTED_STR_RE = re.compile(r'"([^"]+)"')
_UDM_FIELD_RE = re.compile(r'\$[A-Za-z0-9_]+\.([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)')
_MITRE_ID_RE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b', re.IGNORECASE)
_STRING_OR_COMMENT_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|/\*[\s\S]*?\*/|//[^\r\n]*'
)


def strip_comments(text: str) -> str:
    """Remove // and /* */ comments while preserving string literals."""
    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.startswith('"'):
            return token
        return " "

    return _STRING_OR_COMMENT_RE.sub(_replace, text)


def normalize_and_hash_rule(rule_text: str) -> str:
    """Return a SHA-256 hex digest of normalized rule text ignoring comments and whitespace."""
    cleaned = strip_comments(rule_text)
    normalized = re.sub(r"\s+", " ", cleaned).strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _split_sections(body: str) -> dict[str, str]:
    matches = list(_SECTION_RE.finditer(body))
    sections: dict[str, str] = {}
    for idx, match in enumerate(matches):
        name = match.group(1).lower()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
        sections[name] = body[start:end]
    return sections


def _parse_meta_section(meta_text: str) -> dict[str, str]:
    metadata: dict[str, str] = {}
    for raw_line in strip_comments(meta_text).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _META_LINE_RE.match(line)
        if not match:
            continue
        key, raw_val = match.group(1), match.group(2).strip()
        if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
            raw_val = raw_val[1:-1]
        metadata[key] = raw_val
    return metadata


def parse_yaral_text(rule_text: str, file_path: str = "<memory>") -> ParsedRule:
    """Parse raw YARA-L 2.0 rule text into a ParsedRule model."""
    header_match = _RULE_HEADER_RE.search(rule_text)
    if not header_match:
        raise ValueError(f"Could not locate 'rule <name> {{' header in {file_path}")

    rule_name = header_match.group(1)
    brace_start = rule_text.find("{", header_match.start())
    brace_end = rule_text.rfind("}")
    body = rule_text[brace_start + 1 : brace_end] if brace_end > brace_start else rule_text[brace_start + 1 :]

    sections = _split_sections(body)
    metadata = _parse_meta_section(sections.get("meta", ""))

    logic_sections_text = "\n".join(
        sections.get(sec, "") for sec in ("events", "match", "outcome", "condition", "options")
    )
    cleaned_logic = strip_comments(logic_sections_text)

    event_types: set[str] = set(_EVENT_TYPE_EQ_RE.findall(cleaned_logic))
    for block in _EVENT_TYPE_IN_RE.findall(cleaned_logic):
        event_types.update(_QUOTED_STR_RE.findall(block))

    udm_fields = sorted(set(_UDM_FIELD_RE.findall(cleaned_logic)))
    mitre_raw = metadata.get("mitre_attack", "")
    mitre_attack = sorted({m.upper() for m in _MITRE_ID_RE.findall(mitre_raw)})

    return ParsedRule(
        rule_name=rule_name,
        file_path=str(file_path),
        metadata=metadata,
        event_types=sorted(event_types),
        udm_fields=udm_fields,
        mitre_attack=mitre_attack,
        content_hash=normalize_and_hash_rule(rule_text),
        raw_text=rule_text,
    )


def parse_yaral_file(path: str | Path) -> ParsedRule:
    """Read and parse a single .yaral file from disk."""
    file_path = Path(path)
    return parse_yaral_text(file_path.read_text(encoding="utf-8"), file_path=str(file_path))


def parse_rules_directory(rules_dir: str | Path) -> list[ParsedRule]:
    """Parse all .yaral files in a directory sorted by filename."""
    directory = Path(rules_dir)
    if not directory.exists():
        raise FileNotFoundError(f"Rules directory not found: {directory}")
    return [parse_yaral_file(p) for p in sorted(directory.glob("*.yaral"))]
