"""Core deterministic canonicalization, SHA-256 locking, and drift verification for prompts."""
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


_MUSTACHE_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_.-]*)\s*\}\}")
_SINGLE_BRACE_VAR_RE = re.compile(r"(?<!\{)\{([a-zA-Z_][a-zA-Z0-9_]*)\}(?!\})")


class LockError(ValueError):
    """Raised when lockfile structure or artifact input is invalid."""


@dataclass(frozen=True)
class PromptArtifact:
    """Versioned prompt template, system instruction, or few-shot fixture."""

    path: str
    content: str
    role: str = "template"
    version: str = "0.1.0"


@dataclass(frozen=True)
class LockEntry:
    """Deterministic lockfile record for a single prompt artifact."""

    path: str
    role: str
    version: str
    sha256: str
    byte_length: int
    variables: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "role": self.role,
            "version": self.version,
            "sha256": self.sha256,
            "byte_length": self.byte_length,
            "variables": list(self.variables),
        }


@dataclass(frozen=True)
class DriftFinding:
    """Mismatch detected between lockfile expectations and current artifacts."""

    code: str
    path: str
    message: str


@dataclass
class LockVerifyReport:
    """Result of verifying current artifacts against a prompt lockfile."""

    valid: bool
    checked_count: int
    root_hash_expected: str
    root_hash_actual: str
    findings: List[DriftFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_count": self.checked_count,
            "root_hash_expected": self.root_hash_expected,
            "root_hash_actual": self.root_hash_actual,
            "findings": [{"code": f.code, "path": f.path, "message": f.message} for f in self.findings],
        }


def extract_template_variables(text: str) -> Tuple[str, ...]:
    """Extract sorted unique placeholder names from {{var}} and {var} templates."""
    found = set(_MUSTACHE_VAR_RE.findall(text))
    found.update(_SINGLE_BRACE_VAR_RE.findall(text))
    return tuple(sorted(found))


def _normalize_posix_path(path: str) -> str:
    return PurePosixPath(path.replace("\\", "/")).as_posix().lstrip("./")


def _canonicalize_content(path: str, content: str, role: str) -> bytes:
    norm_text = content.replace("\r\n", "\n").replace("\r", "\n")
    is_json = path.lower().endswith(".json") or role == "few_shot"
    if is_json:
        try:
            parsed = json.loads(norm_text)
            canonical_json = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            return canonical_json.encode("utf-8")
        except json.JSONDecodeError:
            pass
    # Strip trailing horizontal whitespace per line for cross-editor stability
    lines = [line.rstrip(" \t") for line in norm_text.split("\n")]
    return "\n".join(lines).rstrip("\n").encode("utf-8")


def _compute_root_hash(entries: Sequence[LockEntry]) -> str:
    h = hashlib.sha256()
    for entry in sorted(entries, key=lambda e: e.path):
        record = f"{entry.path}|{entry.role}|{entry.version}|{entry.sha256}|{','.join(entry.variables)}\n"
        h.update(record.encode("utf-8"))
    return h.hexdigest()


class PromptSupplyChainLock:
    """Builds and verifies deterministic SHA-256 supply-chain lockfiles for prompts."""

    SCHEMA_VERSION = "1.0"

    def scan_directory(self, root_dir: str, extensions: Tuple[str, ...] = (".txt", ".md", ".prompt", ".json")) -> List[PromptArtifact]:
        """Deterministically load prompt artifacts from a directory tree."""
        if not os.path.isdir(root_dir):
            raise LockError(f"Directory does not exist: {root_dir}")
        artifacts: List[PromptArtifact] = []
        for cur_root, _, names in sorted(os.walk(root_dir)):
            for name in sorted(names):
                if not name.lower().endswith(extensions):
                    continue
                if name.endswith(".lock.json"):
                    continue
                full_path = os.path.join(cur_root, name)
                rel_path = _normalize_posix_path(os.path.relpath(full_path, root_dir))
                role = "few_shot" if name.lower().endswith(".json") else ("system" if "system" in rel_path.lower() else "template")
                with open(full_path, "r", encoding="utf-8") as fh:
                    artifacts.append(PromptArtifact(path=rel_path, content=fh.read(), role=role))
        return artifacts

    def build_entry(self, artifact: PromptArtifact) -> LockEntry:
        norm_path = _normalize_posix_path(artifact.path)
        if not norm_path:
            raise LockError("Artifact path must be non-empty")
        canonical_bytes = _canonicalize_content(norm_path, artifact.content, artifact.role)
        digest = hashlib.sha256(canonical_bytes).hexdigest()
        vars_sig = () if norm_path.lower().endswith(".json") else extract_template_variables(artifact.content)
        return LockEntry(
            path=norm_path,
            role=artifact.role,
            version=artifact.version,
            sha256=digest,
            byte_length=len(canonical_bytes),
            variables=vars_sig,
        )

    def generate_lock(self, artifacts: Iterable[PromptArtifact]) -> Dict[str, Any]:
        """Generate a deterministic JSON-serializable lockfile dictionary."""
        entries_map: Dict[str, LockEntry] = {}
        for art in artifacts:
            entry = self.build_entry(art)
            if entry.path in entries_map:
                raise LockError(f"Duplicate artifact path: {entry.path}")
            entries_map[entry.path] = entry
        ordered = [entries_map[k] for k in sorted(entries_map)]
        root_hash = _compute_root_hash(ordered)
        return {
            "schema_version": self.SCHEMA_VERSION,
            "algorithm": "sha256",
            "root_hash": root_hash,
            "entries": [e.to_dict() for e in ordered],
        }

    def verify_lock(self, lockfile: Dict[str, Any], artifacts: Iterable[PromptArtifact]) -> LockVerifyReport:
        """Compare current artifacts against an expected lockfile dictionary."""
        if not isinstance(lockfile, dict) or not isinstance(lockfile.get("entries"), list):
            raise LockError("Lockfile must be a dict with an 'entries' list")

        expected_map: Dict[str, LockEntry] = {}
        for raw in lockfile["entries"]:
            entry = LockEntry(
                path=_normalize_posix_path(str(raw["path"])),
                role=str(raw.get("role", "template")),
                version=str(raw.get("version", "0.1.0")),
                sha256=str(raw["sha256"]),
                byte_length=int(raw.get("byte_length", 0)),
                variables=tuple(raw.get("variables", [])),
            )
            expected_map[entry.path] = entry

        actual_map: Dict[str, LockEntry] = {}
        for art in artifacts:
            entry = self.build_entry(art)
            actual_map[entry.path] = entry

        findings: List[DriftFinding] = []
        for path, exp in sorted(expected_map.items()):
            act = actual_map.get(path)
            if act is None:
                findings.append(DriftFinding("MISSING_ARTIFACT", path, f"Locked artifact {path!r} is missing"))
                continue
            if act.variables != exp.variables:
                findings.append(
                    DriftFinding(
                        "VARIABLE_DRIFT",
                        path,
                        f"Template variables changed from {list(exp.variables)} to {list(act.variables)}",
                    )
                )
            if act.sha256 != exp.sha256:
                findings.append(
                    DriftFinding(
                        "MODIFIED_HASH",
                        path,
                        f"SHA-256 mismatch: expected {exp.sha256[:12]}..., got {act.sha256[:12]}...",
                    )
                )
            if act.version != exp.version:
                findings.append(
                    DriftFinding(
                        "VERSION_MISMATCH",
                        path,
                        f"Version changed from {exp.version!r} to {act.version!r}",
                    )
                )

        for path in sorted(set(actual_map) - set(expected_map)):
            findings.append(DriftFinding("UNTRACKED_ARTIFACT", path, f"Untracked prompt artifact {path!r} found"))

        expected_root = str(lockfile.get("root_hash", ""))
        recomputed_expected_root = _compute_root_hash(list(expected_map.values()))
        actual_root = _compute_root_hash(list(actual_map.values()))
        if expected_root != recomputed_expected_root:
            findings.append(
                DriftFinding(
                    "LOCKFILE_TAMPERED",
                    "",
                    "Lockfile root_hash does not match its own entries",
                )
            )
        elif actual_root != expected_root and not findings:
            findings.append(DriftFinding("MERKLE_MISMATCH", "", "Aggregate root hash mismatch"))

        return LockVerifyReport(
            valid=len(findings) == 0,
            checked_count=len(actual_map),
            root_hash_expected=expected_root,
            root_hash_actual=actual_root,
            findings=findings,
        )
