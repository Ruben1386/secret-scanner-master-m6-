#!/usr/bin/env python3
"""
Secret Scanner — detección de secretos en código fuente.

Detección híbrida en tres capas:
  1. Patterns: regex de formatos conocidos (AWS, GitHub, Stripe, OpenAI, etc.)
  2. Keyword+value: asignaciones tipo password="...", api_key="..."
  3. Entropy: strings random-like con entropía Shannon > umbral

Gestión de falsos positivos:
  A. Inline: comentario '# noqa: secrets' o '# pragma: allowlist'
  B. Persistente: .secrets-allowlist.json indexado por SHA256(file+line+secret)

Uso:
    python secret_scanner.py scan [path...]            # escanea ficheros/dirs
    python secret_scanner.py scan --staged             # solo ficheros staged
    python secret_scanner.py allowlist add <file>:<line> [--reason "..."]
    python secret_scanner.py allowlist list
    python secret_scanner.py allowlist remove <id>

Exit codes:
    0 = sin secretos
    1 = secretos detectados (no en allowlist)
    2 = error de uso
"""
import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from dataclasses import dataclass, asdict, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

ROOT = Path.cwd()
ALLOWLIST_PATH = Path(".secrets-allowlist.json")

INLINE_IGNORE_MARKERS = (
    "# noqa: secrets",
    "# pragma: allowlist",
    "# secret-scanner: ignore",
    "# IGNORE",
)

DEFAULT_EXCLUDE_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv", "env",
    ".idea", ".vscode", "dist", "build", ".mypy_cache", ".pytest_cache",
}
DEFAULT_EXCLUDE_FILES = {
    ".secrets-allowlist.json",
}
DEFAULT_EXCLUDE_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico",
    ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".avi", ".mov", ".wav",
    ".pyc", ".pyo", ".class", ".o", ".so", ".dll", ".exe",
}
MAX_FILE_SIZE = 5 * 1024 * 1024


PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key", re.compile(r"(?i)aws(.{0,20})?(secret|access).{0,5}key.{0,5}['\"]([A-Za-z0-9/+=]{40})['\"]")),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("GitHub OAuth Token", re.compile(r"\bgho_[A-Za-z0-9]{36}\b")),
    ("GitHub App Token", re.compile(r"\b(ghu|ghs)_[A-Za-z0-9]{36}\b")),
    ("GitHub Fine-grained Token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Stripe Test Secret Key", re.compile(r"\bsk_test_[0-9a-zA-Z]{24,}\b")),
    ("OpenAI API Key", re.compile(r"\bsk-(proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-api03-[A-Za-z0-9_\-]{20,}\b")),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_=\-]{8,}\.eyJ[A-Za-z0-9_=\-]{8,}\.[A-Za-z0-9_\-+/=]{8,}\b")),
    ("Private Key (RSA/OpenSSH/EC/DSA)", re.compile(r"-----BEGIN (RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY( BLOCK)?-----")),
    ("Generic Password Assignment", re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"\s]{6,})['\"]")),
    ("Generic API Key Assignment", re.compile(r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]")),
    ("Generic Secret Assignment", re.compile(r"(?i)(secret|client_secret)\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]")),
    ("Generic Token Assignment", re.compile(r"(?i)(token|auth_token|access_token|bearer)\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]")),
    ("Database Connection String", re.compile(r"(?i)(mongodb|postgres(ql)?|mysql|redis)://[^:]+:([^@\s]+)@")),
]

ENTROPY_TOKEN_RE = re.compile(r"['\"]([A-Za-z0-9+/=_\-]{20,})['\"]")
ENTROPY_THRESHOLD = 4.5


@dataclass
class Finding:
    file: str
    line: int
    column: int
    rule: str
    secret: str
    severity: str = "high"

    def fingerprint(self) -> str:
        h = hashlib.sha256()
        h.update(f"{self.file}|{self.line}|{self.secret}".encode())
        return h.hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint()
        return d


@dataclass
class AllowlistEntry:
    fingerprint: str
    file: str
    line: int
    secret_preview: str
    rule: str
    reason: str = ""
    added_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) / len(s) for ch in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


def looks_like_placeholder(value: str) -> bool:
    lo = value.lower()
    placeholders = {
        "your_", "yourkey", "example", "placeholder", "changeme", "todo",
        "xxxx", "***", "...", "<your", "fake", "dummy", "test_only",
    }
    return any(p in lo for p in placeholders)


def load_allowlist() -> list[AllowlistEntry]:
    if not ALLOWLIST_PATH.exists():
        return []
    with open(ALLOWLIST_PATH, encoding="utf-8") as f:
        data = json.load(f)
    return [AllowlistEntry(**e) for e in data.get("allowlist", [])]


def save_allowlist(entries: list[AllowlistEntry]) -> None:
    with open(ALLOWLIST_PATH, "w", encoding="utf-8") as f:
        json.dump(
            {
                "version": 1,
                "description": "Falsos positivos validados manualmente. Cada entrada se identifica por SHA256(file|line|secret).",
                "allowlist": [asdict(e) for e in entries],
            },
            f,
            ensure_ascii=False,
            indent=2,
        )


def is_inline_ignored(line_text: str) -> bool:
    return any(marker in line_text for marker in INLINE_IGNORE_MARKERS)


def is_excluded_file(path: Path) -> bool:
    return path.name in DEFAULT_EXCLUDE_FILES


def iter_files(paths: Iterable[Path]) -> Iterable[Path]:
    for p in paths:
        if p.is_file():
            if is_excluded_file(p):
                continue
            yield p
            continue
        if not p.is_dir():
            continue
        for root, dirs, files in os.walk(p):
            dirs[:] = [d for d in dirs if d not in DEFAULT_EXCLUDE_DIRS]
            for f in files:
                fp = Path(root) / f
                if is_excluded_file(fp):
                    continue
                if fp.suffix.lower() in DEFAULT_EXCLUDE_EXT:
                    continue
                if fp.stat().st_size > MAX_FILE_SIZE:
                    continue
                yield fp


def staged_files() -> list[Path]:
    try:
        out = subprocess.check_output(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            text=True,
        )
    except subprocess.CalledProcessError:
        return []
    return [
        Path(line)
        for line in out.splitlines()
        if line.strip() and Path(line).exists() and not is_excluded_file(Path(line))
    ]


def scan_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, UnicodeDecodeError):
        return findings

    for lineno, line in enumerate(text.splitlines(), start=1):
        if is_inline_ignored(line):
            continue

        for rule_name, regex in PATTERNS:
            for m in regex.finditer(line):
                secret = m.group(0)
                if looks_like_placeholder(secret):
                    continue
                findings.append(Finding(
                    file=str(path),
                    line=lineno,
                    column=m.start() + 1,
                    rule=rule_name,
                    secret=secret,
                ))

        for m in ENTROPY_TOKEN_RE.finditer(line):
            value = m.group(1)
            if looks_like_placeholder(value):
                continue
            if shannon_entropy(value) >= ENTROPY_THRESHOLD:
                already = any(f.line == lineno and value in f.secret for f in findings)
                if not already:
                    findings.append(Finding(
                        file=str(path),
                        line=lineno,
                        column=m.start() + 1,
                        rule="High-Entropy String",
                        secret=value,
                        severity="medium",
                    ))

    return findings


def filter_allowlisted(findings: list[Finding], allowlist: list[AllowlistEntry]) -> tuple[list[Finding], list[Finding]]:
    fps = {e.fingerprint for e in allowlist}
    real = [f for f in findings if f.fingerprint() not in fps]
    suppressed = [f for f in findings if f.fingerprint() in fps]
    return real, suppressed


def fmt_secret(s: str, max_len: int = 40) -> str:
    if len(s) <= max_len:
        return s
    return s[:6] + "..." + s[-4:]


def print_findings(findings: list[Finding], suppressed_count: int = 0) -> None:
    if not findings:
        print(f"\033[32m[OK] No se han detectado secretos.\033[0m")
        if suppressed_count:
            print(f"     ({suppressed_count} hallazgos suprimidos por allowlist)")
        return
    print(f"\033[31m[FAIL] Se han detectado {len(findings)} posibles secretos:\033[0m\n")
    for i, f in enumerate(findings, 1):
        print(f"  [{i}] \033[33m{f.rule}\033[0m  ({f.severity})")
        print(f"      Fichero:    {f.file}:{f.line}:{f.column}")
        print(f"      Secreto:    {fmt_secret(f.secret)}")
        print(f"      Fingerprint: {f.fingerprint()}")
        print()
    if suppressed_count:
        print(f"  ({suppressed_count} hallazgos adicionales suprimidos por allowlist)")
    print("Para marcar como falso positivo:")
    print("  python secret_scanner.py allowlist add <fichero>:<linea> --reason \"...\"")


def cmd_scan(args: argparse.Namespace) -> int:
    if args.staged:
        files = staged_files()
        if not files:
            print("[INFO] No hay ficheros staged.")
            return 0
        paths = files
    else:
        if not args.paths:
            args.paths = ["."]
        paths = list(iter_files([Path(p) for p in args.paths]))

    all_findings: list[Finding] = []
    for fp in paths:
        all_findings.extend(scan_file(fp))

    allowlist = load_allowlist()
    real, suppressed = filter_allowlisted(all_findings, allowlist)

    if args.json:
        print(json.dumps({
            "scanned_files": len(paths),
            "findings": [f.to_dict() for f in real],
            "suppressed": [f.to_dict() for f in suppressed],
        }, ensure_ascii=False, indent=2))
        return 1 if real else 0

    print(f"Ficheros escaneados: {len(paths)}")
    print_findings(real, suppressed_count=len(suppressed))
    return 1 if real else 0


def cmd_allowlist_add(args: argparse.Namespace) -> int:
    if ":" not in args.location:
        print("ERROR: formato esperado <fichero>:<linea>", file=sys.stderr)
        return 2
    file_part, line_part = args.location.rsplit(":", 1)
    try:
        line_no = int(line_part)
    except ValueError:
        print("ERROR: número de línea inválido", file=sys.stderr)
        return 2

    file_path = Path(file_part)
    if not file_path.exists():
        print(f"ERROR: el fichero {file_path} no existe", file=sys.stderr)
        return 2

    findings = [f for f in scan_file(file_path) if f.line == line_no]
    if not findings:
        print(f"ERROR: no hay hallazgos en {file_path}:{line_no}", file=sys.stderr)
        return 2

    allowlist = load_allowlist()
    existing = {e.fingerprint for e in allowlist}
    added = 0
    for f in findings:
        if f.fingerprint() in existing:
            continue
        entry = AllowlistEntry(
            fingerprint=f.fingerprint(),
            file=f.file,
            line=f.line,
            secret_preview=fmt_secret(f.secret),
            rule=f.rule,
            reason=args.reason or "",
        )
        allowlist.append(entry)
        added += 1
        print(f"  + Marcado como falso positivo: {f.rule} en {f.file}:{f.line} (fp={f.fingerprint()})")
    save_allowlist(allowlist)
    print(f"\n[OK] {added} entrada(s) añadida(s) a {ALLOWLIST_PATH}")
    return 0


def cmd_allowlist_list(_args: argparse.Namespace) -> int:
    allowlist = load_allowlist()
    if not allowlist:
        print("Allowlist vacía.")
        return 0
    print(f"Allowlist ({len(allowlist)} entradas):\n")
    for e in allowlist:
        print(f"  fp={e.fingerprint}  {e.file}:{e.line}")
        print(f"     regla: {e.rule}")
        print(f"     valor: {e.secret_preview}")
        print(f"     razón: {e.reason or '(sin razón)'}")
        print(f"     añadido: {e.added_at}")
        print()
    return 0


def cmd_allowlist_remove(args: argparse.Namespace) -> int:
    allowlist = load_allowlist()
    before = len(allowlist)
    allowlist = [e for e in allowlist if e.fingerprint != args.fingerprint]
    if len(allowlist) == before:
        print(f"ERROR: no existe entrada con fingerprint {args.fingerprint}", file=sys.stderr)
        return 2
    save_allowlist(allowlist)
    print(f"[OK] Eliminada entrada {args.fingerprint}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secret_scanner",
        description="Detector de secretos en código fuente con gestión de falsos positivos.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_scan = sub.add_parser("scan", help="Escanea ficheros o directorios")
    sp_scan.add_argument("paths", nargs="*", help="Ficheros o directorios a escanear")
    sp_scan.add_argument("--staged", action="store_true", help="Solo ficheros staged en git (para hooks)")
    sp_scan.add_argument("--json", action="store_true", help="Output en JSON")
    sp_scan.set_defaults(func=cmd_scan)

    sp_aw = sub.add_parser("allowlist", help="Gestión de falsos positivos")
    sub_aw = sp_aw.add_subparsers(dest="aw_cmd", required=True)

    sp_add = sub_aw.add_parser("add", help="Marca un hallazgo como falso positivo")
    sp_add.add_argument("location", help="Formato <fichero>:<linea>")
    sp_add.add_argument("--reason", "-r", default="", help="Razón del falso positivo")
    sp_add.set_defaults(func=cmd_allowlist_add)

    sp_list = sub_aw.add_parser("list", help="Lista entradas de la allowlist")
    sp_list.set_defaults(func=cmd_allowlist_list)

    sp_rm = sub_aw.add_parser("remove", help="Elimina una entrada de la allowlist por fingerprint")
    sp_rm.add_argument("fingerprint", help="Fingerprint de 16 caracteres a eliminar")
    sp_rm.set_defaults(func=cmd_allowlist_remove)

    return p


def main() -> int:
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
