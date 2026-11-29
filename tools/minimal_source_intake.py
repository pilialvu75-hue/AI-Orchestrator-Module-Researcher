"""Bounded reference-only acquisition using the existing discovery and static gate."""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from researcher.discovery.github import GitHubDiscoveryProvider
from researcher.github_api import GitHubApi, GitHubApiError
from researcher.models import Need
from researcher.rate_limit import RateLimitManager
from researcher.state import SQLiteStateStore
from researcher.security_gate import SourceArtifact, SecurityVerdict, scan_source_artifacts

LICENSES = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib", "MPL-2.0"}
TOPICS = (
    ("storage.local_db", "embedded database serialization"),
    ("diagnostics.logging", "structured logging"),
    ("platform.filesystem", "filesystem utility"),
    ("voice.stt", "speech recognition"),
    ("ai.local_inference", "local inference"),
    ("platform.connectivity", "network connectivity"),
    ("utility.compression", "compression library"),
    ("utility.image", "image processing library"),
)
EXTENSIONS = {".dart", ".py", ".rs", ".go", ".c", ".h", ".cpp", ".hpp",
              ".java", ".kt", ".swift", ".cs", ".js", ".ts", ".mjs", ".lua", ".rb"}
MANIFESTS = {"pubspec.yaml", "pyproject.toml", "Cargo.toml", "go.mod", "package.json",
             "CMakeLists.txt", "requirements.txt", "setup.py", "setup.cfg",
             "Makefile", "build.gradle", "build.gradle.kts", "Package.swift"}
LICENSE_NAMES = {"license", "license.md", "license.txt", "copying", "notice", "notice.txt"}
MAX_FILES = 400
MAX_BYTES = 8_000_000
MAX_FILE = 1_000_000
MAX_NEW = 3

def safe_path(value):
    return all(re.fullmatch(r"[A-Za-z0-9_.+-]+", p) and p not in (".", "..")
               and not p.startswith(".") for p in value.split("/"))

def identity(value):
    return str(value).lower().removeprefix("https://github.com/").rstrip("/").removesuffix(".git")

def provenance_objects(data):
    if isinstance(data, dict):
        yield data
        for key, value in data.items():
            if key not in {"files", "content", "payload", "source_git_blobs"}:
                yield from provenance_objects(value)
    elif isinstance(data, list):
        for value in data:
            yield from provenance_objects(value)

def known_repositories(root):
    known = set()
    for folder in ("incoming", "intake", "sandbox", "packages"):
        for path in (root / folder).rglob("*.json"):
            if path.name not in {"receipt.json", "manifest.json", "metadata.json", "package.json"}:
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            for obj in provenance_objects(data):
                if isinstance(obj, dict):
                    values = [obj.get(k) for k in ("source", "repository", "source_repository",
                              "upstream_url", "repository_url", "url")]
                else:
                    values = [obj]
                for value in values:
                    if isinstance(value, str) and (value.startswith("https://github.com/") or
                            re.fullmatch(r"[\w.-]+/[\w.-]+", value)):
                        key = identity(value)
                        # Ignore subpaths: only exact owner/repo identities.
                        if key.count("/") == 1:
                            known.add(key)
    return known

def fetch_blob(api, repository, item):
    data = base64.b64decode(api.get(f"/repos/{repository}/git/blobs/{item['sha']}").data["content"])
    if len(data) != item["size"] or hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() != item["sha"]:
        raise ValueError("blob integrity mismatch")
    return data

def acquire(api, candidate, root):
    repo = candidate.repository
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or not safe_path(repo):
        raise ValueError("invalid repository")
    if not re.fullmatch(r"[0-9a-f]{40}", candidate.commit_sha):
        raise ValueError("invalid commit")
    if candidate.license_spdx not in LICENSES:
        raise ValueError("unsupported or unknown license")
    # Verify the license at the exact revision, rather than relying on HEAD metadata.
    license_info = api.get(f"/repos/{repo}/license?ref={candidate.commit_sha}").data
    license_path = license_info.get("path")
    if (license_info.get("license") or {}).get("spdx_id") != candidate.license_spdx:
        raise ValueError("license mismatch at pinned revision")
    if not isinstance(license_path, str) or not safe_path(license_path):
        raise ValueError("invalid license path")
    tree = api.get(f"/repos/{repo}/git/trees/{candidate.commit_sha}?recursive=1").data
    if tree.get("truncated"):
        raise ValueError("incomplete tree")
    entries = tree["tree"]
    selected = []
    for item in entries:
        path = item["path"]
        p = Path(path)
        # Import only source/reference files, never executables, symlinks or workflows.
        if path == "receipt.json" or not safe_path(path) or any(x.lower() in {"test", "tests", "examples", "example", "docs", "vendor", "node_modules"} for x in p.parts[:-1]):
            continue
        if path == license_path or p.suffix.lower() in EXTENSIONS or p.name in MANIFESTS or p.name.lower() in LICENSE_NAMES:
            if item["type"] != "blob" or item["mode"] != "100644":
                raise ValueError("nonregular source")
            selected.append(item)
    if not any(x["path"] == license_path for x in selected) or not any(Path(x["path"]).suffix.lower() in EXTENSIONS for x in selected):
        raise ValueError("missing license or source")
    if len(selected) > MAX_FILES or sum(x.get("size", 0) for x in selected) > MAX_BYTES or any(x.get("size", MAX_FILE+1) > MAX_FILE for x in selected):
        raise ValueError("source exceeds bounded acquisition")
    payload = {}
    for item in selected:
        data = fetch_blob(api, repo, item)
        if b"\0" in data:
            raise ValueError("binary source")
        data.decode("utf-8")
        payload[item["path"]] = data
    report = scan_source_artifacts(SourceArtifact(p, d.decode("utf-8"))
        for p, d in payload.items() if Path(p).suffix.lower() in EXTENSIONS or Path(p).name in MANIFESTS)
    if report.verdict != SecurityVerdict.CLEAR:
        raise ValueError("static " + report.verdict.value + " " + ",".join(sorted({f.rule_id for f in report.findings})))
    target = root / "incoming" / "github" / repo.lower()
    if target.exists():
        raise ValueError("duplicate destination")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        staged = Path(tmp) / "candidate"
        staged.mkdir()
        for rel, data in payload.items():
            dest = staged / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        receipt = {"source": "https://github.com/" + repo, "commit": candidate.commit_sha,
                   "package": candidate.name, "status": "SOURCE_REFERENCE_ONLY",
                   "license": candidate.license_spdx, "license_path": license_path,
                   "static_security": {"verdict": report.verdict.value, "scanned_files": report.scanned_files,
                                       "executed_untrusted_code": False},
                   "security": "selected source static screening only; not full repository or antivirus clearance",
                   "files": {p: hashlib.sha256(d).hexdigest() for p,d in payload.items()}}
        (staged / "receipt.json").write_text(json.dumps(receipt, indent=2)+"\n", encoding="utf-8")
        staged.rename(target)
    return len(payload)

def run(root, provider, api, start_index=0):
    known = known_repositories(root)
    counts = {"discovered": 0, "duplicates": 0, "rejected": 0, "acquired": 0, "errors": 0}
    seen = set()
    for offset in range(len(TOPICS)):
        if counts["acquired"] >= MAX_NEW:
            break
        capability, title = TOPICS[(start_index + offset) % len(TOPICS)]
        need = Need(capability, title, "normal", 2, "OPEN", ())
        candidates = provider.discover(need, limit=8)
        print(json.dumps({"topic": capability, "discovery": provider.last_discovery_diagnostics}), flush=True)
        for candidate in candidates:
            key = identity(candidate.repository)
            if key in seen or key in known:
                counts["duplicates"] += 1
                continue
            seen.add(key)
            counts["discovered"] += 1
            if candidate.archived:
                counts["rejected"] += 1
                continue
            try:
                files = acquire(api, candidate, root)
            except (ValueError, UnicodeError) as exc:
                counts["rejected"] += 1
                print(json.dumps({"repo": key, "status": "SKIP", "reason": str(exc)}), flush=True)
                continue
            except GitHubApiError as exc:
                counts["errors"] += 1
                print(json.dumps({"repo": key, "status": "API_ERROR", "http_status": exc.status}), flush=True)
                if exc.status in (403, 429):
                    return counts
                continue
            known.add(key)
            counts["acquired"] += 1
            print(json.dumps({"repo": key, "status": "ACQUIRED", "files": files}), flush=True)
            if counts["acquired"] >= MAX_NEW:
                break
    return counts

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("library_root", type=Path)
    args = parser.parse_args()
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as tmp:
        api = GitHubApi(os.environ.get("GITHUB_TOKEN"))
        provider = GitHubDiscoveryProvider(api, RateLimitManager(SQLiteStateStore(Path(tmp)/"state.db")))
        counts = run(args.library_root, provider, api, int(time.time()//21600) % len(TOPICS))
    print(json.dumps({**counts, "elapsed_seconds": round(time.monotonic()-start, 2)}))
if __name__ == "__main__":
    main()
