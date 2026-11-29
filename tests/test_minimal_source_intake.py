import base64
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "minimal_intake", Path(__file__).resolve().parents[1] / "tools/minimal_source_intake.py"
)
assert spec is not None and spec.loader is not None
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class FakeApi:
    def __init__(self, source=b"def answer(): return 42"):
        self.blobs = {}
        self.entries = []
        for name, data in {"LICENSE": b"MIT License", "src/main.py": source}.items():
            sha = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            self.blobs[sha] = data
            self.entries.append({"path": name, "sha": sha, "type": "blob",
                                 "mode": "100644", "size": len(data)})

    def get(self, path):
        if "/license?" in path:
            data = {"path": "LICENSE", "license": {"spdx_id": "MIT"}}
        elif "/git/trees/" in path:
            data = {"tree": self.entries, "truncated": False}
        else:
            data = {"content": base64.b64encode(self.blobs[path.rsplit("/", 1)[1]]).decode()}
        return SimpleNamespace(data=data)


def candidate(repo="sample/python-module"):
    return SimpleNamespace(repository=repo, commit_sha="a"*40, license_spdx="MIT",
                           name=repo.split("/")[1], archived=False)


class MinimalIntakeTests(unittest.TestCase):
    def test_python_acquisition_and_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(m.acquire(FakeApi(), candidate(), root), 2)
            receipt = root / "incoming/github/sample/python-module/receipt.json"
            data = json.loads(receipt.read_text())
            self.assertEqual(data["static_security"]["verdict"], "CLEAR")
            self.assertEqual(data["license"], "MIT")
            self.assertIn("sample/python-module", m.known_repositories(root))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                m.acquire(FakeApi(), candidate(), root)

    def test_reject_suspicious_source_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(ValueError, "static REVIEW"):
                m.acquire(FakeApi(b"import subprocess\nsubprocess.run([])"), candidate(), root)
            self.assertFalse((root / "incoming").exists())

    def test_skip_existing_and_continue_to_other_topics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt = root / "incoming/old/receipt.json"
            receipt.parent.mkdir(parents=True)
            receipt.write_text(json.dumps({"source": "https://github.com/sample/old"}))
            provider = SimpleNamespace(
                discover=lambda need, limit: [candidate("sample/old"), candidate("sample/new")],
                last_discovery_diagnostics={"status": "CANDIDATES_FOUND"},
            )
            with patch.object(m, "acquire", return_value=2) as acquire:
                counts = m.run(root, provider, FakeApi())
                self.assertEqual(counts["acquired"], 1)
                self.assertGreater(counts["duplicates"], 0)
                self.assertEqual(acquire.call_count, 1)

    def test_safe_paths(self):
        for path in ("../escape", ".git/config", "/absolute", "a/../b"):
            self.assertFalse(m.safe_path(path))
        self.assertTrue(m.safe_path("src/main.rs"))
