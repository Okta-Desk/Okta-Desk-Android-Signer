import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import coordinator as ci
import mobile


class RequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        (cls.root / "requests").mkdir()
        cls.author = 1234
        cls.request = {
            "source": "b" * 40,
            "versionName": "2.0.0",
            "versionCode": 12,
            "unsignedSha256": "c" * 64,
            "recipient": mobile.new_recipient(cls.root),
        }
        cls.rel = "requests/12.json"
        cls.raw = json.dumps(cls.request).encode()
        (cls.root / cls.rel).write_bytes(cls.raw)
        cls.blob = hashlib.sha1(
            b"blob " + str(len(cls.raw)).encode() + b"\0" + cls.raw
        ).hexdigest()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.pr = {
            "merged": True,
            "changed_files": 1,
            "base": {"ref": "main", "repo": {"full_name": ci.SIGNER}},
            "merged_by": {"id": ci.OWNER_ID},
            "user": {"id": self.author},
        }
        self.files = [{"status": "added", "filename": self.rel, "sha": self.blob}]
        self.roles = {"codex": self.author, "kimi": 5678}

    def checked(self):
        return ci.checked_request(self.pr, self.files, self.roles, self.root)

    def test_registered_accounts(self):
        self.assertEqual(self.checked()[1], "codex")
        self.pr["user"]["id"] = 5678
        self.assertEqual(self.checked()[1], "kimi")

    def test_unknown_or_shared_identity(self):
        for uid in [ci.OWNER_ID, 5555]:
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                self.pr["user"]["id"] = uid
                self.checked()
        self.pr["user"]["id"] = self.author
        self.roles["kimi"] = self.author
        with self.assertRaises(ValueError):
            self.checked()

    def test_review_and_scope(self):
        self.pr["merged"] = False
        with self.assertRaises(ValueError):
            self.checked()
        self.pr["merged"] = True
        self.pr["merged_by"]["id"] = self.author
        with self.assertRaises(ValueError):
            self.checked()
        self.pr["merged_by"]["id"] = ci.OWNER_ID
        self.pr["changed_files"] = 2
        with self.assertRaises(ValueError):
            self.checked()

    def test_changed_request_rejected(self):
        for key, value in [
            ("sha", "0" * 40),
            ("status", "modified"),
            ("filename", "../requests/12.json"),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.files = [
                    {
                        "status": "added",
                        "filename": self.rel,
                        "sha": self.blob,
                        key: value,
                    }
                ]
                self.checked()

    def test_older_request_rejected(self):
        f = self.root / "requests/13.json"
        f.write_text("{}")
        try:
            with self.assertRaises(ValueError):
                self.checked()
        finally:
            f.unlink()

    def test_worker_provenance(self):
        run = {
            "event": "workflow_dispatch",
            "display_title": "unsigned-token",
            "head_sha": "a" * 40,
            "head_branch": "main",
            "workflow_id": 22,
        }
        self.assertTrue(ci.trusted_run(run, "token", "a" * 40, 22))
        for field in run:
            with self.subTest(field=field):
                self.assertFalse(
                    ci.trusted_run(
                        dict(run, **{field: "unexpected"}), "token", "a" * 40, 22
                    )
                )

    def test_candidate_exchange(self):
        for mismatch in (False, True):
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                incoming = root / "incoming"
                incoming.mkdir()
                payload = b"isolated transport test"
                source = root / "in"
                source.write_bytes(payload)
                req = dict(
                    self.request,
                    unsignedSha256=(
                        "f" * 64 if mismatch else hashlib.sha256(payload).hexdigest()
                    ),
                )
                state = {}
                real_quiet = mobile.quiet

                def quiet(*args, **kw):
                    if args[0] != "gh":
                        return real_quiet(*args, **kw)
                    if "POST" in args:
                        msg = json.loads(kw["input"])
                        self.assertEqual(msg["ref"], "main")
                        public = msg["inputs"]["recipient"]
                        state["nonce"] = msg["inputs"]["nonce"]
                        mobile.public_cert(public, root / "one.pem")
                        mobile.encrypt(source, root / "one.cms", root / "one.pem")
                        b = io.BytesIO()
                        with ZipFile(b, "w") as archive:
                            archive.write(root / "one.cms", "unsigned.cms")
                        state["zip"] = b.getvalue()
                        return b""
                    self.assertTrue(args[-1].endswith("/artifacts/3/zip"))
                    return state["zip"]

                def api(path):
                    if path.endswith("/build-mobile.yml"):
                        return {"id": 44, "state": "active"}
                    run = {
                        "id": 2,
                        "display_title": "unsigned-" + state["nonce"],
                        "head_sha": "a" * 40,
                        "head_branch": "main",
                        "workflow_id": 44,
                        "event": "workflow_dispatch",
                        "status": "completed",
                        "conclusion": "success",
                    }
                    if "runs?" in path:
                        return {"workflow_runs": [run]}
                    if path.endswith("/runs/2"):
                        return run
                    if path.endswith("/artifacts"):
                        return {
                            "artifacts": [
                                {
                                    "id": 3,
                                    "name": "unsigned-" + state["nonce"],
                                    "expired": False,
                                    "size_in_bytes": len(state["zip"]),
                                    "digest": "sha256:"
                                    + hashlib.sha256(state["zip"]).hexdigest(),
                                }
                            ]
                        }
                    raise AssertionError(path)

                with (
                    patch.object(mobile, "quiet", quiet),
                    patch.object(ci, "api", api),
                    patch.dict(os.environ, {"GITHUB_SHA": "a" * 40}),
                ):
                    if mismatch:
                        with self.assertRaisesRegex(ValueError, "approved SHA-256"):
                            ci.fetch_input(req, incoming)
                    else:
                        ci.fetch_input(req, incoming)
                        self.assertEqual(
                            (incoming / "unsigned.apk").read_bytes(), payload
                        )
                        self.assertFalse((incoming / "delivery.key").exists())


if __name__ == "__main__":
    unittest.main()
