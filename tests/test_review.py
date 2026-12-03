import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from authority_review import ReviewError, review

EXAMPLE = Path(__file__).resolve().parents[1] / "examples"

class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.git("init", "-q")
        shutil.copytree(EXAMPLE, self.repo, dirs_exist_ok=True)
        self.base = self.commit()
    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], stderr=subprocess.PIPE).decode().strip()
    def commit(self):
        self.git("add", "--all")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")
    def change(self, name, value):
        (self.repo / name).write_text(value, encoding="utf8")
        return self.commit()
    def check(self, candidate):
        return review(self.repo, self.base, candidate, Path(os.environ["OPA_EXECUTABLE"]))
    def test_valid_candidate(self):
        self.assertTrue(self.check(self.change("proposal.json", '{"steps":["plan","build","verify"],"title":"Updated"}'))["allow"])
    def test_invalid_order(self):
        with self.assertRaises(ReviewError):
            self.check(self.change("proposal.json", '{"steps":["verify","build","plan"]}'))
    def test_policy_change(self):
        with self.assertRaises(ReviewError):
            self.check(self.change("policy.rego", "package example\n"))
    def test_policy_and_data_changed(self):
        (self.repo/"policy.rego").write_text("package example\n")
        with self.assertRaises(ReviewError):
            self.check(self.change("proposal.json", "{}"))
    def test_untracked_changes_ignored(self):
        (self.repo/"proposal.json").write_text("{}")
        self.assertTrue(self.check(self.base)["allow"])
    def test_unapproved_new_file(self):
        with self.assertRaises(ReviewError):
            self.check(self.change("unexpected.txt", "unexpected"))
    def test_deleted_file(self):
        (self.repo/"proposal.json").unlink()
        with self.assertRaises(ReviewError):
            self.check(self.commit())
    def test_mutable_ref_rejected(self):
        with self.assertRaises(ReviewError):
            self.check("HEAD")
    def test_wrong_binary(self):
        with self.assertRaises(ReviewError):
            review(self.repo,self.base,self.base,self.repo/"proposal.json")
    def test_malformed_json_rejected(self):
        with self.assertRaises(ReviewError):
            self.check(self.change("proposal.json","not JSON"))
