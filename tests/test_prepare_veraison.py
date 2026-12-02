"""Interrupted source preparation recovers without resetting modified sources."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/prepare_veraison.py"
spec = importlib.util.spec_from_file_location("prepare_veraison", SCRIPT)
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)


class PrepareRecovery(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.seed = self.root / "seed"
        self.seed.mkdir()
        self.git("init", "--quiet", str(self.seed))
        for name in ("vts/trustedservices", "log"):
            (self.seed / name).mkdir(parents=True)
            (self.seed / name / "base.go").write_text("package fixture\n")
        self.git("-C", str(self.seed), "add", ".")
        self.git("-C", str(self.seed), "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
        self.revision = self.git("-C", str(self.seed), "rev-parse", "HEAD").strip()
        self.checkout = self.root / "confido"
        templates = self.checkout / "internal/veraison/upstream"
        templates.mkdir(parents=True)
        for name in ("embedded.go.in", "logging.go.in"):
            (templates / name).write_text("package fixture\n")
        self.source = self.checkout / ".deps/services"
        self.run = subprocess.run
        self.interrupt = None
        self.patch = patch.multiple(prepare, ROOT=self.checkout, REVISION=self.revision)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def git(self, *args):
        return subprocess.check_output(["git", *args], text=True, stderr=subprocess.DEVNULL)

    def local_run(self, args, **kwargs):
        if args[:2] == ["git", "clone"]:
            args = list(args)
            args[-2] = str(self.seed)
        kwargs.setdefault("stdout", subprocess.DEVNULL)
        kwargs.setdefault("stderr", subprocess.DEVNULL)
        result = self.run(args, **kwargs)
        if ((self.interrupt == "clone" and args[:2] == ["git", "clone"])
                or (self.interrupt == "checkout" and "checkout" in args)):
            raise subprocess.CalledProcessError(1, args)
        return result

    def test_interrupted_clone_is_not_published_and_next_run_succeeds(self):
        with patch.object(prepare.subprocess, "run", side_effect=self.local_run):
            for phase in ("clone", "checkout"):
                self.interrupt = phase
                with self.subTest(phase=phase), self.assertRaises(subprocess.CalledProcessError):
                    prepare.prepare()
                self.assertFalse(self.source.exists())
                self.assertFalse(list(self.source.parent.glob(".services-*")))
            self.interrupt = None
            prepare.prepare()
            prepare.prepare(offline=True)
        self.assertEqual(self.git("-C", str(self.source), "rev-parse", "HEAD").strip(), self.revision)

    def test_recover_legacy_empty_clone_but_reject_dirty_source(self):
        self.source.parent.mkdir(parents=True)
        self.git("clone", "--quiet", "--no-checkout", str(self.seed), str(self.source))
        self.git("-C", str(self.source), "remote", "set-url", "origin", "https://github.com/veraison/services.git")
        with patch.object(prepare.subprocess, "run", side_effect=self.local_run):
            prepare.prepare(offline=True)
            changed = self.source / "log/base.go"
            changed.write_text("operator changes\n")
            with self.assertRaises(SystemExit):
                prepare.prepare(offline=True)
            self.assertEqual(changed.read_text(), "operator changes\n")
