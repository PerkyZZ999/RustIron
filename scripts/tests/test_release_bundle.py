"""Real ssh-keygen tests for bundle_release.py (W647). The Rust updater has its own tests (W990)."""

import contextlib
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, rel: str):
    path = REPO_ROOT / rel
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bundler = _load("bundle_release_testmod", "scripts/release/bundle_release.py")


class ReleaseBundleAndUpdaterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="rustiron-w647-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

        # Generate real Ed25519 signing keys (trusted + untrusted).
        self.keys_dir = self.tmp / "keys"
        self.keys_dir.mkdir(mode=0o700)
        self.release_key = self.keys_dir / "release_ed25519"
        self.other_key = self.keys_dir / "other_ed25519"
        for k in (self.release_key, self.other_key):
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(k)],
                check=True,
                stdin=subprocess.DEVNULL,
            )
        pub = self.release_key.with_suffix(".pub").read_text().split()
        self.allowed_signers = self.keys_dir / "release_allowed_signers"
        self.allowed_signers.write_text(f"rustiron-release {pub[0]} {pub[1]}\n")
        self.allowed_signers.chmod(0o400)

        # Create a minimal staged management_root signed in rustiron-release-v1.
        self.mgmt = self.tmp / "management"
        self.mgmt.mkdir(mode=0o700)
        (self.mgmt / "usr/bin").mkdir(parents=True)
        (self.mgmt / "usr/bin/rustiron").write_bytes(b"#!/bin/sh\necho rustiron-v0.2.0\n")
        (self.mgmt / "usr/bin/rustiron").chmod(0o755)
        (self.mgmt / "usr/share/rustiron").mkdir(parents=True)
        (self.mgmt / "usr/share/rustiron/marker.txt").write_bytes(b"release-marker\n")
        fd = os.open(self.mgmt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            sums = bundler.release_manifest.canonical_manifest(fd)
        finally:
            os.close(fd)
        (self.mgmt / "SHA256SUMS").write_bytes(sums)
        bundler.sign_file(self.mgmt / "SHA256SUMS", self.release_key)

        # Create a synthetic console directory with runtime artifacts that MUST be excluded.
        self.console_src = self.tmp / "console-src"
        (self.console_src / "src").mkdir(parents=True)
        (self.console_src / "public").mkdir()
        (self.console_src / "node_modules/pkg").mkdir(parents=True)
        (self.console_src / "package.json").write_text('{"name":"rustiron-console","version":"0.2.0"}\n')
        (self.console_src / "bun.lock").write_text("lock-v2\n")
        (self.console_src / "src/server.ts").write_text("export const version = '0.2.0';\n")
        (self.console_src / "public/favicon.svg").write_text("<svg/>\n")
        (self.console_src / "node_modules/pkg/index.js").write_text("should-not-be-packed\n")
        (self.console_src / "auth.sqlite").write_text("secret-db-never-pack\n")
        (self.console_src / ".env").write_text("SECRET=never-pack\n")

        self.sbom = self.tmp / "sbom.cdx.json"
        self.sbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6"}\n')

    def run_cli(self, mod, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = mod.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_v05_bundles_require_the_signed_host_executable(self):
        args = {
            "version": "0.5.0-lab.1",
            "git_commit": "750c522e",
            "management_root": self.mgmt,
            "out_dir": self.tmp / "candidate",
        }
        with self.assertRaisesRegex(bundler.BundleError, "rustiron-host missing"):
            bundler.pack_release(**args)
        host = self.mgmt / bundler.release_manifest.HOST_TOOL
        host.parent.mkdir(parents=True)
        host.write_bytes(b"host fixture\n")
        host.chmod(0o644)
        self.assertEqual(bundler.release_manifest.main(["release_manifest", "manifest", self.mgmt]), 0)
        bundler.sign_file(self.mgmt / "SHA256SUMS", self.release_key)
        with self.assertRaisesRegex(bundler.BundleError, "mode is not 0755"):
            bundler.pack_release(**args)
        host.chmod(0o755)
        packed = bundler.pack_release(**args)
        self.assertEqual(packed["metadata"]["version"], args["version"])

    def test_pack_sign_verify_reproducible_and_excludes_secrets(self):
        out1 = self.tmp / "out1"
        out2 = self.tmp / "out2"
        r1 = bundler.pack_release(
            version="0.2.0",
            git_commit="750c522e",
            management_root=self.mgmt,
            out_dir=out1,
            channel="stable",
            journal_schema_version=44,
            console_dir=self.console_src,
            sbom_path=self.sbom,
            release_notes_url="https://example.test/releases/0.2.0",
            built_at="2026-11-26T17:00:00Z",
        )
        r2 = bundler.pack_release(
            version="0.2.0",
            git_commit="750c522e",
            management_root=self.mgmt,
            out_dir=out2,
            channel="stable",
            journal_schema_version=44,
            console_dir=self.console_src,
            sbom_path=self.sbom,
            release_notes_url="https://example.test/releases/0.2.0",
            built_at="2026-11-26T17:00:00Z",
        )
        # Reproducible build: identical tarball bytes and SHA-256!
        self.assertEqual(r1["bundle_sha256"], r2["bundle_sha256"])
        bundle = Path(r1["bundle_path"])
        bundler.sign_file(bundle, self.release_key)

        code, stdout, stderr = self.run_cli(
            bundler,
            [
                "verify",
                str(bundle),
                "--release-signers",
                str(self.allowed_signers),
                "--release-signer-id",
                "rustiron-release",
                "--expected-sha256",
                r1["bundle_sha256"],
            ],
        )
        self.assertEqual(code, 0, stderr)
        verified = json.loads(stdout)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["metadata"]["version"], "0.2.0")
        self.assertTrue(verified["metadata"]["includes_console"])

        # Inspect console.tar.gz inside bundle to guarantee node_modules, .sqlite, and .env were excluded.
        with bundler.verified_bundle_dir(bundle, self.allowed_signers, "rustiron-release") as info:
            # W804: the installer accepts only a 0700 staging root.
            self.assertEqual(stat.S_IMODE(Path(info["management_root"]).stat().st_mode), 0o700)
            with tarfile.open(info["console_archive"], "r:gz") as ctar:
                names = ctar.getnames()
            self.assertIn("src/server.ts", names)
            self.assertIn("public/favicon.svg", names)
            self.assertFalse(any("node_modules" in n for n in names))
            self.assertFalse(any(n.endswith(".sqlite") for n in names))
            self.assertNotIn(".env", names)

    def test_verify_refuses_tampering_wrong_key_cross_namespace_and_hostile_tarball(self):
        out = self.tmp / "out-sec"
        r = bundler.pack_release(
            version="0.2.0",
            git_commit="750c522e",
            management_root=self.mgmt,
            out_dir=out,
        )
        bundle = Path(r["bundle_path"])
        sig = bundler.sign_file(bundle, self.release_key)

        # Wrong key signature is refused.
        wrong_sig = self.tmp / "wrong.sig"
        bundler.sign_file(bundle, self.other_key, sig_out=wrong_sig)
        with self.assertRaisesRegex(bundler.BundleError, "signature verification failed"):
            with bundler.verified_bundle_dir(bundle, self.allowed_signers, "rustiron-release", sig_path=wrong_sig):
                pass

        # Cross-namespace (rustiron-plan-v1) signature is refused.
        plan_copy = self.tmp / "bundle-plan-ns.tar.gz"
        plan_copy.write_bytes(bundle.read_bytes())
        subprocess.run(
            [
                "/usr/bin/ssh-keygen",
                "-q",
                "-Y",
                "sign",
                "-n",
                "rustiron-plan-v1",
                "-f",
                str(self.release_key),
                str(plan_copy),
            ],
            check=True,
            stdin=subprocess.DEVNULL,
        )
        plan_sig = plan_copy.with_name(plan_copy.name + ".sig")
        with self.assertRaisesRegex(bundler.BundleError, "signature verification failed"):
            with bundler.verified_bundle_dir(bundle, self.allowed_signers, "rustiron-release", sig_path=plan_sig):
                pass

        # Group-writable allowed_signers file is refused.
        self.allowed_signers.chmod(0o664)
        try:
            with self.assertRaisesRegex(bundler.BundleError, "group/world-writable"):
                with bundler.verified_bundle_dir(bundle, self.allowed_signers, "rustiron-release", sig_path=sig):
                    pass
        finally:
            self.allowed_signers.chmod(0o400)

        # Hostile tarballs (path traversal, symlink, setuid) are refused even if validly signed!
        for case, member_fn in (
            ("traversal", lambda: _tar_file("../escape.txt", b"bad")),
            ("symlink", lambda: _tar_symlink("evil_link", "/etc/passwd")),
            ("setuid", lambda: _tar_file("bin/suid", b"bad", mode=0o4755)),
        ):
            with self.subTest(case=case):
                evil = self.tmp / f"evil-{case}.tar.gz"
                evil.write_bytes(member_fn())
                bundler.sign_file(evil, self.release_key)
                with self.assertRaises(bundler.BundleError):
                    with bundler.verified_bundle_dir(evil, self.allowed_signers, "rustiron-release"):
                        pass


def _tar_file(name: str, data: bytes, mode: int = 0o644) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = mode
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _tar_symlink(name: str, linkname: str) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            info = tarfile.TarInfo(name=name)
            info.type = tarfile.SYMTYPE
            info.linkname = linkname
            tar.addfile(info)
    return buf.getvalue()


if __name__ == "__main__":
    unittest.main()
