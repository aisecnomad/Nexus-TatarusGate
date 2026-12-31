"""Exercise the isolated native-package smoke boundary without host installation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import time
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import smoke_debian_package as smoke


class Smoke(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.distribution = self.temp / "distribution"
        self.distribution.mkdir()
        self.archive_name = "tatarusgate_0.1.0~pre1a.test_amd64.deb"
        (self.distribution / self.archive_name).write_bytes(b"verified-deb-fixture")
        (self.distribution / "distribution.json").write_bytes(b"{}\n")
        self.binary = b"installed-fixture"
        self.binary_hash = hashlib.sha256(self.binary).hexdigest()
        self.manifest = {"commit": "a" * 40, "version": "0.1.0~pre1a.test", "sha256": {
                        self.archive_name: smoke.digest(self.distribution / self.archive_name)},
                        "build": {"build": {"sha256": {name: self.binary_hash for name in smoke.packaging.candidate.BINARIES}}}}
        self.enterContext(patch.object(smoke.packaging, "verify", return_value=self.manifest))
        self.args = argparse.Namespace(distribution=self.distribution, root=self.temp / "root",
                                       output=self.temp / "logs", sudo=False)
        self.commands = []
        self.corrupt = False
        self.unpacked_exit = 0
        self.dependency_ok = True

    def execute(self, command, log, **kwargs):
        self.commands.append(command)
        if command[0] == "/usr/bin/dpkg-query":
            data = b"installed\t2.41-12+deb13u6\n"
            code = 0
        elif "--compare-versions" in command:
            data, code = b"", 0 if self.dependency_ok else 1
        elif "--unpack" in command:
            data, code = b"unpacked\n", self.unpacked_exit
            if code == 0:
                binary_dir = self.args.root / "usr/bin"
                binary_dir.mkdir(parents=True)
                for name in smoke.packaging.candidate.BINARIES:
                    executable = binary_dir / name
                    executable.write_bytes(b"changed" if self.corrupt and name == "tatarusctl" else self.binary)
                    executable.chmod(0o555)
                (self.args.root / "var/lib/dpkg/status").write_text("Package: tatarusgate\nStatus: install ok unpacked\n")
        else:
            self.assertEqual(command[-1], "--help")
            data, code = b"help\n", 0
        log.write_bytes(data)
        return code, data

    def run_fixture(self):
        with patch.object(smoke, "execute", side_effect=self.execute):
            return smoke.run(self.args)

    def test_success_records_exact_subjects_without_configuration(self):
        result = self.run_fixture()
        self.assertTrue(result["passes"])
        self.assertTrue(result["unpacked"])
        self.assertFalse(result["configured"])
        self.assertFalse(result["release_authorized"])
        self.assertEqual(set(result["binaries"]), set(smoke.packaging.candidate.BINARIES))
        self.assertTrue(all(row["sha256"] == self.binary_hash for row in result["binaries"].values()))
        self.assertEqual(result, json.loads((self.args.output / "result.json").read_bytes()))
        self.assertFalse(any("--configure" in command or "--install" in command for command in self.commands))
        self.assertEqual(self.args.output.stat().st_mode & 0o777, 0o700)

    def test_insufficient_host_dependency_is_separate_from_smoke(self):
        self.dependency_ok = False
        result = self.run_fixture()
        self.assertTrue(result["passes"])
        self.assertFalse(result["host_dependencies_satisfied"])
        self.assertFalse(result["configured"])

    def test_sudo_is_used_only_for_unpack_with_fixed_absolute_command(self):
        self.args.sudo = True
        self.run_fixture()
        elevated = [command for command in self.commands if command[0] == "/usr/bin/sudo"]
        self.assertEqual(len(elevated), 1)
        self.assertEqual(
            elevated[0][:7],
            ["/usr/bin/sudo", "-n", "--", "/usr/bin/timeout", "--kill-after=5", "60", "/usr/bin/dpkg"],
        )
        self.assertIn("--root=" + str(self.args.root), elevated[0])
        self.assertIn("--admindir=" + str(self.args.root / "var/lib/dpkg"), elevated[0])
        self.assertIn("--unpack", elevated[0])

    def test_wrong_installed_binary_is_refused_before_any_execution(self):
        self.corrupt = True
        with self.assertRaisesRegex(ValueError, "installed executable differs"):
            self.run_fixture()
        self.assertFalse(any(command[-1] == "--help" for command in self.commands))
        result = json.loads((self.args.output / "result.json").read_bytes())
        self.assertFalse(result["passes"])
        self.assertFalse(result["configured"])

    def test_failed_unpack_retains_diagnostics_and_never_executes(self):
        self.unpacked_exit = 1
        with self.assertRaisesRegex(ValueError, "dpkg unpack failed"):
            self.run_fixture()
        self.assertFalse(any(command[-1] == "--help" for command in self.commands))
        self.assertTrue((self.args.output / "dpkg-unpack.log").is_file())
        self.assertFalse(json.loads((self.args.output / "result.json").read_bytes())["unpacked"])

    def test_changed_package_is_refused_before_unpack(self):
        (self.distribution / self.archive_name).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed after"):
            self.run_fixture()
        self.assertFalse(self.commands)

    def test_existing_paths_and_source_alias_are_preserved(self):
        self.args.root.mkdir()
        marker = self.args.root / "preserve"
        marker.write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "new directories"):
            self.run_fixture()
        self.assertEqual(marker.read_bytes(), b"keep")
        self.assertFalse(self.args.output.exists())
        link = self.temp / "source-alias"
        link.symlink_to(smoke.packaging.ROOT, target_is_directory=True)
        self.args.root = link / "forbidden-install-root"
        with self.assertRaisesRegex(ValueError, "outside the source"):
            self.run_fixture()

    def test_root_and_output_cannot_overlap(self):
        self.args.output = self.args.root / "logs"
        with self.assertRaisesRegex(ValueError, "disjoint"):
            self.run_fixture()
        self.assertFalse(self.args.root.exists())


class ProcessBounds(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def test_log_overflow_is_bounded_and_fails(self):
        log = self.root / "overflow.log"
        with self.assertRaisesRegex(ValueError, "log budget"):
            smoke.execute([sys.executable, "-I", "-c", "print('x' * 100000)"], log, timeout=5, limit=1024)
        self.assertEqual(log.stat().st_size, 1024)

    def test_hung_process_is_terminated(self):
        with self.assertRaisesRegex(ValueError, "time budget"):
            smoke.execute([sys.executable, "-I", "-c", "import time; time.sleep(30)"],
                          self.root / "timeout.log", timeout=0.1)

    def test_exited_parent_cannot_leave_a_descendant_holding_stdout(self):
        log = self.root / "descendant.log"
        ready = self.root / "descendant.ready"
        parent = ("import subprocess,sys; from pathlib import Path; "
                  "child=subprocess.Popen([sys.executable,'-I','-c','import time; time.sleep(30)']); "
                  "print(child.pid,flush=True); "
                  f"Path({str(ready)!r}).write_text(str(child.pid))")
        real_popen = smoke.subprocess.Popen
        processes = []
        child_handle = None

        def start_ready(*args, **kwargs):
            nonlocal child_handle
            process = real_popen(*args, **kwargs)
            processes.append(process)
            # Synchronize fixture startup before execute starts its deadline.
            # Do not reap the parent or consume its pipe: execute must handle
            # a genuinely exited group leader and the descendant's open pipe.
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
                if exited is not None:
                    self.assertEqual(exited.si_code, os.CLD_EXITED)
                    self.assertEqual(exited.si_status, 0, "fixture parent failed to spawn its descendant")
                    self.assertTrue(ready.exists(), "fixture parent exited before readiness")
                    # Hold the live child identity through cleanup. A reaped PID
                    # can be reused before the test's finally block runs.
                    child_handle = os.pidfd_open(int(ready.read_text()))
                    return process
                time.sleep(0.01)
            self.fail("fixture parent did not finish spawning its descendant")

        try:
            with patch.object(smoke.subprocess, "Popen", side_effect=start_ready):
                with self.assertRaisesRegex(ValueError, "time budget"):
                    smoke.execute([sys.executable, "-I", "-c", parent], log, timeout=0.2)
            pid = log.read_text().strip()
            self.assertTrue(pid.isdecimal(), "fixture did not report the child PID")
            self.assertEqual(pid, ready.read_text())
            child = int(pid)
            deadline = time.monotonic() + 1
            while time.monotonic() < deadline:
                path = Path("/proc") / str(child) / "stat"
                try:
                    state = path.read_text().split()[2]
                except (FileNotFoundError, ProcessLookupError):
                    break
                if state == "Z":
                    break
                time.sleep(0.01)
            else:
                self.fail("descendant survived cleanup after its parent exited")
        finally:
            # Check execute's cleanup above, before this fallback can hide a
            # defect. Cleanup also runs if readiness or any assertion fails.
            for process in processes:
                if process.returncode is None:
                    smoke.stop(process)
                if process.stdout is not None:
                    process.stdout.close()
            if child_handle is not None:
                try:
                    signal.pidfd_send_signal(child_handle, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                finally:
                    os.close(child_handle)

    def test_ambient_secrets_are_not_forwarded(self):
        with patch.dict(os.environ, {"GH_TOKEN": "fixture-secret-not-a-credential", "DPKG_ROOT": "/wrong"}):
            code, data = smoke.execute(["/usr/bin/env"], self.root / "environment.log", timeout=5)
        self.assertEqual(code, 0)
        self.assertNotIn(b"GH_TOKEN", data)
        self.assertNotIn(b"DPKG_ROOT", data)
        self.assertNotIn(b"fixture-secret", data)

    def test_stop_handles_permission_error_from_elevated_child(self):
        class FakeProcess:
            pid = 999999

            def wait(self, timeout=None):
                return 124

        with patch.object(smoke.os, "killpg", side_effect=PermissionError("operation not permitted")):
            self.assertEqual(smoke.stop(FakeProcess()), 124)


if __name__ == "__main__":
    unittest.main()
