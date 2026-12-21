"""Verify the runner's APT invocation without sudo, network or package installs."""

from pathlib import Path
import os
import subprocess
import tempfile
import unittest


CI = Path(__file__).resolve().parents[1]
SCRIPT = CI / "ubuntu-packages.sh"
PGDG_SHA256 = "0144068502a1eddd2a0280ede10ef607d1ec592ce819940991203941564e8e76"
SETS = {
    "softhsm": "softhsm2",
    "network": "iproute2 iptables",
    "distribution": "binutils build-essential cmake dpkg-dev pkg-config",
    "phase5": "postgresql-17 postgresql-client-17 ffmpeg fonts-dejavu-core tesseract-ocr tesseract-ocr-eng",
}


class PackageSources(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stub("sudo", r"""
if [[ "$1" == rm ]]; then
  [[ "$4" =~ ^/tmp/tatarus-apt\.[a-zA-Z0-9]{8}$ ]]
  rm -rf -- "$4"
  exit
fi
if [[ "$1" == env ]]; then
  [[ "$2" == DEBIAN_FRONTEND=noninteractive ]]
  shift 2
fi
[[ "$1" == apt-get ]]
echo "$*" >> "$LOG/commands"
for option; do
  case "$option" in
    Dir::Etc::sourcelist=*) cp "${option#*=}" "$LOG/sources" ;;
  esac
done
if [[ "$*" == *" update "* ]]; then exit "${UPDATE_STATUS:-0}"; fi
""")
        self.stub("curl", 'printf "mock" > "${!#}"')
        self.stub("sha256sum", r"""
[[ "$*" == "--check --strict -" ]]
read -r digest path
[[ "$digest" == "$EXPECTED" && "$(cat "$path")" == mock ]]
exit "${HASH_STATUS:-0}"
""")

    def stub(self, command, code):
        path = self.root / command
        path.write_text("#!/bin/bash\nset -euo pipefail\n" + code + "\n")
        path.chmod(0o700)

    def invoke(self, profile, **extra):
        env = dict(PATH=f"{self.root}:/usr/bin:/bin", GITHUB_ACTIONS="true",
                   RUNNER_OS="Linux", LOG=str(self.root), EXPECTED=PGDG_SHA256)
        env.update(extra)
        return subprocess.run(["bash", str(SCRIPT), profile], cwd=self.root, env=env,
                              capture_output=True, text=True, timeout=10)

    def test_both_apt_commands_share_only_the_required_signed_sources(self):
        for profile, packages in SETS.items():
            with self.subTest(profile=profile):
                run = self.invoke(profile)
                self.assertEqual(run.returncode, 0, run.stderr)
                commands = self.root / "commands"
                update, install = commands.read_text().splitlines()
                commands.unlink()
                options = update.removesuffix(" update -qq")
                self.assertEqual(install, f"{options} install --yes --no-install-recommends {packages}")
                self.assertIn("Dir::Etc::sourceparts=-", options)
                self.assertIn("Dir::State::lists=/tmp/tatarus-apt.", options)
                self.assertIn("APT::Update::Error-Mode=any", options)
                sources = (self.root / "sources").read_text()
                self.assertEqual(sources.count("Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg"), 2)
                self.assertIn("Suites: noble-security", sources)
                expected = [
                    "https://archive.ubuntu.com/ubuntu/",
                    "https://security.ubuntu.com/ubuntu/",
                ]
                if profile == "phase5":
                    expected.append("https://apt.postgresql.org/pub/repos/apt")
                    self.assertRegex(sources, r"Signed-By: /tmp/tatarus-apt\.\w+/pgdg\.asc")
                urls = [line.removeprefix("URIs: ") for line in sources.splitlines()
                        if line.startswith("URIs: ")]
                self.assertEqual(urls, expected)
                self.assertNotIn("trusted=yes", sources.lower())
                self.assertNotIn("allow-unauthenticated", options)

    def test_a_failed_update_stops_before_install(self):
        run = self.invoke("network", UPDATE_STATUS="100")
        self.assertEqual(run.returncode, 100, run.stderr)
        self.assertEqual(len((self.root / "commands").read_text().splitlines()), 1)

    def test_invalid_key_or_profile_stops_before_apt(self):
        self.assertNotEqual(self.invoke("phase5", HASH_STATUS="1").returncode, 0)
        self.assertNotEqual(self.invoke("unknown").returncode, 0)
        self.assertNotEqual(self.invoke("distribution", GITHUB_ACTIONS="false").returncode, 0)
        self.assertFalse((self.root / "commands").exists())


if __name__ == "__main__":
    unittest.main()
