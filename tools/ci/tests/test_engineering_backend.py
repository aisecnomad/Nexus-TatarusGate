"""Check the Docker rehearsal's ownership, mount boundaries and cleanup."""

import io
from pathlib import Path
import sys
import tarfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import engineering_backend as rig


class BackendRehearsal(unittest.TestCase):
    def test_staged_server_requires_exact_read_only_bind(self):
        volumes = {"state": "store", "seed": "fixture"}
        info = {
            "Config": {"User": "65531:65530"},
            "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False,
                           "CapAdd": None, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"]},
            "Mounts": [
                {"Type": "volume", "Destination": "/state", "Name": "store", "RW": True},
                {"Type": "volume", "Destination": "/seed", "Name": "fixture", "RW": False},
                {"Type": "bind", "Destination": rig.CONNECTOR, "Source": "/server", "RW": False},
            ],
        }
        rig.check_mounts(info, "init", volumes, None, Path("/server"))
        with self.assertRaises(ValueError):
            rig.check_mounts(info, "init", volumes, None)
        for change in [{"RW": True}, {"Source": "/other"}]:
            with mock.patch.dict(info["Mounts"][-1], change), self.assertRaises(ValueError):
                rig.check_mounts(info, "init", volumes, None, Path("/server"))

    def test_private_archive_contents(self):
        stream = io.BytesIO(rig.fixture(65532, 0o700, b"private test data"))
        with tarfile.open(fileobj=stream) as archive:
            folder, value = archive
            self.assertTrue(folder.isdir())
            self.assertEqual((folder.name, folder.uid, folder.mode), ("private", 65532, 0o700))
            self.assertTrue(value.isfile())
            self.assertEqual((value.name, value.uid, value.mode), ("private/value", 65532, 0o400))
            self.assertEqual(archive.extractfile(value).read(), b"private test data")

    def test_only_the_socket_is_shared_between_running_peers(self):
        roles = {role: {name for name, _ in mounts.values()} for role, mounts in rig.MOUNTS.items()}
        self.assertEqual(roles["init"], {"state", "seed"})
        self.assertEqual(roles["backend"], {"state", "socket", "server_key"})
        self.assertEqual(roles["client"], {"socket", "client_key"})
        self.assertEqual(rig.MOUNTS["client"]["socket"], ("socket", False))

    def test_client_topology_is_checked_before_starting(self):
        volumes = {"socket": "link", "client_key": "private"}
        info = {
            "Config": {"User": "65532:65530"},
            "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False,
                           "CapAdd": None, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"]},
            "Mounts": [
                {"Type": "volume", "Destination": "/socket", "Name": "link", "RW": False},
                {"Type": "volume", "Destination": "/auth", "Name": "private", "RW": False},
                {"Type": "bind", "Destination": "/read-client", "Source": "/test", "RW": False},
            ],
        }
        rig.check_mounts(info, "client", volumes, Path("/test"))
        for target, update in [
            (info["Config"], {"User": "65531:65530"}),
            (info["HostConfig"], {"NetworkMode": "bridge"}),
            (info["HostConfig"], {"Privileged": True}),
            (info["HostConfig"], {"CapAdd": ["CHOWN"]}),
            (info["Mounts"][0], {"RW": True}),
            (info["Mounts"][1], {"Name": "server_key"}),
            (info, {"Mounts": [*info["Mounts"], info["Mounts"][0]]}),
        ]:
            with self.subTest(change=update), mock.patch.dict(target, update), self.assertRaises(ValueError):
                rig.check_mounts(info, "client", volumes, Path("/test"))

    @mock.patch.object(rig, "docker")
    def test_release_container_and_anonymous_volumes_on_failure(self, docker):
        cid = "e" * 64
        docker.side_effect = [cid, "[{}]", cid]
        with self.assertRaisesRegex(ValueError, "interrupted"):
            with rig.container("local", 65531, []):
                raise ValueError("interrupted")
        docker.assert_called_with("rm", "--force", "--volumes", cid)


if __name__ == "__main__":
    unittest.main()
