import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class DeploymentTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "state"
        shutil.copyfile(Path(__file__).with_name("prepare.py"), self.root / "prepare.py")

    def run_setup(self, *args, success=True):
        result = subprocess.run([sys.executable, "prepare.py", *args], cwd=self.root, capture_output=True)
        self.assertEqual(result.returncode == 0, success, result.stderr.decode())

    def test_storage_first(self):
        storage = self.state / "storage"
        storage.mkdir(parents=True)
        marker = storage / "portal-db.json"
        marker.write_text("unchanged")
        self.run_setup("init", "rd.example.org", "pc1")
        self.assertEqual(marker.read_text(), "unchanged")
        self.assertTrue((self.state / "portal-token").exists())
        self.run_setup("init", "rd.example.org", "pc2", success=False)

    def test_isolation(self):
        self.run_setup("init", "rd.example.org", "pc1")
        self.run_setup("add", "pc2")
        config = self.state / "gateway/zabbix_remote_gateway.conf"
        original = config.read_text()
        secret = (self.state / "portal-token").read_text()
        self.assertIn("TokenSecret=" + secret, original)
        self.assertIn("PORTAL_ORIGIN=https://rd.example.org:8443", (self.root / ".env").read_text())
        keys = set()
        for host in ("pc1", "pc2"):
            client = self.state / "clients" / host
            self.assertEqual({f.name for f in client.iterdir()}, {"gateway.crt", "agent.conf"})
            key = (client / "agent.conf").read_text().split("AgentKey=")[1].splitlines()[0]
            self.assertIn(f"AgentKey={host}:{key}", original)
            self.assertNotIn(secret, (client / "agent.conf").read_text())
            self.assertNotIn(key, (self.state / "frontend.php").read_text())
            keys.add(key)
        self.assertEqual(len(keys), 2)
        for path in self.state.rglob("*"):
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        self.run_setup("add", "pc1", success=False)
        self.run_setup("add", "../escape", success=False)
        self.run_setup("init", "other.example.org", "pc3", success=False)
        self.assertEqual(original, config.read_text())

    def test_tls(self):
        self.run_setup("init", "rd.example.org", "pc1")
        fixture = self.root / "fixture"
        self.state.rename(fixture)
        (self.root / ".env").unlink()
        args = ["--cert", fixture / "web/server.crt", "--key"]
        self.run_setup("init", "other.example.org", "pc1", *args, fixture / "web/server.key", success=False)
        self.run_setup("init", "rd.example.org", "pc1", *args, fixture / "gateway/server.key", success=False)
        self.assertFalse(self.state.exists())
        self.run_setup("init", "rd.example.org", "pc1", *args, fixture / "web/server.key")
        self.assertEqual((fixture / "web/server.crt").read_bytes(), (self.state / "web/server.crt").read_bytes())


if __name__ == "__main__":
    unittest.main()
