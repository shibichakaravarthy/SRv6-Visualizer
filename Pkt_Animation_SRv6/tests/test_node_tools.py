"""Regression checks for startup tool detection without installing host packages."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

INSTALLER = (
    Path(__file__).resolve().parents[1] / "lab/deployment/tools/install-tshark.sh"
)


class NodeToolTests(unittest.TestCase):
    def run_installer(self, full_ip):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = {
                "tshark": '#!/bin/sh\necho "TShark test"\n',
                "ip": '#!/bin/sh\ntest -f "$TEST_NODE_TOOLS/installed"\n',
                "id": "#!/bin/sh\necho 0\n",
                "apk": '#!/bin/sh\necho "$*" > "$TEST_NODE_TOOLS/packages"\n: > "$TEST_NODE_TOOLS/installed"\n',
            }
            for name, content in scripts.items():
                path = root / name
                path.write_text(content)
                path.chmod(0o755)
            if full_ip:
                (root / "installed").touch()
            result = subprocess.run(
                ["/bin/sh", str(INSTALLER)],
                capture_output=True,
                text=True,
                check=False,
                env={**os.environ, "PATH": str(root), "TEST_NODE_TOOLS": str(root)},
            )
            packages = (
                (root / "packages").read_text()
                if (root / "packages").exists()
                else None
            )
            return result, packages

    def test_existing_tshark_does_not_hide_busybox_ip(self):
        result, packages = self.run_installer(False)
        self.assertEqual(result.returncode, 0, result.stderr)
        assert packages is not None
        self.assertEqual(packages.strip(), "add --no-cache tshark iproute2")

    def test_existing_complete_tools_do_not_reinstall(self):
        result, packages = self.run_installer(True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNone(packages)


if __name__ == "__main__":
    unittest.main()
