import gzip
import os
import struct
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import export_firmware  # noqa: E402


class MockSConsEnv:
    def __init__(self, project_dir, pio_env):
        self._vars = {
            "$PROJECT_DIR": project_dir,
            "$PIOENV": pio_env,
        }

    def subst(self, expr):
        return self._vars[expr]


class ExportFirmwareTests(unittest.TestCase):
    def test_exports_bin_and_deterministic_gz_and_creates_targets_dir(self):
        payload = b"\xe9\x03\x03\x20" + bytes(range(256)) * 8
        with tempfile.TemporaryDirectory() as tmp:
            src_bin = os.path.join(tmp, "firmware.bin")
            with open(src_bin, "wb") as f:
                f.write(payload)

            env = MockSConsEnv(project_dir=tmp, pio_env="esp8285")
            export_firmware.export_bridge_firmware(source=[], target=[src_bin], env=env)

            bridge_dir = os.path.join(tmp, "firmware", "esp8285", "bridge")
            targets_dir = os.path.join(tmp, "firmware", "esp8285", "targets")
            out_bin = os.path.join(bridge_dir, "ota_bridge.bin")
            out_gz = os.path.join(bridge_dir, "ota_bridge.bin.gz")

            self.assertTrue(os.path.isdir(targets_dir))
            self.assertTrue(os.path.isfile(out_bin))
            self.assertTrue(os.path.isfile(out_gz))
            self.assertFalse(os.path.exists(out_bin + ".tmp"))
            self.assertFalse(os.path.exists(out_gz + ".tmp"))

            with open(out_bin, "rb") as f:
                self.assertEqual(f.read(), payload)

            with open(out_gz, "rb") as f:
                gz_bytes = f.read()

            # Check gzip header magic and mtime == 0 (bytes 4..8 little-endian uint32)
            self.assertEqual(gz_bytes[:2], b"\x1f\x8b")
            mtime = struct.unpack("<I", gz_bytes[4:8])[0]
            self.assertEqual(mtime, 0)
            self.assertEqual(gzip.decompress(gz_bytes), payload)

            # Re-running export produces byte-identical gzip output
            export_firmware.export_bridge_firmware(source=[], target=[src_bin], env=env)
            with open(out_gz, "rb") as f:
                self.assertEqual(f.read(), gz_bytes)

    def test_missing_source_is_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "does_not_exist.bin")
            env = MockSConsEnv(project_dir=tmp, pio_env="esp32")
            export_firmware.export_bridge_firmware(source=[], target=[missing], env=env)
            self.assertFalse(os.path.exists(os.path.join(tmp, "firmware")))


if __name__ == "__main__":
    unittest.main()
