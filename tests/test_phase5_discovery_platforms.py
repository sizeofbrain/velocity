import json
from pathlib import Path
import sys
import tempfile
import unittest

from velocity_core import ScanStatus
from velocity_core.discovery import discover_minecraft_instances
from velocity_core.platforms import AndroidPlatformAdapter, LinuxPlatformAdapter, WindowsPlatformAdapter


class TestPhase5DiscoveryAndPlatforms(unittest.TestCase):
    def test_discover_renamed_prism_and_modrinth_instances(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prism_inst = root / "my_custom_pvp_folder"
            (prism_inst / ".minecraft" / "mods").mkdir(parents=True)
            (prism_inst / ".minecraft" / "config").mkdir(parents=True)
            (prism_inst / ".minecraft" / "mods" / "example.jar").write_bytes(b"PK\x03\x04")
            (prism_inst / "mmc-pack.json").write_text(
                json.dumps(
                    {
                        "components": [
                            {"uid": "net.minecraft", "version": "1.21.4"},
                            {"uid": "net.fabricmc.fabric-loader", "version": "0.16.9"},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            report = discover_minecraft_instances(extra_roots=[str(prism_inst), str(root / "nonexistent_dir")])
            self.assertEqual(report.status, ScanStatus.PARTIALLY_COMPLETED)
            self.assertEqual(len(report.inaccessible_paths), 1)
            matched = [i for i in report.instances if i.minecraft_version == "1.21.4"]
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0].loader, "fabric")
            self.assertTrue(matched[0].renamed_instance)
            self.assertEqual(len(matched[0].mod_jars), 1)

    def test_platform_capability_honesty(self):
        linux_cap = LinuxPlatformAdapter().capability_report()
        self.assertEqual(linux_cap.platform_name, "linux")
        win_on_linux = {c.name: c.status for c in linux_cap.capabilities}
        self.assertEqual(win_on_linux["windows_ntfs_prefetch_registry_etw"], ScanStatus.UNSUPPORTED)

        win_adapter = WindowsPlatformAdapter()
        stages = win_adapter.collect_platform_forensics()
        self.assertGreaterEqual(len(stages), 1)
        if sys.platform == "win32":
            self.assertIn(
                stages[0].status,
                {
                    ScanStatus.COMPLETED,
                    ScanStatus.PARTIALLY_COMPLETED,
                    ScanStatus.INSUFFICIENT_PERMISSIONS,
                },
            )
        else:
            self.assertEqual(stages[0].status, ScanStatus.UNSUPPORTED)

        android_adapter = AndroidPlatformAdapter()
        st, procs = android_adapter.list_minecraft_processes()
        self.assertEqual(st.status, ScanStatus.UNSUPPORTED)
        self.assertEqual(procs, [])


if __name__ == "__main__":
    unittest.main()
