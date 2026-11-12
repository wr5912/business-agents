import importlib.util
from pathlib import Path
import tempfile
import unittest

import yaml


spec = importlib.util.spec_from_file_location("checker", Path(__file__).with_name("check_agents.py"))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class PathTests(unittest.TestCase):
    def test_harness_load_paths_survive_migration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            asset = root / "agents/example/agent"
            for name in ["workspace", "managed", "presets/example"]:
                (asset / "dsh" / name).mkdir(parents=True)
            (asset / "dsh/workspace/AGENTS.md").write_text("运行规则")
            (asset / "dsh/presets/example/agent.cordis.yml").write_text("[]")
            (asset / "dsh/managed/example.patch.yml").write_text("[]")
            harness = {"agent": {"id": "example"}, "loadable_assets": {
                "workspace": "dsh/workspace", "managed_root": "dsh/managed",
                "preset_root": "dsh/presets", "preset_id": "example",
                "profile_patch": "dsh/managed/example.patch.yml"}}
            (asset / "harness.yaml").write_text(yaml.safe_dump(harness))
            digest, count = checker.tree_digest(asset)
            provenance = {"agent_id": "example", "data_commit": "a" * 40,
                          "source_experiment": "EXP-example-001", "agent_path": "agents/example/agent",
                          "tree_sha256": digest, "file_count": count}
            (asset.parent / "source.yaml").write_text(yaml.safe_dump(provenance))
            manifest = {"schema_version": 1, "agents": [{"agent_id": "example", "status": "active",
                        "path": "agents/example/agent", "source": "agents/example/source.yaml"}]}
            (root / "manifest.yaml").write_text(yaml.safe_dump(manifest))
            clean = checker.validate(root)
            self.assertTrue(clean["valid"])
            self.assertEqual(clean["agent_count"], clean["asset_count"])
            self.assertNotIn("version_count", clean)
            (asset.parent / "versions").mkdir()
            result = checker.validate(root)
            self.assertFalse(result["valid"])
            self.assertTrue(any("禁止保留特性分支目录" in error for error in result["errors"]))
            (asset.parent / "versions").rmdir()
            manifest["agents"][0]["versions"] = []
            (root / "manifest.yaml").write_text(yaml.safe_dump(manifest))
            result = checker.validate(root)
            self.assertFalse(result["valid"])
            self.assertTrue(any("manifest 禁止 versions 字段" in error for error in result["errors"]))
            manifest["agents"][0].pop("versions")
            (root / "manifest.yaml").write_text(yaml.safe_dump(manifest))
            (asset / "dsh/workspace").rename(asset / "workspace")
            result = checker.validate(root)
            self.assertFalse(result["valid"])
            self.assertIn("装载目录不存在: workspace", result["errors"][0])

    def test_rejects_external_path_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as external:
            root = Path(directory)
            (root / "escape").symlink_to(external, target_is_directory=True)
            for value in ["../escape", external, "escape/asset.yaml"]:
                with self.assertRaises(ValueError):
                    checker.local_path(root, value)

    def test_digest_detects_changed_bytes_and_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / "tool.mjs"
            file.write_text("export const value = 1")
            first = checker.tree_digest(root)
            file.write_text("export const value = 2")
            second = checker.tree_digest(root)
            file.chmod(0o755)
            third = checker.tree_digest(root)
            self.assertNotEqual(first, second)
            self.assertNotEqual(second, third)


if __name__ == "__main__":
    unittest.main()
