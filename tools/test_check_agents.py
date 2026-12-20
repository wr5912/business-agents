import pytest
import importlib.util
from hashlib import sha256
import json
from pathlib import Path
import shutil
import tempfile


import yaml


spec = importlib.util.spec_from_file_location("checker", Path(__file__).with_name("check_agents.py"))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


@pytest.fixture
def staged_plugins(tmp_path):
    staged, source = tmp_path / "snapshot", tmp_path / "source"
    plugin_dir = Path("dsh-home/profiles/web/harness-bundle/plugins")
    mounted, origin = staged / plugin_dir, source / plugin_dir
    mounted.mkdir(parents=True)
    origin.mkdir(parents=True)
    content = b"export const name = 'fixture'\n"
    (origin / "example.mjs").write_bytes(content)
    (mounted / "SHA256SUMS").write_text(f"{sha256(content).hexdigest()}  example.mjs\n")
    (mounted / "artifacts.json").write_text(json.dumps({"schemaVersion": 1, "groups": [
        {"checksums": (plugin_dir / "SHA256SUMS").as_posix(), "files": ["example.mjs"]},
    ]}))
    return staged, mounted, source, origin


def test_staged_artifact_restores_only_the_locked_bytes(staged_plugins):
    staged, mounted, source, origin = staged_plugins
    checker.restore_staged_artifacts(staged, mounted, source)
    assert (mounted / "example.mjs").read_bytes() == (origin / "example.mjs").read_bytes()


@pytest.mark.parametrize("linked", [False, True])
def test_staged_artifact_rejects_changed_or_linked_bytes(staged_plugins, linked):
    staged, mounted, source, origin = staged_plugins
    artifact = origin / "example.mjs"
    if linked:
        actual = origin / "equivalent.mjs"
        artifact.rename(actual)
        artifact.symlink_to(actual)
    else:
        artifact.write_text("export const name = 'uncommitted version'\n")
    with pytest.raises(ValueError, match="制品未准备" if linked else "与暂存摘要不符"):
        checker.restore_staged_artifacts(staged, mounted, source)


@pytest.mark.parametrize(("file", "definition", "invalid"), [
    ("harness.yaml", "harness", None),
    ("harness-native-home.yaml", "harness", None),
    ("harness-optional-field.yaml", "harness", None),
    ("harness-asset-build.yaml", "harness", None),
    ("harness-invalid-unknown-field.yaml", "harness", "undeclared_label"),
    ("harness-invalid-type.yaml", "harness", "credential_environment_keys"),
    ("manifest.yaml", "manifest", None),
    ("manifest-home-example.yaml", "manifest", None),
    ("manifest-invalid-status.yaml", "manifest", "status"),
    ("release-manifest.yaml", "releaseManifest", None),
    ("release-manifest-invalid-path.yaml", "releaseManifest", "include"),
    ("variant-registration.json", "variantRegistration", None),
])
def test_asset_contract_fixtures(file, definition, invalid):
    fixture = checker.CONTRACT_PATH.parent / "fixtures" / file
    value = yaml.safe_load(fixture.read_text(encoding="utf-8"))
    if invalid is None:
        checker.require_asset_contract(value, definition, file)
    else:
        with pytest.raises(ValueError, match=invalid):
            checker.require_asset_contract(value, definition, file)


def test_asset_validation_error_omits_value():
    manifest = {
        "schema_version": 1,
        "agents": [{"agent_id": "sample", "path": "agents/sample", "status": "temporary-value"}],
    }
    with pytest.raises(ValueError, match="manifest.yaml#/agents/0/status") as failure:
        checker.require_asset_contract(manifest, "manifest", "manifest.yaml")
    assert "temporary-value" not in str(failure.value)


def test_native_home_rejects_legacy_loadable_paths():
    fixture = checker.CONTRACT_PATH.parent / "fixtures/harness-native-home.yaml"
    value = yaml.safe_load(fixture.read_text(encoding="utf-8"))
    value["loadable_assets"]["workspace"] = "dsh/workspace"
    with pytest.raises(ValueError, match="workspace"):
        checker.require_asset_contract(value, "harness", fixture.name)


def test_native_home_validates_native_package_layout(tmp_path):
    fixture = checker.CONTRACT_PATH.parent / "fixtures/harness-native-home.yaml"
    harness = yaml.safe_load(fixture.read_text(encoding="utf-8"))
    profile = tmp_path / "dsh/profiles/web"
    bundle = profile / "harness-bundle"
    name = "test-harness"
    files = {
        tmp_path / "dsh/AGENTS.md": "# Test",
        profile / "package.json": json.dumps({"dependencies": {name: "link:./harness-bundle"},
                                              "dsh": {"profile": {"bundles": [name]}}}),
        profile / "cordis.patch.yml": "[]",
        bundle / "package.json": json.dumps({"name": name, "dsh": {"bundle": {"patch": "./cordis.patch.yml"}}}),
        bundle / "cordis.patch.yml": "[]",
        bundle / "presets" / harness["loadable_assets"]["preset_id"] / "agent.cordis.yml": "[]",
    }
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    if guard := harness["loadable_assets"].get("guard"):
        path = bundle / "plugins" / guard
        path.parent.mkdir(parents=True)
        path.touch()
    (tmp_path / "project").mkdir()
    checker.validate_native_home(tmp_path, harness)
    (tmp_path / "dsh/workspace").mkdir()
    with pytest.raises(ValueError, match="dsh/workspace"):
        checker.validate_native_home(tmp_path, harness)


def test_harness_asset_build_rejects_invalid_digest():
    fixture = checker.CONTRACT_PATH.parent / "fixtures" / "harness-asset-build.yaml"
    value = yaml.safe_load(fixture.read_text(encoding="utf-8"))
    value["asset_builds"]["dsh/managed/example.ts"]["esm_sha256"] = "invalid"
    with pytest.raises(ValueError, match="esm_sha256"):
        checker.require_asset_contract(value, "harness", fixture.name)


@pytest.mark.parametrize(("field", "value"), [
    ("id", "../VAR-other"),
    ("agent_id", "other/VAR-1"),
    ("parent_commit", "main"),
    ("source_commit", "b" * 40 + "\n"),
    ("compute_tier", "large"),
    ("variant_name", "   "),
    ("asset_root", "agents/other"),
])
def test_variant_contract_rejects_invalid_registration(field, value):
    fixture = checker.CONTRACT_PATH.parent / "fixtures/variant-registration.json"
    record = json.loads(fixture.read_text(encoding="utf-8"))
    record[field] = value
    with pytest.raises(ValueError, match=field):
        checker.require_asset_contract(record, "variantRegistration", "variant.json")


@pytest.fixture
def variant_assets(tmp_path):
    root = tmp_path / "business"
    parent = root / "agents/example"
    for name in ("workspace", "managed", "presets/example"):
        (parent / "dsh" / name).mkdir(parents=True)
    for path in ("dsh/workspace/AGENTS.md", "dsh/managed/example.patch.yml",
                 "dsh/presets/example/agent.cordis.yml", "evaluation.md"):
        (parent / path).write_text("[]\n", encoding="utf-8")
    (parent / "harness.yaml").write_text(yaml.safe_dump({
        "schema_version": "1.0", "agent": {"id": "example"}, "loadable_assets": {
            "workspace": "dsh/workspace", "managed_root": "dsh/managed", "preset_root": "dsh/presets",
            "preset_id": "example", "profile_patch": "dsh/managed/example.patch.yml",
        },
    }), encoding="utf-8")
    (root / "manifest.yaml").write_text(yaml.safe_dump({
        "schema_version": 1, "agents": [{"agent_id": "example", "status": "active",
                                        "path": "agents/example", "evaluation_path": "agents/example/evaluation.md"}],
    }), encoding="utf-8")
    variant = parent / "variants/VAR-example-low"
    shutil.copytree(parent, variant, ignore=shutil.ignore_patterns("variants"))
    fixture = checker.CONTRACT_PATH.parent / "fixtures/variant-registration.json"
    return root, parent, variant, json.loads(fixture.read_text(encoding="utf-8"))


def test_variant_validates_outside_parent_assets_and_accepts_frozen_draft(variant_assets):
    root, parent, variant, record = variant_assets
    draft = checker.validate(root)
    assert draft["valid"], draft["errors"]
    assert draft["asset_count"] == 2
    assert draft["file_count"] == 2 * checker.validate_harness(parent, "example", "active")

    (variant / "variant.json").write_text(json.dumps(record), encoding="utf-8")
    assert checker.validate(root) == draft

    (variant / "dsh/managed/example.patch.yml").unlink()
    error = checker.validate(root)["errors"]
    assert len(error) == 1
    assert "variants/VAR-example-low" in error[0] and "profile_patch" in error[0]
    assert checker.validate_harness(parent, "example", "active") > 0


@pytest.mark.parametrize(("field", "value"), [
    ("agent_id", "another"),
    ("id", "VAR-another"),
    ("variant_name", " 有多余空白 "),
    ("source_commit", "a" * 40),
])
def test_variant_registration_belongs_to_its_parent_and_directory(variant_assets, field, value):
    root, _, variant, record = variant_assets
    record[field] = value
    (variant / "variant.json").write_text(json.dumps(record), encoding="utf-8")
    assert not checker.validate(root)["valid"]


def test_variant_harness_and_links_have_separate_validation(variant_assets):
    root, parent, variant, _ = variant_assets
    (variant / "harness.yaml").write_text((parent / "harness.yaml").read_text().replace(
        "id: example", "id: another", 1), encoding="utf-8")
    assert "Harness 与所属智能体身份" in checker.validate(root)["errors"][0]
    shutil.rmtree(variant)
    variant.symlink_to(parent, target_is_directory=True)
    assert "普通目录" in checker.validate(root)["errors"][0]


def test_home_example_owner_must_be_active(tmp_path):
    (tmp_path / "agents").mkdir()
    path = checker.CONTRACT_PATH.parent / "fixtures" / "manifest-home-example.yaml"
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    manifest["agents"] = []
    (tmp_path / "manifest.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    errors = checker.validate(tmp_path)["errors"]
    assert errors == ["manifest.yaml#/home_example/agent_id 必须指向 active Agent"]


class TestPath:
    def test_harness_load_paths_survive_migration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            asset = root / "agents/example"
            for name in ["workspace", "managed", "presets/example"]:
                (asset / "dsh" / name).mkdir(parents=True)
            (asset / "dsh/workspace/AGENTS.md").write_text("运行规则")
            (asset / "evaluation.md").write_text("# 验收\n")
            (asset / "dsh/presets/example/agent.cordis.yml").write_text("[]")
            (asset / "dsh/managed/example.patch.yml").write_text("[]")
            harness = {"schema_version": "1.0", "agent": {"id": "example"}, "loadable_assets": {
                "workspace": "dsh/workspace", "managed_root": "dsh/managed",
                "preset_root": "dsh/presets", "preset_id": "example",
                "profile_patch": "dsh/managed/example.patch.yml"}}
            (asset / "harness.yaml").write_text(yaml.safe_dump(harness))
            manifest = {"schema_version": 1, "agents": [{"agent_id": "example", "status": "active",
                        "path": "agents/example", "evaluation_path": "agents/example/evaluation.md"}]}
            (root / "manifest.yaml").write_text(yaml.safe_dump(manifest))
            clean = checker.validate(root)
            assert (clean["valid"])
            assert (clean["agent_count"]) == (clean["asset_count"])
            assert ("version_count") not in (clean)
            cache = asset / "dsh/managed/__pycache__"
            cache.mkdir()
            (cache / "helper.cpython-310.pyc").write_bytes(b"generated cache")
            after_python = checker.validate(root)
            assert after_python["valid"]
            assert after_python["file_count"] == clean["file_count"]
            credential_names = [".env", ".env.lab", ".credentials.yaml", "models.llm-api-key",
                                "private.key", "certificate.pem", "service.token", "service.secret", "credentials.json"]
            for name in credential_names:
                (asset / "dsh/managed" / name).write_text("synthetic-credential-fixture")
            with_credentials = checker.validate(root)
            assert with_credentials["valid"], with_credentials["errors"]
            assert with_credentials["file_count"] == clean["file_count"] + len(credential_names)
            state = asset / "dsh/managed/local.sqlite"
            state.write_text("fixture")
            invalid = checker.validate(root)
            assert not invalid["valid"]
            assert "dsh/managed/local.sqlite" in " ".join(invalid["errors"])
            state.unlink()
            (asset.parent / "versions").mkdir()
            result = checker.validate(root)
            assert not (result["valid"])
            assert (any("禁止保留特性分支目录" in error for error in result["errors"]))
            (asset.parent / "versions").rmdir()
            manifest["agents"][0]["versions"] = []
            (root / "manifest.yaml").write_text(yaml.safe_dump(manifest))
            result = checker.validate(root)
            assert not (result["valid"])
            assert any("未知字段 versions" in error for error in result["errors"])
            manifest["agents"][0].pop("versions")
            (root / "manifest.yaml").write_text(yaml.safe_dump(manifest))
            (asset / "dsh/workspace").rename(asset / "workspace")
            result = checker.validate(root)
            assert not (result["valid"])
            assert ("装载目录不存在: workspace") in (result["errors"][0])

    def test_rejects_external_path_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as external:
            root = Path(directory)
            (root / "escape").symlink_to(external, target_is_directory=True)
            for value in ["../escape", external, "escape/asset.yaml"]:
                with pytest.raises(ValueError):
                    checker.local_path(root, value)

    def test_unlisted_agent_without_metadata_is_discovered(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "agents/unlisted").mkdir(parents=True)
            (root / "manifest.yaml").write_text("schema_version: 1\nagents: []\n")
            assert not (checker.validate(root)["valid"])

    def test_active_only_ignores_inactive_runtime_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "agents/retained-test").mkdir(parents=True)
            (root / "manifest.yaml").write_text(yaml.safe_dump({"schema_version": 1, "agents": [{
                "agent_id": "retained-test", "status": "inactive", "path": "agents/retained-test",
            }]}))
            assert checker.validate(root, active_only=True)["valid"]
            assert not checker.validate(root)["valid"]

    def test_accepts_only_labeled_ephemeral_runtime_asset(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            asset = root / "agents/zz-test-a0123456789bcdef"
            asset.mkdir(parents=True)
            (root / "manifest.yaml").write_text("schema_version: 1\nagents: []\n")
            (asset / "harness.yaml").write_text("agent: {retention: ephemeral}\n")
            assert checker.validate(root)["valid"]
            (asset / "harness.yaml").write_text("agent: {}\n")
            assert not checker.validate(root)["valid"]

    def test_release_manifest_matches_active_agents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            asset = root / "agents/example"
            for name in ["workspace", "managed", "presets/example"]:
                (asset / "dsh" / name).mkdir(parents=True)
            (asset / "dsh/workspace/AGENTS.md").write_text("运行规则")
            (asset / "evaluation.md").write_text("# 验收\n")
            (asset / "dsh/presets/example/agent.cordis.yml").write_text("[]")
            (asset / "dsh/managed/example.patch.yml").write_text("[]")
            (asset / "harness.yaml").write_text(yaml.safe_dump({"schema_version": "1.0", "agent": {"id": "example"}, "loadable_assets": {
                "workspace": "dsh/workspace", "managed_root": "dsh/managed", "preset_root": "dsh/presets",
                "preset_id": "example", "profile_patch": "dsh/managed/example.patch.yml"}}))
            (root / "manifest.yaml").write_text(yaml.safe_dump({"schema_version": 1, "agents": [{
                "agent_id": "example", "status": "active", "path": "agents/example",
                "evaluation_path": "agents/example/evaluation.md"}]}))
            (root / "release-manifest.yaml").write_text(yaml.safe_dump({
                "schema_version": 1, "kind": "BusinessAgentReleaseManifest",
                "source_contract": "business:<agent-id>@<commit>", "active_agent_ids": ["other"],
                "include": ["harness.yaml"], "forbidden_names": ["tests"], "forbidden_suffixes": [".key"]}))
            result = checker.validate(root)
            assert not (result["valid"])
            assert ("active_agent_ids 必须与 manifest.yaml") in (" ".join(result["errors"]))

    def test_active_agent_requires_evaluation_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            asset = root / "agents/example"
            for name in ["workspace", "managed", "presets/example"]:
                (asset / "dsh" / name).mkdir(parents=True)
            (asset / "dsh/workspace/AGENTS.md").write_text("运行规则")
            (asset / "dsh/presets/example/agent.cordis.yml").write_text("[]")
            (asset / "dsh/managed/example.patch.yml").write_text("[]")
            (asset / "harness.yaml").write_text(yaml.safe_dump({"schema_version": "1.0", "agent": {"id": "example"}, "loadable_assets": {
                "workspace": "dsh/workspace", "managed_root": "dsh/managed", "preset_root": "dsh/presets",
                "preset_id": "example", "profile_patch": "dsh/managed/example.patch.yml"}}))
            (root / "manifest.yaml").write_text(yaml.safe_dump({"schema_version": 1, "agents": [{
                "agent_id": "example", "status": "active", "path": "agents/example",
                "evaluation_path": "agents/example/evaluation.md"}]}))
            result = checker.validate(root)
            assert not (result["valid"])
            assert ("evaluation_path 不存在") in (" ".join(result["errors"]))

def test_active_v3_structural_check_reads_native_yaml(tmp_path):
    loadable = {"home": "dsh-home", "profile": "web", "preset_id": "sample"}
    harness = {"schema_version": "3.0", "loadable_assets": loadable}
    home = tmp_path / "dsh-home"
    profile = home / "profiles/web"
    bundle = profile / "harness-bundle"
    name, external = "@hep/sample", "pinned-extra"
    packages = ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-web-app", name, external]
    dependencies = {name: "link:./harness-bundle", external: "github:example/extra#" + "a" * 40}

    def write(path, text):
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(text, encoding="utf-8")

    def package(selected):
        write(profile / "package.json", json.dumps({"dependencies": dependencies,
            "dsh": {"profile": {"bundles": selected}}}))

    package(packages)
    write(home / "AGENTS.md", "# Sample")
    write(profile / "cordis.patch.yml", "- id: sample\n  config: {enabled: !!js flag}\n")
    write(bundle / "package.json", json.dumps({"name": name, "dsh": {"bundle": {"patch": "./cordis.patch.yml"}}}))
    patch = bundle / "cordis.patch.yml"
    registration = "- name: '@deepseek-ai/dsh-agent-preset'\n  config: {id: sample}\n"
    write(patch, registration)
    preset = bundle / "presets/sample/agent.cordis.yml"
    write(preset, "[]")
    dependency = bundle / "plugins" / external / "package.json"
    write(dependency, "{}")
    checker.validate_native_home(tmp_path, harness)

    for selected in [packages[1:], [*packages, name]]:
        package(selected)
        with pytest.raises(ValueError, match="Base|Bundle|harness-bundle"):
            checker.validate_native_home(tmp_path, harness)
    package(packages)

    for replacement, error in [("- invalid: [", "YAML"),
            (registration + "- name: /var/lib/dsh/profiles/web/harness-bundle/plugins/missing.mjs\n", "装配文件"),
            ("[]", "未启用 Preset")]:
        write(patch, replacement)
        with pytest.raises(ValueError, match=error):
            checker.validate_native_home(tmp_path, harness)
    write(patch, registration)
    write(preset, "invalid: [")
    with pytest.raises(ValueError, match="YAML"):
        checker.validate_native_home(tmp_path, harness)
    write(preset, "- name: file:///opt/dsh/packages/preset/persona/lib/index.js\n  disabled: true\n")
    checker.validate_native_home(tmp_path, harness)
    with pytest.raises(ValueError, match="DSH 公开包入口"):
        checker.validate_native_home(tmp_path, harness, public_plugins=True)
    write(preset, "- name: '@deepseek-ai/dsh-persona'\n")
    checker.validate_native_home(tmp_path, harness, public_plugins=True)

    dependency.unlink()
    with pytest.raises(ValueError, match="装配文件"):
        checker.validate_native_home(tmp_path, harness)
    write(dependency, "{}")
    harness["role_instructions"] = {"unregistered": "unregistered.md"}
    with pytest.raises(ValueError, match="未启用 Preset"):
        checker.validate_native_home(tmp_path, harness)
