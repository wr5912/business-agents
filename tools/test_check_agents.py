from hashlib import sha256
import json
from pathlib import Path
import shutil
import tempfile

import pytest
import yaml

import check_agents as checker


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


CURRENT_HARNESS_FIXTURES = (
    "harness.yaml",
    "harness-optional-field.yaml",
    "harness-asset-build.yaml",
)


@pytest.mark.parametrize(("file", "definition", "invalid"), [
    *((file, "harness", None) for file in CURRENT_HARNESS_FIXTURES),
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
    if file in CURRENT_HARNESS_FIXTURES:
        assert value["schema_version"] == "3.0"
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
    fixture = checker.CONTRACT_PATH.parent / "fixtures/harness.yaml"
    value = yaml.safe_load(fixture.read_text(encoding="utf-8"))
    value["loadable_assets"]["workspace"] = "dsh/workspace"
    with pytest.raises(ValueError, match="workspace"):
        checker.require_asset_contract(value, "harness", fixture.name)


def test_native_home_validates_native_package_layout(tmp_path):
    fixture = checker.CONTRACT_PATH.parent / "fixtures/harness.yaml"
    harness = yaml.safe_load(fixture.read_text(encoding="utf-8"))
    profile = tmp_path / "dsh-home/profiles/web"
    bundle = profile / "harness-bundle"
    name = "test-harness"
    preset = harness["loadable_assets"]["preset_id"]
    base_bundles = ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-web-app", name]
    files = {
        tmp_path / "dsh-home/AGENTS.md": "# Test",
        profile / "package.json": json.dumps({"dependencies": {name: "link:./harness-bundle"},
                                              "dsh": {"profile": {"bundles": base_bundles}}}),
        profile / "cordis.patch.yml": "[]",
        bundle / "package.json": json.dumps({"name": name, "dsh": {"bundle": {"patch": "./cordis.patch.yml"}}}),
        bundle / "cordis.patch.yml": json.dumps([
            {"name": "cordis:include", "config": {"path": f"./presets/{preset}/agent.cordis.yml"}},
        ]),
        bundle / "presets" / preset / "agent.cordis.yml": json.dumps([
            {"name": "@deepseek-ai/dsh-agent-preset", "config": {"id": preset, "plugins": []}},
        ]),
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
    (tmp_path / "dsh-home/workspace").mkdir()
    with pytest.raises(ValueError, match="dsh-home/workspace"):
        checker.validate_native_home(tmp_path, harness)


def test_harness_asset_build_rejects_invalid_digest():
    fixture = checker.CONTRACT_PATH.parent / "fixtures" / "harness-asset-build.yaml"
    value = yaml.safe_load(fixture.read_text(encoding="utf-8"))
    receipt, = value["asset_builds"].values()
    receipt["esm_sha256"] = "invalid"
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
def active_asset(tmp_path):
    root = tmp_path / "business"
    asset = root / "agents/example"
    profile = asset / "dsh-home/profiles/web"
    bundle = profile / "harness-bundle"
    name = "example-harness"
    files = {
        asset / "dsh-home/AGENTS.md": "# 运行规则\n",
        asset / "evaluation.md": "# 验收\n",
        asset / "harness.yaml": yaml.safe_dump({
            "schema_version": "3.0", "agent": {"id": "example"},
            "loadable_assets": {"home": "dsh-home", "profile": "web", "preset_id": "example"},
        }),
        profile / "package.json": json.dumps({
            "dependencies": {name: "link:./harness-bundle"},
            "dsh": {"profile": {"bundles": ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-web-app", name]}},
        }),
        profile / "cordis.patch.yml": "[]\n",
        bundle / "package.json": json.dumps({"name": name, "dsh": {"bundle": {"patch": "./cordis.patch.yml"}}}),
        bundle / "cordis.patch.yml": "- name: '@deepseek-ai/dsh-agent-preset'\n  config: {id: example}\n",
        bundle / "presets/example/agent.cordis.yml": "[]\n",
    }
    for path, content in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    (root / "manifest.yaml").write_text(yaml.safe_dump({
        "schema_version": 1, "agents": [{"agent_id": "example", "status": "active",
                                        "path": "agents/example", "evaluation_path": "agents/example/evaluation.md"}],
    }), encoding="utf-8")
    return root, asset


@pytest.fixture
def variant_assets(active_asset):
    root, parent = active_asset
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

    (variant / "dsh-home/profiles/web/cordis.patch.yml").unlink()
    error = checker.validate(root)["errors"]
    assert len(error) == 1
    assert "variants/VAR-example-low" in error[0] and "dsh-home/profiles/web/cordis.patch.yml" in error[0]
    assert checker.validate_harness(parent, "example", "active") > 0


@pytest.mark.parametrize("variant", [False, True])
def test_current_assets_reject_legacy_contract_and_home(variant_assets, variant):
    root, main, draft, _ = variant_assets
    candidate = draft if variant else main
    path = candidate / "harness.yaml"
    current = path.read_text(encoding="utf-8")
    harness = yaml.safe_load(current)

    harness["schema_version"] = "2.0"
    harness["loadable_assets"]["home"] = "dsh"
    path.write_text(yaml.safe_dump(harness), encoding="utf-8")
    assert "harness.yaml#/schema_version" in checker.validate(root)["errors"][0]

    harness["schema_version"] = "3.0"
    path.write_text(yaml.safe_dump(harness), encoding="utf-8")
    assert "harness.yaml#/loadable_assets/home" in checker.validate(root)["errors"][0]

    path.write_text(current, encoding="utf-8")
    (candidate / "dsh").mkdir()
    assert "资产根包含旧 DSH 路径 dsh/" in checker.validate(root)["errors"][0]
    (candidate / "dsh").rmdir()
    assert checker.validate(root)["valid"]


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
    def test_current_native_harness_load_paths(self, active_asset):
        root, asset = active_asset
        manifest_path = root / "manifest.yaml"
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        clean = checker.validate(root)
        assert clean["valid"]
        assert clean["agent_count"] == clean["asset_count"]
        assert "version_count" not in clean

        plugins = asset / "dsh-home/profiles/web/harness-bundle/plugins"
        cache = plugins / "__pycache__"
        cache.mkdir(parents=True)
        (cache / "helper.cpython-310.pyc").write_bytes(b"generated cache")
        after_python = checker.validate(root)
        assert after_python["valid"]
        assert after_python["file_count"] == clean["file_count"]
        credential_names = [".env", ".env.lab", ".credentials.yaml", "models.llm-api-key",
                            "private.key", "certificate.pem", "service.token", "service.secret", "credentials.json"]
        for name in credential_names:
            (plugins / name).write_text("synthetic-credential-fixture")
        with_credentials = checker.validate(root)
        assert with_credentials["valid"], with_credentials["errors"]
        assert with_credentials["file_count"] == clean["file_count"] + len(credential_names)
        state = plugins / "local.sqlite"
        state.write_text("fixture")
        invalid = checker.validate(root)
        assert not invalid["valid"]
        assert state.relative_to(asset).as_posix() in " ".join(invalid["errors"])
        state.unlink()

        (asset.parent / "versions").mkdir()
        result = checker.validate(root)
        assert not result["valid"]
        assert any("禁止保留特性分支目录" in error for error in result["errors"])
        (asset.parent / "versions").rmdir()
        manifest["agents"][0]["versions"] = []
        manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
        result = checker.validate(root)
        assert not result["valid"]
        assert any("未知字段 versions" in error for error in result["errors"])
        manifest["agents"][0].pop("versions")
        manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

        (asset / "dsh-home/AGENTS.md").rename(asset / "AGENTS.md")
        result = checker.validate(root)
        assert not result["valid"]
        assert "原生 DSH HOME 缺少入口: dsh-home/AGENTS.md" in result["errors"][0]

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

    def test_release_manifest_rejects_duplicate_agent_inventory(self, active_asset):
        root, _ = active_asset
        (root / "release-manifest.yaml").write_text(yaml.safe_dump({
            "schema_version": 2, "kind": "BusinessAgentReleaseManifest",
            "source_contract": "business:<agent-id>@<commit>", "active_agent_ids": ["example"],
            "include": ["harness.yaml"], "forbidden_names": ["tests"], "forbidden_suffixes": [".key"],
        }), encoding="utf-8")
        result = checker.validate(root)
        assert not result["valid"]
        assert any("未知字段 active_agent_ids" in error for error in result["errors"])

    def test_active_agent_requires_evaluation_source(self, active_asset):
        root, asset = active_asset
        (asset / "evaluation.md").unlink()
        result = checker.validate(root)
        assert not result["valid"]
        assert any("evaluation_path 不存在" in error for error in result["errors"])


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
