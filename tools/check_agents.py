#!/usr/bin/env python3
"""检查业务源码目录与装载声明，不执行被检查资产。"""

import argparse
from functools import cache
import json
import os
from pathlib import Path
import re
import sys

import yaml
from hep_check import snapshot_parent
from native_profile import restore_staged_artifacts, verify_native_wiring


CONTRACT_PATH = Path(__file__).resolve().parents[1] / "contract" / "asset-contract.v1.schema.json"
VARIANT_ID = re.compile(r"VAR-[A-Za-z0-9][A-Za-z0-9_-]{0,90}")


@cache
def asset_validators(major=1):
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
    except ImportError as exc:
        raise ValueError("缺少业务资产合同检查依赖，请按 tools/requirements-check.txt 准备 Python 环境") from exc

    path = CONTRACT_PATH.with_name(f"asset-contract.v{major}.schema.json")
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    registry = Registry().with_resource(schema["$id"], Resource.from_contents(schema))
    return {
        name: Draft202012Validator({"$ref": f"{schema['$id']}#/$defs/{name}"}, registry=registry)
        for name in ("harness", "manifest", "releaseManifest", "variantRegistration")
        if name in schema["$defs"]
    }


def require_asset_contract(document, name, path):
    version = document.get("schema_version") if name == "harness" and isinstance(document, dict) else None
    major = {"2.0": 2, "3.0": 3}.get(version, 1)
    error = next(asset_validators(major)[name].iter_errors(document), None)
    if error is None:
        return
    pointer = "/".join(str(part).replace("~", "~0").replace("/", "~1") for part in error.absolute_path)
    location = f"{path}#/{pointer}" if pointer else str(path)
    if error.validator == "required":
        missing = set(error.validator_value) - error.instance.keys()
        reason = f"缺少字段 {', '.join(sorted(missing))}"
    elif error.validator == "additionalProperties":
        extra = error.instance.keys() - error.schema.get("properties", {}).keys()
        reason = f"未知字段 {', '.join(sorted(str(key) for key in extra))}"
    else:
        reason = f"字段不满足 {error.validator} 约束"
    raise ValueError(f"{location}: {reason}")


def local_path(root, relative):
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise ValueError("路径必须是非空 POSIX 相对路径")
    value = Path(relative)
    if value.is_absolute() or ".." in value.parts:
        raise ValueError("路径不得越过资产根")
    target = root / value
    if target.is_symlink():
        raise ValueError("路径不得通过链接越过资产根")
    try:
        target.resolve().relative_to(root.resolve())
    except ValueError:
        raise ValueError("路径不得通过链接越过资产根")
    return target


def ephemeral_asset(path):
    if not re.fullmatch(r"zz-test-[0-9a-f]{16}", path.name) or path.is_symlink():
        return False
    try:
        harness = yaml.safe_load(local_path(path, "harness.yaml").read_text())
        return harness.get("agent", {}).get("retention") == "ephemeral"
    except (OSError, ValueError, yaml.YAMLError, AttributeError):
        return False


def harness_files(candidate, excluded=()):
    def walk(directory):
        for path in sorted(directory.iterdir()):
            if directory == candidate and path.name in excluded:
                continue
            if path.is_symlink():
                raise ValueError(f"运行资产中不允许符号链接: {path.relative_to(candidate).as_posix()}")
            # 与打包器相同，解释器生成缓存不属于 Harness 文件。
            if path.name == "__pycache__":
                continue
            if path.name in {"node_modules", ".git"} or path.name.endswith((".sqlite", ".sqlite3")):
                raise ValueError(f"运行资产含本地依赖或状态文件: {path.relative_to(candidate).as_posix()}")
            if path.is_dir():
                yield from walk(path)
            elif path.is_file():
                yield path

    return walk(candidate)


def validate_native_home(candidate, harness, *, public_plugins=False, artifact_source=None):
    loading = harness["loadable_assets"]
    home = local_path(candidate, loading["home"])
    for name in ("workspace", "managed", "presets"):
        if (home / name).exists() or (home / name).is_symlink():
            raise ValueError(f"原生 DSH HOME 含旧目录: {home.name}/{name}")
    profile = home / "profiles" / loading["profile"]
    bundle = profile / "harness-bundle"
    if artifact_source is not None:
        restore_staged_artifacts(candidate, bundle / "plugins", artifact_source)
    files = [home / "AGENTS.md", profile / "package.json", profile / "cordis.patch.yml",
             bundle / "package.json", bundle / "cordis.patch.yml",
             bundle / "presets" / loading["preset_id"] / "agent.cordis.yml"]
    if "guard" in loading:
        files.append(local_path(bundle / "plugins", loading["guard"]))
    for path in files:
        relative = path.relative_to(candidate).as_posix()
        if not local_path(candidate, relative).is_file():
            raise ValueError(f"原生 DSH HOME 缺少入口: {relative}")
    profile_manifest = json.loads((profile / "package.json").read_text(encoding="utf-8"))
    bundle_manifest = json.loads((bundle / "package.json").read_text(encoding="utf-8"))
    if not isinstance(profile_manifest, dict) or not isinstance(bundle_manifest, dict):
        raise ValueError("原生 Profile 和 Bundle 的 package.json 必须是对象")
    name = bundle_manifest.get("name")
    dependencies = profile_manifest.get("dependencies", {})
    profile_dsh = profile_manifest.get("dsh")
    bundle_dsh = bundle_manifest.get("dsh")
    profile_config = profile_dsh.get("profile") if isinstance(profile_dsh, dict) else None
    bundle_config = bundle_dsh.get("bundle") if isinstance(bundle_dsh, dict) else None
    bundles = profile_config.get("bundles") if isinstance(profile_config, dict) else None
    if not isinstance(name, str) or not re.fullmatch(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*", name) \
            or not isinstance(dependencies, dict) or dependencies.get(name) != "link:./harness-bundle" \
            or not isinstance(bundles, list) or bundles.count(name) != 1:
        raise ValueError("原生 Profile 必须装载一次本地 harness-bundle")
    if not isinstance(bundle_config, dict) or bundle_config.get("patch") != "./cordis.patch.yml":
        raise ValueError("harness-bundle 必须声明 dsh.bundle.patch 为 ./cordis.patch.yml")
    def plain_file(path):
        resolved = local_path(candidate, path.relative_to(candidate).as_posix())
        if not resolved.is_file():
            raise ValueError(f"原生 DSH HOME 缺少装配文件: {resolved.relative_to(candidate)}")
        return resolved

    verify_native_wiring(harness, profile, bundle, bundles, dependencies, name, plain_file, public_plugins=public_plugins)
    if "project_workspace" in harness and not local_path(candidate, "project").is_dir():
        raise ValueError("业务工作目录缺少 project/ 种子")


def validate_harness(candidate, aid, status, *, variant=False, artifact_source=None):
    harness = yaml.safe_load(local_path(candidate, "harness.yaml").read_text(encoding="utf-8"))
    require_asset_contract(harness, "harness", "harness.yaml")
    if harness["agent"]["id"] != aid:
        raise ValueError("Harness 与所属智能体身份不一致")
    asset_status = harness["agent"].get("asset_status")
    if asset_status is not None and asset_status != status:
        raise ValueError("Harness asset_status 必须与 manifest.status 一致")
    if harness["schema_version"] in {"2.0", "3.0"}:
        validate_native_home(candidate, harness, public_plugins=status == "active" and not variant,
                             artifact_source=artifact_source)
    else:
        validate_legacy_home(candidate, harness["loadable_assets"])
    return sum(1 for _ in harness_files(candidate, ("variant.json",) if variant else ("variants",)))


def validate_legacy_home(candidate, loading):
    for key in ("workspace", "preset_root", "managed_root"):
        if not local_path(candidate, loading[key]).is_dir():
            raise ValueError(f"装载目录不存在: {key}")
    for key in ("profile_patch", "profile_manifest"):
        if key in loading and not local_path(candidate, loading[key]).is_file():
            raise ValueError(f"装载文件不存在: {key}")
    preset = loading.get("preset_file", loading["preset_id"] + "/agent.cordis.yml")
    if not local_path(local_path(candidate, loading["preset_root"]), preset).is_file():
        raise ValueError("Preset 入口不存在")
    if "guard" in loading and not local_path(local_path(candidate, loading["managed_root"]), loading["guard"]).is_file():
        raise ValueError("Guard 入口不存在")
    if not local_path(local_path(candidate, loading["workspace"]), "AGENTS.md").is_file():
        raise ValueError("运行工作区缺少 AGENTS.md")


def validate_variant(candidate, aid, status, *, artifact_source=None):
    if candidate.is_symlink() or not candidate.is_dir() or not VARIANT_ID.fullmatch(candidate.name):
        raise ValueError("变体须使用 VAR- 编号和普通目录")
    if (candidate / "variants").exists() or (candidate / "variants").is_symlink():
        raise ValueError("变体资产根下不能再定义变体")
    record_path = local_path(candidate, "variant.json")
    if record_path.exists():
        if not record_path.is_file():
            raise ValueError("variant.json 须为普通文件")
        record = json.loads(record_path.read_text(encoding="utf-8"))
        require_asset_contract(record, "variantRegistration", record_path.name)
        if record["agent_id"] != aid or record["id"] != candidate.name:
            raise ValueError("variant.json 的所属智能体或变体编号与目录不一致")
        if record["variant_name"].strip() != record["variant_name"]:
            raise ValueError("variant.json 的变体名称首尾须无空白")
        if record["parent_commit"] == record["source_commit"]:
            raise ValueError("变体和父版须使用不同的 Git 提交")
    # 登记文件在首次冻结提交之后保存。尚未登记的目录也须满足原生 Harness 合同。
    return validate_harness(candidate, aid, status, variant=True, artifact_source=artifact_source)


def validate_evaluation(root, agent):
    aid, status = agent["agent_id"], agent["status"]
    evaluation_path = agent.get("evaluation_path")
    if status == "active":
        if evaluation_path != f"agents/{aid}/evaluation.md":
            return f"{aid}: active Agent 必须声明 evaluation_path"
        if not local_path(root, evaluation_path).is_file():
            return f"{aid}: evaluation_path 不存在"
    elif evaluation_path is not None:
        try:
            if not local_path(root, evaluation_path).is_file():
                return f"{aid}: evaluation_path 不存在"
        except ValueError as exc:
            return f"{aid}: evaluation_path 无效: {exc}"
    return None


def validate_agent_assets(root, agent, errors, *, artifact_source=None):
    aid, status = agent["agent_id"], agent["status"]
    files = 0
    try:
        candidate = local_path(root, agent["path"])
        source = artifact_source / agent["path"] if artifact_source is not None else None
        files = validate_harness(candidate, aid, status, artifact_source=source)
        variants = local_path(candidate, "variants")
        if not variants.exists():
            return 1, files
        if not variants.is_dir():
            raise ValueError("variants 须为普通目录")
    except (KeyError, ValueError, OSError, yaml.YAMLError) as exc:
        errors.append(f"{aid} ({agent['path']}): {exc}")
        return 1, files

    assets = 1
    for variant in sorted(variants.iterdir()):
        assets += 1
        try:
            source = artifact_source / variant.relative_to(root) if artifact_source is not None else None
            files += validate_variant(variant, aid, status, artifact_source=source)
        except (KeyError, ValueError, OSError, yaml.YAMLError) as exc:
            errors.append(f"{aid} ({variant.relative_to(root).as_posix()}): {exc}")
    return assets, files


def validate(root, *, active_only=False, artifact_source=None):
    errors = []
    manifest = yaml.safe_load((root / "manifest.yaml").read_text(encoding="utf-8"))
    try:
        require_asset_contract(manifest, "manifest", "manifest.yaml")
    except ValueError as exc:
        return {"valid": False, "agent_count": 0, "asset_count": 0, "file_count": 0, "errors": [str(exc)]}
    expected_active = {item["agent_id"] for item in manifest["agents"] if item["status"] == "active"}
    example = manifest.get("home_example")
    if example is not None and example["agent_id"] not in expected_active:
        errors.append("manifest.yaml#/home_example/agent_id 必须指向 active Agent")
    ids = set()
    assets = 0
    files = 0
    release_path = root / "release-manifest.yaml"
    release = None
    if release_path.is_file():
        try:
            release = yaml.safe_load(release_path.read_text(encoding="utf-8"))
            require_asset_contract(release, "releaseManifest", release_path.name)
        except (OSError, ValueError, yaml.YAMLError) as exc:
            errors.append(str(exc))
            release = None
    version_dirs = sorted(
        path for path in (root / "agents").rglob("versions")
        if path.is_dir()
    )
    if version_dirs:
        errors.extend(
            f"禁止保留特性分支目录: {path.relative_to(root).as_posix()}"
            for path in version_dirs
        )
    for agent in manifest["agents"]:
        aid = agent["agent_id"]
        if aid in ids:
            errors.append(f"重复 agent_id: {aid}")
            continue
        ids.add(aid)
        status = agent["status"]
        if agent["path"] != f"agents/{aid}":
            errors.append(f"{aid}: 主资产路径与 Agent 身份不一致")
        if active_only and status != "active":
            continue
        evaluation_error = validate_evaluation(root, agent)
        if evaluation_error is not None:
            errors.append(evaluation_error)
        agent_assets, agent_files = validate_agent_assets(root, agent, errors, artifact_source=artifact_source)
        assets += agent_assets
        files += agent_files
    discovered = {p.name for p in (root / "agents").iterdir() if p.is_dir() and not ephemeral_asset(p)}
    if discovered != ids:
        errors.append("manifest.yaml 未完整列出所有 Agent")
    if release is not None:
        if set(release.get("active_agent_ids") or []) != expected_active:
            errors.append("release-manifest.yaml active_agent_ids 必须与 manifest.yaml 的 active Agent 完全一致")
    return {"valid": not errors, "agent_count": len(ids), "asset_count": assets,
            "file_count": files, "errors": errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--active-only", action="store_true", help="只核验 active Agent 的 Harness 装载文件")
    parser.add_argument("--artifact-source", type=Path, help="使用工作树中已准备制品补全 Git 暂存快照")
    args = parser.parse_args()
    try:
        root = args.root.resolve(strict=True)
        source = args.artifact_source.resolve(strict=True) if args.artifact_source is not None else None
        if source is not None:
            temporary = snapshot_parent(source, os.environ.get("TMPDIR", ""))
            if (source != Path.cwd().resolve() or root != Path(__file__).resolve().parents[1]
                    or root.parent != temporary or not root.name.startswith("hep-business-index-")):
                raise ValueError("制品只可投影到本业务仓的 Git 暂存快照")
        report = validate(root, active_only=args.active_only, artifact_source=source)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        report = {"valid": False, "errors": [str(exc)]}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
