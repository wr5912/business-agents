#!/usr/bin/env python3
"""检查业务源码目录与装载声明，不执行被检查资产。"""

import argparse
from functools import cache
import json
from pathlib import Path
import re
import sys

import yaml


CONTRACT_PATH = Path(__file__).resolve().parents[1] / "contract" / "asset-contract.v1.schema.json"


@cache
def asset_validators():
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
    except ImportError as exc:
        raise ValueError("缺少业务资产合同检查依赖，请按 tools/requirements-check.txt 准备 Python 环境") from exc

    schema = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    registry = Registry().with_resource(schema["$id"], Resource.from_contents(schema))
    return {
        name: Draft202012Validator({"$ref": f"{schema['$id']}#/$defs/{name}"}, registry=registry)
        for name in ("harness", "manifest", "releaseManifest")
    }


def require_asset_contract(document, name, path):
    error = next(asset_validators()[name].iter_errors(document), None)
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


def validate(root, *, active_only=False):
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
        evaluation_path = agent.get("evaluation_path")
        if status == "active":
            if evaluation_path != f"agents/{aid}/evaluation.md":
                errors.append(f"{aid}: active Agent 必须声明 evaluation_path")
            elif not local_path(root, evaluation_path).is_file():
                errors.append(f"{aid}: evaluation_path 不存在")
        elif evaluation_path is not None:
            try:
                if not local_path(root, evaluation_path).is_file():
                    errors.append(f"{aid}: evaluation_path 不存在")
            except ValueError as exc:
                errors.append(f"{aid}: evaluation_path 无效: {exc}")
        assets += 1
        source = agent
        try:
            candidate = local_path(root, source["path"])
            harness = yaml.safe_load(local_path(candidate, "harness.yaml").read_text(encoding="utf-8"))
            require_asset_contract(harness, "harness", "harness.yaml")
            if harness["agent"]["id"] != aid:
                raise ValueError("Harness 与目录的 Agent 身份不一致")
            asset_status = harness["agent"].get("asset_status")
            if asset_status is not None and asset_status != status:
                raise ValueError("Harness asset_status 必须与 manifest.status 一致")
            loading = harness["loadable_assets"]
            for key in ["workspace", "preset_root", "managed_root"]:
                if not local_path(candidate, loading[key]).is_dir():
                    raise ValueError(f"装载目录不存在: {key}")
            for key in ["profile_patch", "profile_manifest"]:
                if key in loading and not local_path(candidate, loading[key]).is_file():
                    raise ValueError(f"装载文件不存在: {key}")
            preset = loading.get("preset_file", loading["preset_id"] + "/agent.cordis.yml")
            if not local_path(local_path(candidate, loading["preset_root"]), preset).is_file():
                raise ValueError("Preset 入口不存在")
            if "guard" in loading and not local_path(local_path(candidate, loading["managed_root"]), loading["guard"]).is_file():
                raise ValueError("Guard 入口不存在")
            if not local_path(candidate, loading["workspace"]).joinpath("AGENTS.md").is_file():
                raise ValueError("运行工作区缺少 AGENTS.md")
            for path in candidate.rglob("*"):
                if path.is_symlink():
                    raise ValueError("运行资产中不允许符号链接")
                # 与打包器相同，解释器生成缓存不属于 Harness 文件。
                if "__pycache__" in path.relative_to(candidate).parts:
                    continue
                if path.name in {"node_modules", ".git", ".env"} or path.name.startswith((".env.", ".credentials")) or path.name.endswith((".llm-api-key", ".sqlite", ".sqlite3", ".pem", ".key")):
                    raise ValueError(f"运行资产含本地依赖、状态或敏感文件: {path.relative_to(candidate).as_posix()}")
                files += path.is_file()
        except (KeyError, ValueError, OSError, yaml.YAMLError) as exc:
            errors.append(f"{aid} ({source.get('path')}): {exc}")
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
    args = parser.parse_args()
    try:
        report = validate(args.root, active_only=args.active_only)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        report = {"valid": False, "errors": [str(exc)]}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
