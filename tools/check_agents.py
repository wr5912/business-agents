#!/usr/bin/env python3
"""检查业务源码目录与装载声明，不执行被检查资产。"""

import argparse
import json
from pathlib import Path
import re
import sys
import os

import yaml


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
    manifest = yaml.safe_load((root / "manifest.yaml").read_text())
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("agents"), list):
        raise ValueError("manifest.yaml schema_version 或 agents 无效")
    ids = set()
    assets = 0
    files = 0
    release_path = root / "release-manifest.yaml"
    release = None
    if release_path.is_file():
        try:
            release = yaml.safe_load(release_path.read_text())
            if release.get("schema_version") != 1 or release.get("kind") != "BusinessAgentReleaseManifest":
                errors.append("release-manifest.yaml schema_version 或 kind 无效")
            if release.get("source_contract") != "business:<agent-id>@<commit>":
                errors.append("release-manifest.yaml source_contract 无效")
            listed = set(release.get("active_agent_ids") or [])
            if not isinstance(release.get("active_agent_ids"), list) or not all(isinstance(item, str) for item in release.get("active_agent_ids", [])):
                errors.append("release-manifest.yaml active_agent_ids 无效")
        except (OSError, yaml.YAMLError, AttributeError) as exc:
            errors.append(f"release-manifest.yaml 无法读取: {exc}")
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
        aid = agent.get("agent_id", "")
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", aid) or aid in ids:
            errors.append(f"重复或无效 agent_id: {aid}")
            continue
        ids.add(aid)
        status = agent.get("status")
        if agent.get("path") != f"agents/{aid}" or status not in {"active", "inactive", "archived"}:
            errors.append(f"{aid}: 主资产路径或状态无效")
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
        if "versions" in agent:
            errors.append(f"{aid}: manifest 禁止 versions 字段，主分支资产仅保留 path")
        assets += 1
        source = agent
        try:
            candidate = local_path(root, source["path"])
            harness = yaml.safe_load((candidate / "harness.yaml").read_text())
            if harness.get("agent", {}).get("id") != aid:
                raise ValueError("Harness 与目录的 Agent 身份不一致")
            if "lifecycle_status" in harness.get("agent", {}):
                raise ValueError("Harness 的 lifecycle_status 已废弃，请使用 manifest.status 作为资产生命周期")
            asset_status = harness.get("agent", {}).get("asset_status")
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
        expected_active = {item.get("agent_id") for item in manifest["agents"] if item.get("status") == "active"}
        if set(release.get("active_agent_ids") or []) != expected_active:
            errors.append("release-manifest.yaml active_agent_ids 必须与 manifest.yaml 的 active Agent 完全一致")
        for relative in release.get("include", []):
            try:
                if not isinstance(relative, str) or Path(relative).is_absolute() or ".." in Path(relative).parts:
                    raise ValueError("include 路径无效")
            except (TypeError, ValueError) as exc:
                errors.append(f"release-manifest.yaml include 无效: {exc}")
        for name in release.get("forbidden_names", []):
            if not isinstance(name, str) or not name:
                errors.append("release-manifest.yaml forbidden_names 含无效项")
        for suffix in release.get("forbidden_suffixes", []):
            if not isinstance(suffix, str) or not suffix.startswith("."):
                errors.append("release-manifest.yaml forbidden_suffixes 含无效项")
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
