#!/usr/bin/env python3
"""校验业务源码目录、装载声明与来源摘要，不执行被检查资产。"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

import yaml


def tree_digest(root):
    records = [
        {"path": p.relative_to(root).as_posix(),
         "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
         "mode": p.stat().st_mode & 0o777}
        for p in sorted(root.rglob("*")) if p.is_file() and not p.is_symlink()
    ]
    value = json.dumps(records, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(value).hexdigest(), len(records)


def local_path(root, relative):
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise ValueError("路径必须是非空 POSIX 相对路径")
    value = Path(relative)
    if value.is_absolute() or ".." in value.parts:
        raise ValueError("路径不得越过资产根")
    target = root / value
    if target.is_symlink() or not target.resolve().is_relative_to(root.resolve()):
        raise ValueError("路径不得通过链接越过资产根")
    return target


def validate(root):
    errors = []
    manifest = yaml.safe_load((root / "manifest.yaml").read_text())
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("agents"), list):
        raise ValueError("manifest.yaml schema_version 或 agents 无效")
    ids = set()
    assets = 0
    files = 0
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
        if agent.get("path") != f"agents/{aid}/agent" or agent.get("status") not in {"active", "archived"}:
            errors.append(f"{aid}: 主资产路径或状态无效")
        if "versions" in agent:
            errors.append(f"{aid}: manifest 禁止 versions 字段，主分支资产仅保留 path/source")
        assets += 1
        source = agent
        try:
            candidate = local_path(root, source["path"])
            provenance = yaml.safe_load(local_path(root, source["source"]).read_text())
            harness = yaml.safe_load((candidate / "harness.yaml").read_text())
            if harness.get("agent", {}).get("id") != aid or provenance.get("agent_id") != aid:
                raise ValueError("Harness、来源与目录的 Agent 身份不一致")
            if provenance.get("agent_path") != source["path"]:
                raise ValueError("来源记录的资产位置不一致")
            if not re.fullmatch(r"[0-9a-f]{40}", provenance.get("data_commit", "")):
                raise ValueError("来源必须固定完整 Git commit")
            if source.get("experiment_id", provenance["source_experiment"]) != provenance["source_experiment"]:
                raise ValueError("主分支来源与 Experiment 不一致")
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
                if path.name in {"node_modules", ".git", ".env", "__pycache__"} or path.name.startswith((".env.", ".credentials")) or path.name.endswith((".llm-api-key", ".sqlite", ".sqlite3", ".pem", ".key")):
                    raise ValueError("运行资产含本地依赖、状态或敏感文件")
            digest, count = tree_digest(candidate)
            files += count
            if digest != provenance.get("tree_sha256") or count != provenance.get("file_count"):
                raise ValueError("源码内容或权限已变化，须核对并更新来源摘要后评测")
        except (KeyError, ValueError, OSError, yaml.YAMLError) as exc:
            errors.append(f"{aid} ({source.get('path')}): {exc}")
    discovered = {p.parent.name for p in (root / "agents").glob("*/source.yaml")}
    if discovered != ids:
        errors.append("manifest.yaml 未完整列出所有 Agent")
    return {"valid": not errors, "agent_count": len(ids), "asset_count": assets,
            "file_count": files, "errors": errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    try:
        report = validate(args.root)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        report = {"valid": False, "errors": [str(exc)]}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
