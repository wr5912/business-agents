#!/usr/bin/env python3
"""在业务 Git 根校验暂存入口，并调用离线安装的 hep-check。"""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shlex
import subprocess
import sys
import tempfile


HOOKS = ".hep/hooks/"
LOCAL_ENTRY = "tools/hep_check.py"
HOOK_NAMES = ("hep-check", "pre-commit", "commit-msg", "pre-push")
MINIMUM_CHECKER_VERSION = (1, 0, 5)


def git(root, *arguments):
    return subprocess.check_output(["git", "-C", str(root), *arguments])


def hook_findings(root):
    paths = {}
    for row in git(root, "ls-files", "--stage", "-z", "--", HOOKS, LOCAL_ENTRY).split(b"\0"):
        if row:
            mode, item = row.split(b"\t", 1)
            paths[os.fsdecode(item)] = mode.split()[0]
    findings = [{"path": HOOKS + name, "message": "暂存内容缺少检查入口"}
                for name in HOOK_NAMES if HOOKS + name not in paths]
    if paths.get(LOCAL_ENTRY) not in {b"100644", b"100755"}:
        findings.append({"path": LOCAL_ENTRY, "message": "保留业务仓内的检查入口实体文件"})
    for path, mode in paths.items():
        if not path.startswith(HOOKS):
            continue
        source = git(root, "show", ":" + path).decode("utf-8")
        if mode == b"120000":
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), source))
            valid = target in paths and paths[target] == b"100755" and not source.startswith("/")
        elif mode == b"100755":
            tokens = shlex.shlex(source, posix=True, punctuation_chars=True)
            tokens.whitespace_split = True
            valid = all(local_hook_token(token) for token in tokens)
        else:
            valid = False
        if not valid:
            findings.append({"path": path, "message": "Git hook 必须引用业务仓内的本地入口。完整版检查通过已安装的版本包取得"})
    return findings


def local_hook_token(token):
    value = re.sub(r"^[A-Za-z_]\w*=", "", token)
    value = value.replace("${repository}/", "").replace("$repository/", "")
    if "HEP_CHECK_PROGRAM_ROOT" in value or "platform/check/" in value:
        return False
    if "/" not in value:
        return True
    return not value.startswith(("/", "~")) and "://" not in value and "$" not in value and ".." not in PurePosixPath(value).parts


def release(root):
    home = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    explicit = os.environ.get("HEP_CHECK_HOME")
    candidates = [Path(explicit)] if explicit else [root / ".hep/state/hep-check/current", home / "hep-check/current"]
    for path in candidates:
        path = path.expanduser().resolve()
        manifest = path / "release.json"
        if not manifest.exists():
            continue
        info = json.loads(manifest.read_text(encoding="utf-8"))
        launcher = path / "bin/hep-check"
        if (manifest.resolve() != manifest or not isinstance(info, dict)
                or info.get("kind") != "hep-check" or info.get("schemaVersion") != 1
                or not isinstance(info.get("version"), str) or not re.fullmatch(r"\d+\.\d+\.\d+", info["version"])
                or launcher.resolve() != launcher
                or not launcher.is_file() or not os.access(launcher, os.X_OK)):
            raise ValueError(f"hep-check 版本包无效：{path}")
        if tuple(int(part) for part in info["version"].split(".")) < MINIMUM_CHECKER_VERSION:
            continue
        return launcher
    return None


def workspace_program(root):
    if root.parent.name != "manager-workspace" or root.name != "business-agents":
        return None
    workspace = root.parent.parent
    if not (workspace / ".hep/sources.json").is_file():
        return None
    return workspace / "harness-engineering-platform"


def workspace_checker(root):
    program = workspace_program(root)
    if program is None:
        return None
    runner = program / "scripts/check/runner.mts"
    if not runner.is_file():
        raise ValueError("集成工作区缺少程序仓检查入口")
    return [os.environ.get("HEP_NODE") or "node", str(runner)]


def snapshot_parent(root, configured):
    parent = Path(configured)
    if (not parent.is_absolute() or parent.resolve() != parent or not parent.is_dir()
            or ".tmp" not in parent.parent.parts or parent.is_relative_to(root)):
        raise ValueError("业务资产检查的 TMPDIR 须为业务仓外已分配的实体 .tmp 子目录")
    return parent


def allocate_snapshot_parent(root):
    program = workspace_program(root)
    if program is None:
        return snapshot_parent(root, os.environ.get("TMPDIR", ""))
    allocator = program / "packages/tooling/hep-deploy/layout/allocate-command-temporary.mts"
    path = subprocess.check_output([os.environ.get("HEP_NODE") or "node", str(allocator),
                                    str(program.parent), str(root), str(os.getpid())], text=True).strip()
    return snapshot_parent(root, path)


def check_assets(root):
    changed = set(os.fsdecode(item) for item in git(root, "diff", "--cached", "--name-only", "-z", "--").split(b"\0") if item)
    if not any(path.startswith(("agents/", "contract/")) or path in {
            "manifest.yaml", "release-manifest.yaml", "tools/check_agents.py", "tools/native_profile.py", LOCAL_ENTRY,
    } for path in changed):
        return 0
    temporary = allocate_snapshot_parent(root)
    environment = {**os.environ, "TMPDIR": str(temporary), "TMP": str(temporary), "TEMP": str(temporary)}
    with tempfile.TemporaryDirectory(prefix="hep-business-index-", dir=temporary) as snapshot:
        git(root, "checkout-index", "--all", "--prefix=" + snapshot + "/")
        return subprocess.call([sys.executable, str(Path(snapshot) / "tools/check_agents.py"),
                                "--root", snapshot, "--artifact-source", str(root)], cwd=root, env=environment)


def deferred_checks(root, command, arguments):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--point", choices=["H", "L"], default="L")
    parser.add_argument("--commit-msg")
    parser.add_argument("--id")
    options, _ = parser.parse_known_args(arguments if command not in HOOK_NAMES else [])
    hook = command
    if hook not in HOOK_NAMES:
        hook = ("commit-msg" if options.commit_msg else "pre-commit") if options.point == "H" else "pre-push"
    contents = (root / ".hep/checks.json").read_bytes() if hook == "pre-push" else git(root, "show", ":.hep/checks.json")
    deferred = json.loads(contents)["hook_deferred"][hook]
    if hook == "pre-commit" and git(root, "diff", "--cached", "--name-only", "--", ".hep/ratchet.json"):
        deferred.append("C-REV-01")
    selected = [item for item in deferred if not options.id or options.id == item]
    print(f"hep-check {hook} 本地模式。完整版版本包未安装。未执行 " + ("、".join(selected) or "无"), file=sys.stderr)
    return 0


def run(root, arguments):
    if arguments[:1] == ["hep-check"]:
        arguments = arguments[1:]
    command = arguments[0] if arguments else "hep-check"
    if command == "--guard-json":
        print(json.dumps(hook_findings(root), ensure_ascii=False))
        return 0
    hooks = {"pre-commit": ["--point", "H"], "commit-msg": ["--point", "H", "--commit-msg"], "pre-push": ["--point", "L"]}
    if command not in {"commit-msg", "--version", "--help", "-h"} and "--commit-msg" not in arguments:
        violations = hook_findings(root)
        for item in violations:
            print(f"C-CON-05 {item['path']}  {item['message']}", file=sys.stderr)
        if violations:
            return 1
    if command == "pre-commit":
        status = check_assets(root)
        if status:
            return status
    manual = command not in {"pre-commit", "commit-msg", "pre-push"}
    if manual and any(arg == "--root" or arg.startswith("--root=") for arg in arguments):
        raise ValueError("仓库入口固定检查所属 Git 仓库")
    checker = workspace_checker(root)
    if not checker:
        launcher = release(root)
        if launcher:
            checker = [str(launcher)]
    if checker:
        checks = hooks.get(command, arguments)
        if command == "commit-msg":
            checks = [*checks, arguments[1]]
        return subprocess.call([*checker, "--root", str(root), *checks])
    if command == "--version":
        print("hep-check local (完整版版本包未安装)")
        return 0
    if manual:
        minimum = ".".join(map(str, MINIMUM_CHECKER_VERSION))
        raise ValueError(f"完整检查需要 hep-check {minimum} 或更新版本，请设置 HEP_CHECK_HOME")
    return deferred_checks(root, command, arguments)


if __name__ == "__main__":
    try:
        sys.exit(run(Path(__file__).resolve().parent.parent, sys.argv[1:]))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"hep-check {error}", file=sys.stderr)
        sys.exit(1)
