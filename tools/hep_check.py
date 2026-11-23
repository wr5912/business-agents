#!/usr/bin/env python3
"""在业务 Git 根校验暂存入口，并调用离线安装的 hep-check。"""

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
    candidates = [Path(explicit)] if explicit else [root / ".local/hep-check/current", home / "hep-check/current"]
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
        return launcher
    return None


def check_assets(root):
    changed = set(os.fsdecode(item) for item in git(root, "diff", "--cached", "--name-only", "-z", "--").split(b"\0") if item)
    if not any(path.startswith(("agents/", "contract/")) or path in {
            "manifest.yaml", "release-manifest.yaml", "tools/check_agents.py",
    } for path in changed):
        return 0
    with tempfile.TemporaryDirectory(prefix="hep-business-index-") as snapshot:
        git(root, "checkout-index", "--all", "--prefix=" + snapshot + "/")
        return subprocess.call([sys.executable, str(Path(snapshot) / "tools/check_agents.py"), "--root", snapshot])


def run(root, arguments):
    if arguments[:1] == ["hep-check"]:
        arguments = arguments[1:]
    command = arguments[0] if arguments else "hep-check"
    if command == "--guard-json":
        print(json.dumps(hook_findings(root), ensure_ascii=False))
        return 0
    hooks = {"pre-commit": ["--point", "H"], "commit-msg": ["--point", "H", "--commit-msg"], "pre-push": ["--point", "L"]}
    if command in {"pre-commit", "pre-push", "hep-check"}:
        violations = hook_findings(root)
        for item in violations:
            print(f"C-CON-05 {item['path']}  {item['message']}", file=sys.stderr)
        if violations:
            return 1
    if command == "pre-commit":
        status = check_assets(root)
        if status:
            return status
    checker = release(root)
    if checker:
        checks = [*hooks[command], *arguments[1:]] if command in hooks else arguments
        return subprocess.call([str(checker), "--root", str(root), *checks])
    if command == "--version":
        print("hep-check local (完整版版本包未安装)")
        return 0
    config = json.loads((root / ".hep/checks.json").read_text(encoding="utf-8"))
    deferred = [item for item in config["checks"] if item != "C-CON-05"]
    print("hep-check 本地模式。完整版版本包未安装。按登记阶段未执行 " + "、".join(deferred), file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run(Path(__file__).resolve().parent.parent, sys.argv[1:]))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"hep-check {error}", file=sys.stderr)
        sys.exit(1)
