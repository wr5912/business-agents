from pathlib import Path
import os
import shutil
import subprocess
import sys


SOURCE = Path(__file__).resolve().parents[1]


def test_standalone_commit_and_staged_hook_paths(tmp_path):
    repo = tmp_path / "business"
    repo.mkdir()
    python = tmp_path / "stdlib-python"
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" -S "$@"\n')
    python.chmod(0o755)
    env = {**os.environ, "HEP_PYTHON": str(python), "HOME": str(tmp_path), "XDG_DATA_HOME": str(tmp_path / "xdg")}
    env.pop("HEP_CHECK_HOME", None)
    env.pop("HEP_CHECK_PROGRAM_ROOT", None)

    def git(*args, checked=True):
        return subprocess.run(["git", "-C", str(repo), *args], check=checked, text=True, capture_output=True, env=env)

    git("init", "-q")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    git("config", "commit.gpgSign", "false")
    shutil.copytree(SOURCE / ".hep/hooks", repo / ".hep/hooks", symlinks=True)
    shutil.copyfile(SOURCE / ".hep/checks.json", repo / ".hep/checks.json")
    (repo / "tools").mkdir()
    shutil.copyfile(SOURCE / "tools/hep_check.py", repo / "tools/hep_check.py")
    (repo / "README.md").write_text("sample\n")
    git("add", ".")
    git("-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture")
    git("config", "core.hooksPath", ".hep/hooks")
    args = ["commit", "-m", "核对业务仓独立提交", "-m", "本地暂存检查使用固定测试输入。"]
    (repo / "README.md").write_text("updated\n")
    git("add", "README.md")
    first = git(*args)
    assert "pre-commit 本地模式" in first.stderr
    assert "未执行 C-DATA-01、C-SSOT-06、C-SEC-01、C-CFG-01、C-CFG-05" in first.stderr
    assert "commit-msg 本地模式。完整版版本包未安装。未执行 C-COMMIT-01" in first.stderr
    assert "C-DOC-02" not in first.stderr
    push = subprocess.run([str(repo / ".hep/hooks/pre-push"), "origin", "https://example.invalid/business"],
                          cwd=repo, env=env, check=True, text=True, capture_output=True)
    assert "pre-push 本地模式" in push.stderr
    assert "C-DOC-02" in push.stderr
    assert "C-COMMIT-01" not in push.stderr

    bad = repo / ".hep/hooks/example"
    bad.write_text("#!/bin/sh\nexec ../fixture/check.sh\n")
    bad.chmod(0o755)
    git("add", str(bad))
    bad.write_text("#!/bin/sh\nexit 0\n")
    outcome = git(*args, checked=False)
    assert outcome.returncode != 0
    assert "C-CON-05 .hep/hooks/example" in outcome.stderr
    assert "未执行" not in outcome.stderr

    git("reset", "--", str(bad))
    installed = tmp_path / "checker"
    (installed / "bin").mkdir(parents=True)
    launcher = installed / "bin/hep-check"
    launcher.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    launcher.chmod(0o755)
    metadata = installed / "release.json"
    command = [str(repo / ".hep/hooks/hep-check"), "--id", "C-SSOT-06"]

    def manual(version):
        metadata.write_text('{"kind":"hep-check","schemaVersion":1,"version":"' + version + '"}\n')
        return subprocess.run(command, cwd=repo, env={**env, "HEP_CHECK_HOME": str(installed)},
                              text=True, capture_output=True)

    stale = manual("1.0.4")
    assert stale.returncode != 0
    assert "1.0.5" in stale.stderr
    current = manual("1.0.5")
    assert current.returncode == 0
    assert current.stdout.splitlines() == ["--root", str(repo), "--id", "C-SSOT-06"]
