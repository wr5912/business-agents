"""解析业务 DSH Profile 的静态装配引用。"""

from collections import deque
from hashlib import sha256
from pathlib import Path
import json
from posixpath import normpath
import re
from shutil import copyfile
from urllib.parse import unquote, urlsplit

import yaml


DSH_HOME = "/var/lib/dsh/"
DSH_BUNDLES = {
    "@deepseek-ai/dsh-base", "@deepseek-ai/dsh-web-app", "@deepseek-ai/dsh-sdk-app",
    "@deepseek-ai/dsh-experimental-schedule-bundle",
}
PINNED_GITHUB = re.compile(r"github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[a-fA-F0-9]{40}")
ARTIFACT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
ARTIFACT_SUM = re.compile(r"([a-f0-9]{64}) [ *]([^\r\n]+)")
NON_ASSET_PARTS = {"", ".", "..", ".env", "runs", "history", "RuntimeHOME", "sessions", "cache",
                   ".git", "node_modules", "__pycache__"}


class CordisLoader(yaml.SafeLoader):
    pass


class JsExpression(str):
    pass


CordisLoader.add_constructor(
    "tag:yaml.org,2002:js", lambda loader, node: JsExpression(loader.construct_scalar(node))
)


def validate_bundle_list(profile, names, dependencies, bundle_name, plugin_directory, plain_file):
    base = "@deepseek-ai/dsh-base"
    app = f"@deepseek-ai/dsh-{profile}-app"
    if any(not isinstance(name, str) or not name for name in names):
        raise ValueError("Profile Bundle 名称必须是非空字符串")
    if len(set(names)) != len(names):
        raise ValueError("Profile Bundle 不得重复注册")
    if not {base, app}.issubset(names):
        raise ValueError(f"Profile 缺少 DSH Base 或 {app}")
    for name in set(names) - DSH_BUNDLES - {bundle_name}:
        source = dependencies.get(name)
        if not isinstance(source, str) or not PINNED_GITHUB.fullmatch(source):
            raise ValueError(f"外部 Bundle {name} 未固定 Git 提交")
        plain_file(plugin_directory / name / "package.json")


def enabled_nodes(document, *, include_disabled=False):
    stack = [document]
    seen = set()
    while stack:
        value = stack.pop()
        if not isinstance(value, (list, dict)) or id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, list):
            stack.extend(reversed(value))
        elif include_disabled or value.get("disabled") is not True:
            yield value
            stack.extend(reversed(value.values()))


def local_reference(value, home, parent):
    if not isinstance(value, str) or isinstance(value, JsExpression):
        return None
    if value.startswith("file:"):
        url = urlsplit(value)
        if url.netloc or url.query or url.fragment:
            raise ValueError("本地装配文件 URL 不可带主机、查询参数或片段")
        value = unquote(url.path, errors="strict")
    if value.startswith(DSH_HOME):
        return home / value.removeprefix(DSH_HOME)
    if value.startswith("./"):
        return parent / value[2:]
    return None


def verify_public_plugin_names(document, path):
    for node in enabled_nodes(document, include_disabled=True):
        name = node.get("name")
        if not isinstance(name, str) or isinstance(name, JsExpression):
            continue
        if name.startswith("file:"):
            name = unquote(urlsplit(name).path, errors="strict")
        if name.startswith("/") and normpath(name).lstrip("/").startswith("opt/dsh/packages/"):
            raise ValueError(f"现行 Profile 和 Preset 必须使用 DSH 公开包入口: {path}")


def load_patch(path, *, public_plugins=False):
    try:
        document = yaml.load(path.read_text(encoding="utf-8"), Loader=CordisLoader)
    except yaml.YAMLError as exc:
        raise ValueError(f"装配 YAML 无效: {path}") from exc
    if not isinstance(document, list):
        raise ValueError(f"装配 YAML 须为序列: {path}")
    if public_plugins:
        verify_public_plugin_names(document, path)
    return document


def record_preset(node, owner, definitions):
    if node.get("name") != "@deepseek-ai/dsh-agent-preset":
        return
    config = node.get("config")
    preset_id = config.get("id") if isinstance(config, dict) else None
    if type(preset_id) is not str or preset_id in definitions:
        raise ValueError(f"原生 Preset 缺少唯一静态 ID: {owner}")
    definitions[preset_id] = owner


def verify_local_module(reference, plugins, plain_file):
    if reference.exists() or reference.is_symlink() or not reference.is_relative_to(plugins):
        plain_file(reference)
        return
    relative = reference.relative_to(plugins)
    for depth in range(1, len(relative.parts)):
        package = plugins.joinpath(*relative.parts[:depth])
        manifest = package / "package.json"
        if not manifest.is_file():
            continue
        recipe = json.loads(plain_file(manifest).read_text(encoding="utf-8")).get("hep", {}).get("build", {})
        output = reference.relative_to(package).as_posix()
        if output in recipe.get("outputs", []) and recipe.get("inputs"):
            for declared in recipe["inputs"]:
                path = Path(declared)
                if path.is_absolute() or ".." in path.parts or not (package / path).exists():
                    raise ValueError(f"装配文件 {reference.name} 的构建输入无效: {declared}")
            return
    plain_file(reference)


def artifact_path(candidate, plugins, value):
    if not isinstance(value, str) or "\\" in value:
        raise ValueError("业务制品须使用插件目录内的 POSIX 相对路径")
    if any(part in NON_ASSET_PARTS or part.startswith(".env.") or part.endswith(".llm-api-key")
           for part in value.split("/")):
        raise ValueError("业务制品路径包含非装配内容")
    path = candidate / value
    if not path.is_relative_to(plugins) or path.resolve() != path:
        raise ValueError(f"业务制品路径越过插件目录或包含链接: {value}")
    return path


def locked_artifact_group(candidate, plugins, group):
    if not isinstance(group, dict) or not isinstance(group.get("files"), list) or not group["files"]:
        raise ValueError("业务制品组缺少文件声明")
    checksum = artifact_path(candidate, plugins, group.get("checksums"))
    directory = artifact_path(candidate, plugins, group["directory"]) if "directory" in group else checksum.parent
    sums = {}
    for line in checksum.read_text(encoding="utf-8").splitlines():
        if record := ARTIFACT_SUM.fullmatch(line):
            digest, name = record.groups()
            sums.setdefault(name, []).append(digest)
    files = {}
    for name in group["files"]:
        if not isinstance(name, str) or not ARTIFACT_NAME.fullmatch(name) or len(sums.get(name, [])) != 1:
            raise ValueError(f"业务制品没有唯一的内容摘要: {name}")
        target = artifact_path(candidate, plugins, (directory / name).relative_to(candidate).as_posix())
        if target in files:
            raise ValueError(f"重复的业务制品声明: {target.relative_to(candidate)}")
        files[target] = sums[name][0]
    return checksum, files


def restore_staged_artifacts(candidate, plugins, source):
    declaration = plugins / "artifacts.json"
    if not declaration.exists() and not declaration.is_symlink():
        return
    artifact_path(candidate, plugins, declaration.relative_to(candidate).as_posix())
    manifest = json.loads(declaration.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or type(manifest.get("schemaVersion")) is not int or manifest["schemaVersion"] != 1 \
            or not isinstance(manifest.get("groups"), list) or not manifest["groups"]:
        raise ValueError("业务制品组声明无效")
    metadata, artifacts = {declaration}, {}
    for group in manifest["groups"]:
        checksum, files = locked_artifact_group(candidate, plugins, group)
        if artifacts.keys() & files.keys():
            raise ValueError("重复的业务制品声明")
        metadata.add(checksum)
        artifacts.update(files)
    if metadata & artifacts.keys():
        raise ValueError("制品清单与制品文件必须分开声明")
    for target, expected in artifacts.items():
        verify_staged_artifact(target, expected, candidate, source)


def verify_staged_artifact(target, expected, candidate, source):
    relative = target.relative_to(candidate)
    if not target.exists():
        origin = source / relative
        if origin.resolve() != origin or not origin.is_file():
            raise ValueError(f"业务制品未准备: {relative}")
        target.parent.mkdir(parents=True, exist_ok=True)
        copyfile(origin, target)
    if not target.is_file():
        raise ValueError(f"业务制品须为实体文件: {relative}")
    digest = sha256()
    with target.open("rb") as content:
        for block in iter(lambda: content.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise ValueError(f"业务制品与暂存摘要不符: {relative}")


def scan_patches(home, paths, plugins, plain_file, *, public_plugins=False):
    queue = deque(paths)
    loaded = set()
    definitions = {}
    while queue:
        owner = plain_file(queue.popleft())
        if owner in loaded:
            continue
        loaded.add(owner)
        for node in enabled_nodes(load_patch(owner, public_plugins=public_plugins)):
            record_preset(node, owner, definitions)
            reference = local_reference(node.get("name"), home, owner.parent)
            if reference:
                verify_local_module(reference, plugins, plain_file)
            config = node.get("config")
            if node.get("name") == "cordis:include" and isinstance(config, dict):
                path = local_reference(config.get("path"), home, owner.parent)
                if path:
                    queue.append(path)
    return definitions


def verify_native_wiring(harness, profile, bundle, names, dependencies, name, plain_file, *, public_plugins=False):
    loading = harness["loadable_assets"]
    home = profile.parent.parent
    if harness["schema_version"] != "3.0":
        return
    validate_bundle_list(profile.name, names, dependencies, name, bundle / "plugins", plain_file)
    main = loading["preset_id"]
    roles = set(harness.get("model_bindings", {}).get("presets", {})) | set(harness.get("role_instructions", {}))
    main_entry = bundle / "presets" / loading.get("preset_file", f"{main}/agent.cordis.yml")
    definitions = scan_patches(home, [profile / "cordis.patch.yml", bundle / "cordis.patch.yml", main_entry],
                               bundle / "plugins", plain_file, public_plugins=public_plugins)
    for preset in {main} | roles:
        if preset not in definitions:
            raise ValueError(f"Profile 未启用 Preset: {preset}")
    for role in roles - {main}:
        load_patch(plain_file(bundle / "presets" / role / "agent.cordis.yml"), public_plugins=public_plugins)
    for instruction in harness.get("role_instructions", {}).values():
        plain_file(home.parent / Path(instruction))
