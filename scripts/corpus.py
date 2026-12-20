"""Only data from pinned, permissively licensed public releases. Never install corpus packages."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess  # nosec B404
import tempfile
from pathlib import Path

import httpx

from parallax.contracts import Json, read

MANIFEST = Path("fixtures/sources.json")


def inputs(folder: Path, repo: str, version: Json, fetch: bool) -> None:
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, expected in version["files"].items():
        path = folder / name
        if fetch and not path.exists():
            link = f"https://raw.githubusercontent.com/{repo}/{version['tag']}/{name}"
            raw = httpx.get(link, timeout=45).raise_for_status().content
            if hashlib.sha256(raw).hexdigest() != expected:
                raise ValueError("source digest changed")
            path.write_bytes(raw)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("input digest mismatch")


def generate(folder: Path, cli: Path | None, meta: Json) -> None:
    executable = shutil.which("node")
    if not executable:
        raise ValueError("install pinned Node.js")
    node = Path(executable).resolve()
    if cli is None:
        binary = shutil.which("npm")
        if not binary:
            raise ValueError("install pinned npm")
        cli = (
            node.parent / "node_modules/npm/bin/npm-cli.js"
            if os.name == "nt"
            else Path(binary).resolve()
        )
    cli = cli.resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        work = base / folder.name
        work.mkdir()
        for name in ["package.json", "package-lock.json"]:
            shutil.copyfile(folder / name, work / name)
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            in {"PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR", "COMSPEC", "PATHEXT"}
        }
        env.update(
            HOME=temp,
            USERPROFILE=temp,
            npm_config_cache=str(base / "cache"),
            npm_config_userconfig=str(base / "user.rc"),
            npm_config_globalconfig=str(base / "global.rc"),
            npm_config_offline="true",
            npm_config_ignore_scripts="true",
            npm_config_update_notifier="false",
        )

        def command(*args: str) -> bytes:
            return subprocess.check_output([str(node), *args], cwd=work, env=env, timeout=150)  # nosec B603

        if (
            command("--version").decode().strip() != meta["node"]
            or command(str(cli), "--version").decode().strip() != meta["npm"]
        ):
            raise ValueError("unexpected Node or npm version")
        for fmt, production in (("spdx", False), ("cyclonedx", True), ("cyclonedx", False)):
            blob = command(
                str(cli),
                "sbom",
                "--package-lock-only",
                "--offline",
                "--ignore-scripts",
                "--no-update-notifier",
                "--sbom-format=" + fmt,
                "--omit=dev" if production else "--include=dev",
            )
            (folder / (fmt + ("-prod" if production else "") + ".json")).write_bytes(blob)


def prepare(
    root: Path, fetch: bool, regenerate: bool, cli: Path | None
) -> list[tuple[str, Path, Path]]:
    meta = read(MANIFEST)
    pairs = []
    for project in meta["projects"]:
        repo = project["repo"]
        files = []
        for version in project["versions"]:
            folder = root / (repo.split("/")[-1] + "_" + version["tag"])
            inputs(folder, repo, version, fetch)
            if regenerate:
                generate(folder, cli, meta)
            files.append(folder)
        pairs.append((project["product"], files[0], files[1]))
    return pairs
