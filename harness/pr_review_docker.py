#!/usr/bin/env python3
"""Run a PR review entirely inside one Docker container.

A pull request is hostile input end to end: its code, description, comments
and linked issues can all carry prompt injection, and its code must not sit
on the host. So the host does none of it:

1. The container starts on Docker's ordinary bridge network and FETCHES the
   PR itself (gitsafe clone, pull/<n>/head, the GitHub API snapshot) into a
   Docker volume. The code never touches the host's disk.
2. As soon as it reports the fetch done, this wrapper DISCONNECTS it from the
   bridge network. The container then checks for itself that the internet is
   unreachable before the first model request; with internet still up it
   refuses to go on.
3. The REVIEW runs with one way out: an --internal Docker network shared only
   with a proxy container that forwards one port to the model endpoint.
   Comment-stripping, the injection scan, every model stage and every tool the
   model calls (run_shell included, behind shellpolicy.py) run in there.
4. Only the report files (no code, diffs or logs) are exported to the host.

Both containers: read-only root, all capabilities dropped, no-new-privileges,
an unprivileged user, pids and memory limits. The model's API key, if the
config has one, reaches the container as an environment variable that the
shell policy will not expand and that pr_review drops once read.

    python pr_review_docker.py --pr https://github.com/o/r/pull/1 \\
        --config config.ninfer-qwen38-nvfp4-4slot-medium.json --export-dir /path/to/reviews \\
        [--refresh] [pr_review options, e.g. --parallel 3]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import pr_review  # noqa: E402
from pr_review_container import FETCHED_MARK  # noqa: E402

IMAGE = "wallet-audit-runner"
LABEL = "wallet-audit.pr-review"
VOLUME = "wallet-audit-pr-cache"
RUNNER_DIR = HERE / "runner"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}
PROXY_PORT = 18080           # unprivileged: the proxy has no capabilities
#: files of the harness repo that hold, or may hold, secrets: hidden from the
#: container behind an empty file (the model's run_shell could otherwise cat
#: /app/harness/config.*.json, where an inline API key can live)
SECRET_GLOBS = ("harness/config*.json", "**/*.key", "**/*.pem", "**/.env", "**/*.token")


def secret_overlays(empty: Path) -> list[str]:
    out = []
    for g in SECRET_GLOBS:
        for f in ROOT.glob(g):
            if f.is_file() and ".git" not in f.parts:
                rel = f.relative_to(ROOT).as_posix()
                out += ["-v", f"{empty}:/app/{rel}:ro"]
    return out


def image_tag() -> str:
    h = hashlib.sha256((RUNNER_DIR / "Dockerfile").read_bytes()).hexdigest()[:12]
    return f"{IMAGE}:{h}"


def run(cmd: list[str], check: bool = True, **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)
    if check and r.returncode != 0:
        raise SystemExit(f"[docker] {' '.join(cmd[:4])} ... failed: {(r.stderr or r.stdout).strip()[-600:]}")
    return r


def ensure_image(engine: str) -> str:
    tag = image_tag()
    if run([engine, "image", "inspect", tag], check=False).returncode == 0:
        return tag
    print(f"[docker] building {tag} (one-time; the build needs network on the host)")
    run([engine, "build", "--label", f"{LABEL}=1", "-t", tag, str(RUNNER_DIR)], timeout=1800)
    return tag


def hardening() -> list[str]:
    return ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "512", "--memory", "8g", "--memory-swap", "8g",
            "--tmpfs", "/tmp:rw,size=2g", "--user", "1000:1000", "-e", "HOME=/tmp",
            "--label", f"{LABEL}=1"]


def model_target(base_url: str) -> tuple[str, int]:
    """(host the proxy dials, port) for a base_url; loopback means the Docker host."""
    u = urlparse(base_url)
    host = u.hostname or ""
    port = u.port or (443 if u.scheme == "https" else 80)
    return ("host.docker.internal" if host in LOCAL_HOSTS else host), port


def container_config(cfg_path: Path, cfg: dict, proxy: str, port: int, dest: Path) -> tuple[Path, dict]:
    """The config for inside: base_url at the proxy, the shell run in the
    container itself (it IS the sandbox), the key (if any) as an env var."""
    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    u = urlparse(raw["base_url"])
    raw["base_url"] = f"{u.scheme or 'http'}://{proxy}:{port}{u.path or '/v1'}"
    raw["shell_sandbox"] = "none"
    for k in ("api_key", "api_key_file", "api_key_env", "backends"):
        raw.pop(k, None)
    env = {}
    key = cfg.get("api_key")
    if key and key not in ("none", "EMPTY", "sk-none", "not-needed"):
        raw["api_key_env"] = "PR_REVIEW_API_KEY"
        env["PR_REVIEW_API_KEY"] = key
    else:
        raw["api_key"] = "none"
    stem = cfg_path.stem[len("config."):] if cfg_path.stem.startswith("config.") else cfg_path.stem
    out = dest / f"config.{stem}.json"
    out.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    return out, env


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--pr", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--export-dir", type=Path, default=HERE / "pr-reviews",
                    help="where the report files land on the host (default harness/pr-reviews)")
    ap.add_argument("--refresh", action="store_true", help="fetch the thread and refs again")
    ap.add_argument("--volume", default=VOLUME, help="the Docker volume holding clones and runs")
    args, rest = ap.parse_known_args(argv)

    from sandbox import find_engine
    engine = find_engine("docker") or find_engine("auto")
    if not engine:
        raise SystemExit("[docker] no Docker/Podman engine is running; the PR review will not "
                         "run on the host")
    owner, repo, num = pr_review.parse_pr(args.pr)
    cfg_path = Path(args.config)
    if not cfg_path.is_absolute() and not cfg_path.exists():
        cfg_path = HERE / cfg_path
    from bench import load_backend
    _n, cfg, _p = load_backend(str(cfg_path))
    image = ensure_image(engine)
    run([engine, "volume", "create", "--label", f"{LABEL}=1", args.volume])
    export = args.export_dir.resolve()
    export.mkdir(parents=True, exist_ok=True)

    tag = f"{os.getpid()}-{int(time.time())}"
    net, proxy, ctr = f"pr-review-net-{tag}", f"pr-review-proxy-{tag}", f"pr-review-{tag}"
    mhost, mport = model_target(cfg["base_url"])
    cfg_dir = Path(tempfile.mkdtemp(prefix="pr-review-config-"))
    ccfg, key_env = container_config(cfg_path, cfg, proxy, PROXY_PORT, cfg_dir)
    empty = cfg_dir / "empty"
    empty.write_text("", encoding="utf-8")
    started: list[tuple[str, str]] = []
    try:
        run([engine, "network", "create", "--internal", "--label", f"{LABEL}=1", net])
        started.append(("network", net))
        run([engine, "run", "-d", "--name", proxy, *hardening(), "--memory", "256m",
             "--memory-swap", "256m", "--add-host", "host.docker.internal:host-gateway", image,
             "socat", f"TCP-LISTEN:{PROXY_PORT},fork,reuseaddr", f"TCP:{mhost}:{mport}"])
        started.append(("container", proxy))
        run([engine, "network", "connect", net, proxy])

        run([engine, "create", "--name", ctr, "--network", "bridge", *hardening(),
             *(["-e", "PR_REVIEW_API_KEY"] if key_env else []),
             "-v", f"{ROOT}:/app:ro", *secret_overlays(empty), "-v", f"{args.volume}:/cache",
             "-v", f"{export}:/export", "-v", f"{cfg_dir}:/run-config:ro",
             image, "python", "/app/harness/pr_review_container.py", "--pr", args.pr,
             "--config", f"/run-config/{ccfg.name}", *(["--refresh"] if args.refresh else []), *rest],
            env=dict(os.environ, **key_env))
        started.append(("container", ctr))
        run([engine, "network", "connect", net, ctr])
        print(f"[docker] {owner}/{repo}#{num}: container {ctr} fetches with network, then is cut off; "
              f"the model is reachable only via {proxy} -> {mhost}:{mport}")
        proc = subprocess.Popen([engine, "start", "-a", ctr], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        cut = False
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            if not cut and FETCHED_MARK in line:
                run([engine, "network", "disconnect", "bridge", ctr])
                cut = True
                print(f"[docker] {ctr} disconnected from the bridge network: internal network only")
        rc = proc.wait()
        if not cut:
            print("[docker] the container never reported the fetch done; it was not reviewed")
        print(f"[docker] reports: {export / f'{owner}__{repo}-pr{num}'}")
        return rc
    finally:
        for kind, name in reversed(started):
            if kind == "container":
                run([engine, "rm", "-f", name], check=False)
            else:
                run([engine, "network", "rm", name], check=False)
        shutil.rmtree(cfg_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
