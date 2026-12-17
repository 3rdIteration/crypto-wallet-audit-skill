#!/usr/bin/env python3
"""The review container's entry point (started by pr_review_docker.py).

1. Fetch the PR into /cache (a Docker volume): clone, pull/<n>/head, the API
   snapshot. The container is on Docker's ordinary bridge network for this.
2. Print FETCHED_MARK and wait: the wrapper disconnects the container from the
   bridge network. Nothing goes on until the container itself can no longer
   reach the internet (two independent probes fail) but can still reach the
   model proxy on its internal network.
3. Run the review offline, and export the report files to /export.

No model request is made while the container has internet access, so nothing
the PR says can steer anything that could reach out.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

FETCHED_MARK = "[container] FETCHED -- waiting for the network to be cut"
OFFLINE_MARK = "[container] offline: no internet, model proxy reachable"
PROBES = (("github.com", 443), ("1.1.1.1", 443), ("8.8.8.8", 53))
PR_REVIEW = "/app/harness/pr_review.py"


def reachable(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_offline(model_host: str, model_port: int, limit: float = 600.0) -> None:
    t0 = time.time()
    while time.time() - t0 < limit:
        if not any(reachable(h, p) for h, p in PROBES):
            if reachable(model_host, model_port):
                print(OFFLINE_MARK, flush=True)
                return
            raise SystemExit(f"[container] offline, but the model proxy {model_host}:{model_port} "
                             f"is not reachable either")
        time.sleep(2)
    raise SystemExit("[container] the network was never cut; refusing to review with internet access")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    def take(flag, has_value=True):
        if flag not in argv:
            return None
        i = argv.index(flag)
        val = argv[i + 1] if has_value else True
        del argv[i:i + (2 if has_value else 1)]
        return val

    pr, config = take("--pr"), take("--config")
    refresh = take("--refresh", has_value=False)
    if not pr or not config:
        raise SystemExit("usage: pr_review_container.py --pr URL --config CFG [--refresh] [pr_review options]")
    fetch = [sys.executable, PR_REVIEW, "--pr", pr, "--cache-dir", "/cache", "--fetch-only"]
    if refresh:
        fetch.append("--refresh")
    r = subprocess.run(fetch)
    if r.returncode != 0:
        return r.returncode
    print(FETCHED_MARK, flush=True)
    base = urlparse(json.loads(Path(config).read_text(encoding="utf-8"))["base_url"])
    wait_offline(base.hostname, base.port or (443 if base.scheme == "https" else 80))
    return subprocess.run([sys.executable, PR_REVIEW, "--pr", pr, "--cache-dir", "/cache",
                           "--config", config, "--offline", "--export", "/export", *argv]).returncode


if __name__ == "__main__":
    sys.exit(main())
