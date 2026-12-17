# The container pr_review_docker.py runs the whole PR review in: the GitHub
# fetch (its own run, with network), then the review itself (an --internal
# network whose only way out is a proxy to the model endpoint). The harness is
# mounted read-only at /app; the PR cache is the only writable mount.
#
# Python 3.13 for tarfile's extraction filter; the same read-only tool set the
# model's run_shell allowlist names (harness/shellpolicy.py); git for the
# fetch and for reading the clone; socat for the model proxy.
# Pinned by digest (the multi-arch index). To update: docker buildx imagetools
# inspect python:3.13-slim-bookworm, and replace the digest.
FROM python:3.13-slim-bookworm@sha256:a5a7017efc5969e00ae2b91c8eb0631049a569652aa4ffc4501769049ae45c72

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git ripgrep ca-certificates coreutils findutils sed grep diffutils gawk \
      xxd bsdextrautils tree socat \
 && rm -rf /var/lib/apt/lists/*

# The cache is written by whoever ran the fetch; git refuses "dubious
# ownership" without this.
RUN git config --system --add safe.directory '*' \
 && useradd --uid 1000 --create-home --shell /bin/bash reviewer \
 && mkdir -p /cache /export /run-config && chown 1000:1000 /cache /export
# /cache is a Docker volume: an empty volume takes this directory's owner on
# first mount, so the unprivileged reviewer can write the clones there. The
# PR's code lives only in that volume, never on the host's disk.

USER 1000:1000
WORKDIR /tmp
ENV HOME=/tmp LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    WALLET_AUDIT_IN_CONTAINER=1
