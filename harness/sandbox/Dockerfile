# The container run_shell executes in. No network at run time (--network none),
# read-only root filesystem, a read-only copy of the target at /repo, and /tmp
# as the only writable place. See harness/sandbox.py.
#
# Everything the sweeps and deep dives reach for, as real GNU/Linux tools:
# ripgrep, grep/sed/awk/find, git (log/show/diff on the copied .git), python3
# for read-only analysis one-liners, binutils (nm/objdump/readelf/strings),
# file, xxd/hexdump.
# Pinned by digest (the multi-arch index), so the base cannot change between
# builds without this file changing -- which also rebuilds the image, since
# its tag is a hash of this file. To update: docker buildx imagetools inspect
# debian:bookworm-slim, and replace the digest.
FROM debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ripgrep git python3 binutils file findutils gawk xxd bsdextrautils \
      ca-certificates coreutils sed grep diffutils less tree \
 && rm -rf /var/lib/apt/lists/*

# The copied repo is owned by whoever copied it; git refuses "dubious
# ownership" without this, and every `git log` in a run would fail.
RUN git config --system --add safe.directory '*' \
 && useradd --uid 1000 --create-home --shell /bin/bash auditor

USER 1000:1000
WORKDIR /repo
ENV HOME=/tmp LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
