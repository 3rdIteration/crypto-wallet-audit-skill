#!/usr/bin/env python3
"""Run the model's shell commands in a container: no network, read-only target.

run_shell executes whatever the model writes. Over one week of runs that was
16,934 commands: 858 python one-liners, 36 runs of the target's own scripts and
tests, an `unzip -o ... -d src/apps/` plus `rm -rf` that changed an audit target
mid-run (ERA-firmware-p, so its audit covered code the pinned commit does not
contain), reads of the harness directory where the API keys live, and -- through
the shared Windows console -- two runs hung with Ctrl+C dead. None of it was
malicious. A hostile repository would only need to ask.

So the shell runs here instead, the same way on Linux, macOS and Windows (any
engine with the docker CLI: Docker, Podman):

    one container per run, started on first use, removed at exit
    --network none                   nothing leaves; nothing is fetched
    --read-only, --cap-drop ALL,     a root filesystem the command cannot change,
    no-new-privileges, pids/memory   and no way to gain more
    /repo  a READ-ONLY copy of the target, made once at start; other runs'
           audit-notes* are not copied at all. sandbox_mount: "bind" skips
           the copy for very large repos: the target is bind-mounted
           read-only instead, and other runs' notes dirs are covered by an
           empty tmpfs.
    /repo/audit-notes  this run's own notes, read-only, live
    /tmp   the only writable place (tmpfs)

The harness itself -- the LLM client and its API keys -- stays on the host. So do
read_file/grep/list_dir/quote_file: they never execute target code and are
already confined to the repo in Python.
"""

from __future__ import annotations

import atexit
import hashlib
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent / "sandbox"
IMAGE = "wallet-audit-shell"
LABEL = "wallet-audit.harness"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
NOTES_LABEL = "audit-notes"

#: What the model is told, replacing the host-shell description.
DESCRIPTION = (
    "Run a shell command in an isolated Linux container (bash, GNU coreutils, "
    "grep, sed, find, ripgrep): the harness lets only read-only commands "
    "through. cwd = /repo, a READ-ONLY copy of "
    "the target at the pinned commit; this run's notes are at "
    "/repo/audit-notes (read-only); /tmp is the only writable place; there is "
    "NO network. 60s timeout, truncated output. Use repo-relative paths (they "
    "are what citations need). Nothing run here can change the target, so do "
    "not try to build, install or fetch anything.")


class SandboxError(RuntimeError):
    pass


#: The scanner's source, and nothing else from harness/: mounting the whole
#: directory would put config.json -- the API keys -- inside the model's shell.
#: entropy_validator/ arrives holding textsafety.py alone, which Python imports
#: as a namespace package without running the full validator's __init__.
HARNESS = Path(__file__).resolve().parent
SCANNER_FILES = (("injection.py", "/harness/injection.py"),
                 ("prosewin.py", "/harness/prosewin.py"),
                 ("entropy_validator/textsafety.py",
                  "/harness/entropy_validator/textsafety.py"))


def scanner_mounts() -> list[str]:
    out = []
    for rel, target in SCANNER_FILES:
        out += ["--mount", f"type=bind,source={HARNESS / rel},target={target},readonly"]
    return out


SCAN_CMD = ["python3", "/harness/injection.py", "--repo", "/repo", "--json-stdout",
            "--where", "host"]
#: Cuts the target's prose into windows for the model screen (model_screen.py).
#: Text in, JSON out: the scoring happens on the host, which holds the endpoints.
WINDOWS_CMD = ["python3", "/harness/prosewin.py", "--repo", "/repo"]


def _parse_scan(r) -> dict:
    import json
    if r.returncode != 0:
        raise SandboxError("injection scan failed in the container: "
                           + (r.stderr or r.stdout or "")[-800:])
    try:
        return json.loads(r.stdout)
    except ValueError as e:
        raise SandboxError(f"injection scan output unreadable: {e}") from e


def scan_in_container(engine: str, repo: Path, timeout: int = 1800) -> dict:
    """The standalone scan: one throwaway container per repo, no network, the
    same lockdown as the shell. The target arrives as a tar stream of regular
    files and is scanned in memory -- nothing extracted, nothing followed."""
    from injection import MAX_FILE_BYTES
    image = ensure_image(engine, log=lambda *_: None)
    args = [engine, "run", "-i", "--rm", "--label", f"{LABEL}=1", "--network", "none",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "64", "--memory", "1g", "--tmpfs", "/tmp:rw,size=64m",
            "--user", "1000:1000", *scanner_mounts(), image,
            "python3", "/harness/injection.py", "--tar-stdin", "--json-stdout",
            "--where", "host"]
    rc, out, err = _pipe_tar(args, Path(repo), timeout, include_git=False,
                             max_bytes=MAX_FILE_BYTES, regular_only=True)

    class _R:
        pass
    r = _R()
    r.returncode, r.stdout, r.stderr = rc, out, err
    return _parse_scan(r)


def windows_in_container(engine: str, repo: Path, timeout: int = 1800) -> dict:
    """prosewin's windows for the standalone screen, cut in a throwaway
    container with the scan's lockdown, from a tar stream of regular files."""
    from injection import MAX_FILE_BYTES
    image = ensure_image(engine, log=lambda *_: None)
    args = [engine, "run", "-i", "--rm", "--label", f"{LABEL}=1", "--network", "none",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "64", "--memory", "2g", "--tmpfs", "/tmp:rw,size=64m",
            "--user", "1000:1000", *scanner_mounts(), image,
            "python3", "/harness/prosewin.py", "--tar-stdin"]
    rc, out, err = _pipe_tar(args, Path(repo), timeout, include_git=False,
                             max_bytes=MAX_FILE_BYTES, regular_only=True)

    class _R:
        pass
    r = _R()
    r.returncode, r.stdout, r.stderr = rc, out, err
    return _parse_scan(r)


def _run(args, timeout=120):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout,
                          stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)


def find_engine(pref: str = "auto") -> str | None:
    """Path of a usable container CLI (one that reaches a Linux engine), or None."""
    names = ["docker", "podman"] if pref in ("auto", "", None) else [pref]
    usable = []
    for name in names:
        exe = shutil.which(name)
        if not exe:
            continue
        try:
            r = _run([exe, "info", "--format", "{{.OSType}}|{{json .SecurityOptions}}"],
                     timeout=30)
        except (OSError, subprocess.SubprocessError):
            continue
        out = (r.stdout or "").lower()
        if r.returncode == 0 and "linux" in out.split("|")[0]:
            usable.append((0 if "rootless" in out else 1, exe))
    # A rootless engine first: a container escape then lands as the operator's
    # own unprivileged user rather than as root on the engine's host.
    return sorted(usable)[0][1] if usable else None


def image_tag() -> str:
    """Tagged by the Dockerfile's content, so editing it builds a new image."""
    h = hashlib.sha256((HERE / "Dockerfile").read_bytes()).hexdigest()[:12]
    return f"{IMAGE}:{h}"


def ensure_image(engine: str, log=print) -> str:
    tag = image_tag()
    if _run([engine, "image", "inspect", tag], timeout=60).returncode == 0:
        return tag
    log(f"[sandbox] building {tag} -- one-time, needs network on the host for apt")
    r = subprocess.run([engine, "build", "--label", f"{LABEL}=1", "-t", tag,
                        str(HERE)], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=1800,
                       stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    if r.returncode != 0:
        raise SandboxError("image build failed:\n" + (r.stderr or r.stdout)[-1500:])
    return tag


# ------------------------------------------------------------ path translation

def host_path_forms(repo: Path) -> list[str]:
    """Every way a model writes the target's host path, longest first.

    It has written `cd /d/work/targets/pico-signer`, `D:/work/...`,
    `"D:\\\\work\\\\..."` and `D:\\work\\...` in the same run.
    """
    p = str(Path(repo).resolve())
    forms = {p, p.replace("\\", "/"), p.replace("\\", "\\\\")}
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", p)
    if m:
        forms.add("/" + m.group(1).lower() + "/" + m.group(2).replace("\\", "/"))
        forms.add("/mnt/" + m.group(1).lower() + "/" + m.group(2).replace("\\", "/"))
    return sorted((f.rstrip("/\\") for f in forms if f), key=len, reverse=True)


def rewrite_command(command: str, forms: list[str]) -> str:
    for f in forms:
        command = re.sub(re.escape(f), "/repo", command, flags=re.I)
    return command


def rewrite_output(out: str) -> str:
    """`find /repo -name x` prints /repo/src/x; a citation needs src/x."""
    out = re.sub(r"(?<![\w.~/-])/repo/", "", out)
    return re.sub(r"(?<![\w.~/-])/repo(?![\w/.-])", ".", out)


# ------------------------------------------------------------ host process check

def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            h = k32.OpenProcess(0x1000, False, pid)   # QUERY_LIMITED_INFORMATION
            if not h:
                return False
            code = ctypes.c_ulong()
            ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
            k32.CloseHandle(h)
            if not ok:
                # The query failed: we cannot prove the process is gone, and a
                # wrong "dead" here makes cleanup_stale `docker rm -f` a LIVE
                # run's container. Treat an unknown as alive.
                return True
            return code.value == 259                  # STILL_ACTIVE
        except Exception:
            return True                                # unsure: leave it alone
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


# ------------------------------------------------------------ tar streaming

STREAM_SKIP_DIRS = ("node_modules", "__pycache__")


def tar_stream(repo: Path, out, *, include_git: bool, max_bytes: int | None = None,
               regular_only: bool = False) -> int:
    """Write the target as one tar stream to `out`; return the member count.

    Never follows a symlink: os.walk does not descend symlinked directories,
    and a symlinked file is either stored as a link (copy mode, where it
    dangles inside the container) or left out (regular_only, for the scan).
    Every audit-notes* directory is left out.
    """
    import tarfile
    repo = Path(repo).resolve()
    n = 0
    with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tf:
        for dirpath, dirnames, filenames in os.walk(repo):
            dirnames[:] = sorted(
                d for d in dirnames
                if not d.startswith(NOTES_LABEL)
                and (include_git or d != ".git")
                and (not regular_only or d not in STREAM_SKIP_DIRS))
            base = Path(dirpath)
            for fn in sorted(filenames):
                q = base / fn
                try:
                    if q.is_symlink():
                        if regular_only:
                            continue
                    elif not q.is_file():
                        continue
                    elif max_bytes is not None and q.stat().st_size > max_bytes:
                        continue
                    tf.add(str(q), arcname=q.relative_to(repo).as_posix(),
                           recursive=False)
                    n += 1
                except (OSError, ValueError):
                    continue          # unreadable here; the audit notes the gap
    return n


def _pipe_tar(args: list[str], repo: Path, timeout: int, **tar_kw):
    """Run `args` with the target streamed to its stdin; (returncode, out, err)."""
    import threading
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, creationflags=NO_WINDOW)
    err_box = []

    def feed():
        try:
            tar_stream(repo, proc.stdin, **tar_kw)
        except Exception as e:            # broken pipe: the container died
            err_box.append(e)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    # Not communicate(): with no input it closes stdin at once, so the first
    # version sent the container an empty stream ("does not look like a tar
    # archive"). The feeder owns stdin; two readers drain the outputs so
    # neither pipe can fill and stall the container.
    bufs = {"out": [], "err": []}

    def drain(stream, key):
        for chunk in iter(lambda: stream.read(65536), b""):
            bufs[key].append(chunk)

    threads = [threading.Thread(target=feed, daemon=True),
               threading.Thread(target=drain, args=(proc.stdout, "out"), daemon=True),
               threading.Thread(target=drain, args=(proc.stderr, "err"), daemon=True)]
    for t in threads:
        t.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise SandboxError(f"timed out after {timeout}s streaming {repo}")
    for t in threads:
        t.join(10)
    # A feeder error is normally the broken pipe from the container dying — and
    # then the nonzero returncode already tells the caller. But if the container
    # reports success while the feeder hit a real error, the stream was
    # incomplete and the copy is partial: surface it instead of returning a
    # silent success over a half-copied repo.
    if err_box and proc.returncode == 0:
        raise SandboxError(
            f"streaming {repo} into the container failed mid-copy: "
            f"{err_box[0].__class__.__name__}: {err_box[0]}")
    return (proc.returncode, b"".join(bufs["out"]).decode("utf-8", "replace"),
            b"".join(bufs["err"]).decode("utf-8", "replace"))


# ------------------------------------------------------------ sizes, engine

def parse_size(v) -> int:
    """'2g' / '512m' / '1024k' / '1gb' / bytes -> bytes.

    Accepts an optional trailing 'b' (a config typo of '1gb' for '1g' must not
    abort container start with an opaque ValueError)."""
    t = str(v).strip().lower()
    mult = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}
    if t and t[-1] == "b" and len(t) > 1 and t[-2] in mult:
        t = t[:-1]
    if t and t[-1] in mult:
        return int(float(t[:-1]) * mult[t[-1]])
    return int(float(t.rstrip("b") or 0))


def tree_bytes(repo: Path) -> int:
    """What tar_stream(include_git=True) will send, measured with stat only."""
    total = 0
    for dirpath, dirnames, filenames in os.walk(Path(repo)):
        dirnames[:] = [d for d in dirnames if not d.startswith(NOTES_LABEL)]
        for fn in filenames:
            q = Path(dirpath) / fn
            try:
                if not q.is_symlink():
                    total += q.stat().st_size
            except OSError:
                pass
    return total


def engine_security(engine: str) -> dict:
    """What the engine says about its own isolation: seccomp, rootless, VM memory."""
    r = _run([engine, "info", "--format",
              "{{json .SecurityOptions}}|{{.MemTotal}}"], timeout=30)
    opts, _, mem = (r.stdout or "").strip().partition("|")
    try:
        import json
        opts = json.loads(opts) or []
    except ValueError:
        opts = []
    text = " ".join(opts)
    try:
        mem_total = int(mem)
    except ValueError:
        mem_total = 0
    return {"seccomp": "seccomp" in text and "unconfined" not in text,
            "rootless": "rootless" in text, "options": opts, "mem_total": mem_total}


#: Running the target's code is, for a Python wallet, a valid and practical way
#: to verify a finding -- flash confirmed the F-005 dice defect by importing
#: `dice` and calling `build_mnemonic` -- so interpreted execution is ALLOWED:
#: `python3 -c`, heredocs, `python3 script.py`, `node`, `sh build.sh`, make,
#: pytest. The container is the boundary: no network, read-only target,
#: non-root, no capabilities, memory/pid/cpu limits.
#:
#: The one hard floor is a NATIVE binary out of the repo. The noexec tmpfs
#: already blocks it at the kernel (execve and executable mmap both fail);
#: this guard only catches the obvious invocations to return a clear message
#: instead of a bare "Permission denied", and to stop the ld.so loader trick
#: that tries to run a blocked binary as a data argument to the system loader.
_REPO_BINARY_RE = re.compile(
    r"(?:^|[;&|(`]\s*|\$\(\s*|\b(?:exec|xargs|env|time|nohup|sudo|timeout\s+\S+)\s+)"
    r"(?:\./[^\s;|&)]+|/repo/[^\s;|&)]+)"
    r"|\bld-linux[\w.-]*\.so(?:\.\d+)?\b|/ld-linux|\bld\.so\b")


def executes_repo_code(command: str) -> str | None:
    """The fragment that would run a NATIVE repo binary, or None.

    Interpreted execution is not flagged: it is allowed and contained. A
    `./x` or `/repo/x` that is actually a script still fails under noexec
    (execve is blocked whatever the shebang); the model runs a repo script by
    handing it to an interpreter (`sh /repo/x`), which is permitted.
    """
    m = _REPO_BINARY_RE.search(command)
    return m.group(0).strip() if m else None


# ------------------------------------------------------------ the sandbox

class ShellSandbox:
    def __init__(self, engine: str, repo: Path, notes: Path, cfg: dict | None = None,
                 log=print):
        cfg = cfg or {}
        self.engine = engine
        self.repo = Path(repo).resolve()
        self.notes = Path(notes).resolve()
        self.memory = str(cfg.get("sandbox_memory", "2g"))
        self.pids = int(cfg.get("sandbox_pids", 256))
        self.tmp_size = str(cfg.get("sandbox_tmp", "1g"))
        self.cpus = str(cfg.get("sandbox_cpus", "2"))
        self.repo_max = parse_size(cfg.get("sandbox_repo_max", "8g"))
        self.repo_bytes = 0
        self.security: dict = {}
        self.mount = str(cfg.get("sandbox_mount", "copy")).lower()
        if self.mount not in ("copy", "bind"):
            raise SandboxError(f"sandbox_mount must be copy or bind, not {self.mount!r}")
        self.log = log
        tag = uuid.uuid4().hex[:8]
        self.name = f"wallet-audit-{os.getpid()}-{tag}"
        self.volume = f"wallet-audit-{os.getpid()}-{tag}"
        self.cid = None
        self.image = None
        self.forms = host_path_forms(self.repo)
        self.copy_seconds = 0.0

    # -- argument builders (no engine needed: tested directly)
    def labels(self) -> list[str]:
        return ["--label", f"{LABEL}=1", "--label", f"{LABEL}.pid={os.getpid()}"]

    #: Unpacks the stream tar_stream() writes -- which already leaves every
    #: audit-notes* directory out -- INTO the running, locked-down container
    #: (no network, no capabilities): there is no separate, laxer helper
    #: container. Files end up root-owned and world-readable, so the model's
    #: uid can read the copy and cannot change it; the mount is noexec, so
    #: nothing in it can run. The bind-mounted notes are skipped.
    POPULATE_SCRIPT = (
        "set -e; tar -xf - -C /repo --no-same-owner; "
        f"find /repo -path /repo/{NOTES_LABEL} -prune -o "
        "-exec chmod u=rwX,go=rX {} +")

    def populate_args(self) -> list[str]:
        return [self.engine, "exec", "-i", "-u", "0", self.name,
                "sh", "-c", self.POPULATE_SCRIPT]

    def tmpfs_bytes(self) -> int:
        return max(64 << 20, int(self.repo_bytes * 1.15) + (64 << 20))

    def memory_bytes(self) -> int:
        """tmpfs pages are charged to the container: the limit has to carry
        the copy as well as the tools."""
        base = parse_size(self.memory)
        return base + (self.tmpfs_bytes() if self.mount == "copy" else 0)

    def repo_mounts(self) -> list[str]:
        if self.mount == "copy":
            # noexec: no binary in the copy can run, and the kernel refuses an
            # executable mapping from it too, so the ld.so loader trick fails
            return ["--tmpfs", f"/repo:rw,noexec,nosuid,nodev,size={self.tmpfs_bytes()},"
                               f"mode=755",
                    "--mount", f"type=bind,source={self.notes},"
                               f"target=/repo/{NOTES_LABEL},readonly"]
        # bind: the target in place, read-only. A mount can only land on a
        # directory that exists in a read-only tree, so own notes go on
        # /repo/audit-notes when that exists (covering whatever run owns it)
        # and stay visible under their real name either way; every OTHER
        # audit-notes* directory is covered by an empty tmpfs.
        # LIMITATION: the set of sibling notes dirs is fixed at container
        # start (docker cannot pre-mount a tmpfs over a path that does not
        # exist yet in the read-only tree). A notes dir created by a CONCURRENT
        # run after this container started would be visible inside it. The
        # supported isolation for that case is mount="copy"; bind mode is the
        # single-run path. Stated here so the bound is not silent.
        out = ["--mount", f"type=bind,source={self.repo},target=/repo,readonly"]
        try:
            tops = sorted(e.name for e in self.repo.iterdir()
                          if e.is_dir() and e.name.startswith(NOTES_LABEL))
        except OSError:
            tops = []
        for name in tops:
            if name == NOTES_LABEL or name == self.notes.name:
                continue
            out += ["--mount", f"type=tmpfs,destination=/repo/{name},tmpfs-size=1m"]
        if NOTES_LABEL in tops and self.notes.name != NOTES_LABEL:
            out += ["--mount", f"type=bind,source={self.notes},"
                               f"target=/repo/{NOTES_LABEL},readonly"]
        elif NOTES_LABEL not in tops and not _under(self.notes, self.repo):
            # notes outside the target (notesdir.py) and no audit-notes/ in
            # the read-only tree to mount them on: run_shell cannot see them;
            # read_note/write_note work as ever. mode "copy" has no such gap.
            print("[sandbox] bind mode: the notes are outside the target, so "
                  "run_shell cannot read them (read_note still can); use "
                  'sandbox_mount "copy" to have them at /repo/audit-notes')
        return out

    def run_args(self) -> list[str]:
        return [self.engine, "run", "-d", "--rm", "--name", self.name, *self.labels(),
                "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--pids-limit", str(self.pids),
                "--memory", str(self.memory_bytes()),
                "--memory-swap", str(self.memory_bytes()),   # no swap beyond it
                "--cpus", self.cpus, "--ipc", "none",
                "--ulimit", "nofile=1024:1024", "--ulimit", "core=0",
                # noexec here too: nothing dropped in /tmp can be run
                "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={self.tmp_size},mode=1777",
                *self.repo_mounts(),
                *scanner_mounts(),
                "--user", "1000:1000", "-e", "HOME=/tmp", "-w", "/repo",
                self.image, "sleep", "infinity"]

    def exec_args(self, command: str, limit: int) -> list[str]:
        # The kill has to happen INSIDE: killing `docker exec` on the host
        # leaves the process running in the container.
        return [self.engine, "exec", "-w", "/repo", self.name,
                "timeout", "-s", "KILL", f"{int(limit)}s", "bash", "-c", command]

    # -- lifecycle
    def cleanup_stale(self) -> int:
        """Remove containers/volumes left by harness processes that are gone."""
        removed = 0
        for kind, ls in (("container", ["ps", "-a"]), ("volume", ["volume", "ls"])):
            r = _run([self.engine, *ls, "-q", "--filter", f"label={LABEL}=1"], timeout=60)
            for obj in (r.stdout or "").split():
                fmt = "{{ index .Config.Labels \"%s.pid\" }}" % LABEL if kind == "container" \
                    else "{{ index .Labels \"%s.pid\" }}" % LABEL
                ins = _run([self.engine, kind, "inspect", "--format", fmt, obj], timeout=60)
                try:
                    pid = int((ins.stdout or "").strip())
                except ValueError:
                    continue
                if not _pid_alive(pid):
                    _run([self.engine, kind, "rm", "-f", obj], timeout=120)
                    removed += 1
        return removed

    def start(self) -> None:
        # Phases running in parallel share one container per run; whichever
        # needs the shell first starts it, the others wait and reuse it.
        lock = self.__dict__.setdefault("_start_lock", threading.Lock())
        with lock:
            if self.cid:
                return
            self._start()

    def _start(self) -> None:
        self.image = ensure_image(self.engine, self.log)
        n = self.cleanup_stale()
        if n:
            self.log(f"[sandbox] removed {n} container(s)/volume(s) left by dead runs")
        self.notes.mkdir(parents=True, exist_ok=True)
        self.security = engine_security(self.engine)
        if not self.security["seccomp"]:
            self.log("[sandbox] WARNING: the engine reports no seccomp profile; the "
                     "container's syscall filter is off")
        if self.mount == "copy":
            self.repo_bytes = tree_bytes(self.repo)
            need = self.memory_bytes()
            if self.repo_bytes > self.repo_max:
                raise SandboxError(
                    f"the target is {self.repo_bytes / 2**30:.1f} GiB; copy mode holds it "
                    f"in memory (noexec tmpfs) and the cap is "
                    f"{self.repo_max / 2**30:.1f} GiB. Set sandbox_mount to bind (no "
                    f"copy, but repo binaries are then not noexec), or raise "
                    f"sandbox_repo_max")
            if self.security["mem_total"] and need > 0.8 * self.security["mem_total"]:
                raise SandboxError(
                    f"copy mode needs {need / 2**30:.1f} GiB but the engine has "
                    f"{self.security['mem_total'] / 2**30:.1f} GiB; set sandbox_mount "
                    f"to bind, or give Docker more memory")
        atexit.register(self.stop)
        r = _run(self.run_args(), timeout=300)
        if r.returncode != 0:
            raise SandboxError("container start failed: " + (r.stderr or "")[-800:])
        self.cid = (r.stdout or "").strip()
        if self.mount == "copy":
            t0 = time.time()
            rc, _out, err = _pipe_tar(self.populate_args(), self.repo, 3600,
                                      include_git=True)
            self.copy_seconds = time.time() - t0
            if rc != 0:
                self.stop()
                raise SandboxError("copying the target in failed: " + (err or "")[-800:])
        how = (f"noexec read-only copy of the target "
               f"({self.repo_bytes / 2**20:.0f} MiB, copied in {self.copy_seconds:.0f}s)"
               if self.mount == "copy" else
               "target bind-mounted read-only (NOT noexec: bind mode)")
        sec = (f"seccomp {'on' if self.security.get('seccomp') else 'OFF'}, "
               f"{'rootless' if self.security.get('rootless') else 'rootful'} engine")
        self.log(f"[sandbox] shell container {self.name} up: no network, {how}; {sec}")

    def stop(self) -> None:
        if self.cid:
            _run([self.engine, "rm", "-f", self.name], timeout=120)
            self.cid = None
        # copy mode keeps the target in the container's tmpfs: it goes with it

    def scan_injection(self, timeout: int = 1800) -> dict:
        """The pre-phase-0 scan, run against the copy inside this run's
        container rather than on the host."""
        self.start()
        args = [self.engine, "exec", "-w", "/repo", self.name, *SCAN_CMD]
        return _parse_scan(_run(args, timeout=timeout))

    def collect_windows(self, timeout: int = 1800) -> dict:
        """prosewin's windows of the copy inside this run's container."""
        self.start()
        args = [self.engine, "exec", "-w", "/repo", self.name, *WINDOWS_CMD]
        return _parse_scan(_run(args, timeout=timeout))

    def run(self, command: str, limit: int) -> tuple[int | None, str, str, bool]:
        """(returncode, stdout, stderr, timed_out). Starts the container on first use."""
        cmd = rewrite_command(command, self.forms)
        bad = executes_repo_code(cmd)
        if bad:
            return (126, "", "ERROR: run_shell will not run a program from the "
                    f"target -- `{bad}`. Nothing runs in this audit: read the code "
                    "and trace it instead.", False)
        self.start()
        t0 = time.time()
        try:
            p = subprocess.run(self.exec_args(cmd, limit), capture_output=True,
                               text=True, encoding="utf-8", errors="replace",
                               timeout=limit + 30, stdin=subprocess.DEVNULL,
                               creationflags=NO_WINDOW)
        except subprocess.TimeoutExpired:
            return None, "", "", True
        timed_out = p.returncode == 137 and time.time() - t0 >= limit - 1
        return (p.returncode, rewrite_output(p.stdout or ""),
                rewrite_output(p.stderr or ""), timed_out)


def _under(p: Path, root: Path) -> bool:
    try:
        Path(p).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False
