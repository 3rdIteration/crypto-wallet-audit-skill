"""Interactive pause: Ctrl+Break on Windows, Ctrl+\\ on POSIX.

Ported from btcrecover/utilities/skill_eval, which uses the same shape.

A signal toggles a flag; the run then blocks at the next *checkpoint* rather
than wherever the signal happened to land. That matters more here than in an
eval harness: a request cut in half becomes a truncated tool call, a truncated
tool call becomes a truncated note, and the write-shrink guard exists because
that has already destroyed a finished artifact once. So the checkpoints sit
between model turns and between batch repos, never inside either.

Ctrl+C is deliberately untouched and still aborts — the runner already stops
cleanly on it and writes its partial artifacts.

On Windows, Ctrl+Break reaches every process attached to the console, so a batch
child pauses along with its parent without the parent forwarding anything.
"""

from __future__ import annotations

import signal
import sys
import time

_STATE = {"paused": False}


def is_paused() -> bool:
    return _STATE["paused"]


def _handler(signum, frame) -> None:
    _STATE["paused"] = not _STATE["paused"]
    if _STATE["paused"]:
        print("\n[PAUSE] Paused — press the pause key again to resume "
              "(Ctrl+C still aborts). Finishing the current step first...",
              file=sys.stderr, flush=True)
    else:
        print("\n[PAUSE] Resuming...", file=sys.stderr, flush=True)


def install() -> str | None:
    """Bind the toggle. Returns the key to advertise, or None if unavailable.

    Must be called from the main thread; signal.signal raises elsewhere.
    """
    sig = getattr(signal, "SIGBREAK", None) or getattr(signal, "SIGQUIT", None)
    if sig is None:
        return None
    try:
        signal.signal(sig, _handler)
    except (ValueError, OSError):
        return None
    return "Ctrl+Break" if getattr(signal, "SIGBREAK", None) == sig else "Ctrl+\\"


def checkpoint(where: str = "") -> None:
    """Block while paused.

    Short sleeps rather than a wait primitive, so the main-thread signal handler
    can run between them to resume — and so Ctrl+C still raises during a pause
    instead of being swallowed by an uninterruptible wait.
    """
    if not _STATE["paused"]:
        return
    if where:
        print(f"  [paused at {where}]", file=sys.stderr, flush=True)
    while _STATE["paused"]:
        time.sleep(0.2)
