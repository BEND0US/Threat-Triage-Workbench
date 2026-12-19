"""Run a parser in a separate process that can be killed when it overruns.

This is a reliability boundary (hangs, crashes), not a security sandbox: the
child has the same operating system privileges as the caller.
"""

import multiprocessing
from collections.abc import Callable
from multiprocessing.connection import Connection
from typing import Any

from app.core.errors import AnalysisError, InputError, LimitExceededError

_OK = b"0"
_ERRORS: dict[bytes, type[Exception]] = {
    b"1": InputError,
    b"2": LimitExceededError,
    b"3": AnalysisError,
}
_MAX_RESULT_BYTES = 256 * 1024 * 1024


def _child(conn: Connection, func: Callable[..., bytes], args: tuple[Any, ...]) -> None:
    try:
        message = _OK + func(*args)
    except Exception as exc:
        for code, kind in _ERRORS.items():
            if isinstance(exc, kind):
                message = code + str(exc).encode()
                break
        else:
            # Only the type: exception text may quote sample content.
            message = b"3" + f"analyzer failed: {type(exc).__name__}".encode()
    conn.send_bytes(message)
    conn.close()


def run_isolated(func: Callable[..., bytes], args: tuple[Any, ...], timeout: float) -> bytes:
    """Call module-level ``func(*args)`` in a fresh process and return its bytes."""
    ctx = multiprocessing.get_context("spawn")
    receiver, sender = ctx.Pipe(duplex=False)
    process = ctx.Process(target=_child, args=(sender, func, args), daemon=True)
    process.start()
    sender.close()  # so that a crashed child yields EOFError instead of a hang
    try:
        if not receiver.poll(timeout):
            raise LimitExceededError(f"analysis exceeded the {timeout:g} second limit")
        try:
            message = receiver.recv_bytes(_MAX_RESULT_BYTES)
        except (EOFError, OSError):
            raise AnalysisError("analysis process ended without a result") from None
    finally:
        receiver.close()
        process.join(0.5)
        if process.is_alive():
            process.kill()
            process.join()
    code, body = message[:1], message[1:]
    if code != _OK:
        raise _ERRORS[code](body.decode("utf-8", "replace"))
    return body
