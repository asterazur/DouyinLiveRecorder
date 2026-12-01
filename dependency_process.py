"""Bounded owned native subprocesses for verified dependency operations."""
import subprocess
import threading
import time

from archive_extract import ArchiveError, _check


def run_owned_native(args, cwd, progress, *, timeout, limit=1024 * 1024,
                     stdout_callback=None, env=None, label="Dependency",
                     input_data=None, allow_stderr=False):
    """Bound stdout/stderr separately; cancel and reap this native child.

    Callbacks run on the owner thread. Only use direct native executables
    with no descendant pipe writers; no shell or process-tree claim.
    """
    _check(progress)
    if input_data is not None and not isinstance(input_data, bytes):
        raise ArchiveError("Native subprocess input must be bytes")
    buffers = [bytearray(), bytearray()]
    buffer_lock = threading.Lock()
    consumed = 0

    def report_stdout():
        nonlocal consumed
        if stdout_callback is None:
            return
        with buffer_lock:
            data = bytes(buffers[0][consumed:])
            consumed += len(data)
        if data:
            _check(progress)
            stdout_callback(data)

    overflow = threading.Event()
    read_error = threading.Event()

    def drain(stream, buffer):
        try:
            while not overflow.is_set():
                data = stream.read1(65536)
                if not data:
                    return
                if len(buffer) + len(data) > limit:
                    overflow.set()
                    return
                with buffer_lock:
                    buffer.extend(data)
        except (OSError, ValueError):
            read_error.set()

    def feed(stream):
        try:
            with stream:
                stream.write(input_data)
        except (OSError, ValueError):
            read_error.set()

    try:
        child = subprocess.Popen(
            args, cwd=str(cwd),
            stdin=subprocess.DEVNULL if input_data is None else subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            **({"env": env} if env is not None else {}),
        )
        readers = [
            threading.Thread(target=drain, args=(stream, buffer), daemon=True)
            for stream, buffer in zip((child.stdout, child.stderr), buffers)
        ]
        writer = (threading.Thread(target=feed, args=(child.stdin,), daemon=True)
                  if input_data is not None else None)
        workers = readers + ([writer] if writer is not None else [])
        deadline = time.monotonic() + timeout
        try:
            for worker in workers:
                worker.start()
            while child.poll() is None:
                _check(progress)
                if overflow.is_set() or read_error.is_set():
                    raise ArchiveError(label + " subprocess output limit or read failure")
                if time.monotonic() >= deadline:
                    raise ArchiveError(label + " subprocess timed out")
                report_stdout()
                _check(progress)
                time.sleep(0.05)
            for worker in workers:
                worker.join(max(0, deadline - time.monotonic()))
            _check(progress)
            if (any(worker.is_alive() for worker in workers)
                    or overflow.is_set() or read_error.is_set()):
                raise ArchiveError(label + " subprocess output limit or read failure")
            if child.returncode != 0 or (buffers[1] and not allow_stderr):
                raise ArchiveError(label + " subprocess failed or reported diagnostics")
            report_stdout()
            _check(progress)
            return bytes(buffers[0])
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
            for worker in workers:
                if worker.ident is not None:
                    worker.join(timeout=2)
            if writer is not None and not writer.is_alive():
                child.stdin.close()
            # Approved native commands have no descendant pipe writers.
            # Do not block on a buffered stream held by a live reader.
            for reader, stream in zip(readers, (child.stdout, child.stderr)):
                if not reader.is_alive():
                    stream.close()
    except (OSError, subprocess.SubprocessError) as exc:
        _check(progress)
        raise ArchiveError(label + " subprocess operation failed") from None
