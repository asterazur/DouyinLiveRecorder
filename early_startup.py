"""Installation lifetime admission and early authenticated control.

Only cooperating recorder processes are serialized. The lock is held by
the OS, not by a PID file; its persistent filename must never be removed
while an installation may be in use. No recorder/dependency imports here.
"""
import os
from pathlib import Path
import stat
import sys

from shutdown_control import ShutdownControlServer

LOCK_NAME = ".dlr-runtime.lock"


class StartupError(RuntimeError):
    pass


def application_root():
    entry = sys.executable if getattr(sys, "frozen", False) else sys.argv[0]
    return Path(entry).resolve(strict=True).parent


def _plain(path, *, directory=False):
    info = path.lstat()
    if (getattr(info, "st_file_attributes", 0) & 0x400
            or not (stat.S_ISDIR(info.st_mode) if directory
                    else stat.S_ISREG(info.st_mode))
            or (not directory and info.st_nlink != 1)):
        raise StartupError("Unsafe startup filesystem entry: " + path.name)
    return info


class InstallationOwner:
    """Hold an exclusive byte lock for the entire recorder process lifetime."""
    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)
        self.handle = None

    def acquire(self):
        if self.handle is not None:
            raise StartupError("Installation ownership already acquired")
        _plain(self.root, directory=True)
        path = self.root / LOCK_NAME
        try:
            _plain(path)
        except FileNotFoundError:
            pass
        handle = path.open("a+b")
        try:
            info = _plain(path)
            opened = os.fstat(handle.fileno())
            if (info.st_dev, info.st_ino) != (opened.st_dev, opened.st_ino):
                raise StartupError("Installation lock changed during open")
            handle.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    # Allows isolated ownership tests outside Windows.
                    # main.py continues to reject non-Windows execution.
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                raise StartupError(
                    "Cannot acquire exclusive installation ownership "
                    "(another recorder or unavailable lock): " + str(error)) from None
        except BaseException:
            handle.close()
            raise
        self.handle = handle
        return self

    def close(self):
        if self.handle is not None:
            self.handle.close()
            self.handle = None


class EarlyStartup:
    """Own the root before opening control or permitting core verification."""
    def __init__(self, root, request_shutdown):
        self.owner = InstallationOwner(root)
        self.root = self.owner.root
        self.control = ShutdownControlServer(str(self.root), request_shutdown)

    def start(self):
        self.owner.acquire()
        try:
            logs = self.root / "logs"
            logs.mkdir(exist_ok=True)
            _plain(logs, directory=True)
            self.control.start()
        except BaseException:
            try:
                self.control.close()
            finally:
                self.owner.close()
            raise
        return self

    def verify_core(self, identity, *, stop_event=None, on_progress=None):
        if self.owner.handle is None:
            raise StartupError("Core verification requires installation ownership")
        if identity is None:
            # Source development is not an authenticated frozen release.
            # main obtains identity from current_build_identity, not arguments.
            return None
        from core_recovery import ensure_core_reference
        from dependency_install import InstallProgress
        progress = InstallProgress(on_progress, stop_event)
        progress.check()
        result = ensure_core_reference(self.root, identity, progress=progress)
        progress.check()
        return result

    def close_control(self):
        self.control.close()

    def close(self):
        """For isolated tests. Production retains owner until process exit."""
        try:
            self.close_control()
        finally:
            self.owner.close()
