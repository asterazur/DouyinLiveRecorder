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

LOCK_NAME = Path("maintenance", ".locks", "runtime.lock")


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
        # A fresh standalone installation has no maintenance tree. Validate
        # each parent before descending, even if a concurrent starter won mkdir.
        parent = self.root
        for part in LOCK_NAME.parent.parts:
            parent = parent / part
            try:
                parent.mkdir()
            except FileExistsError:
                pass
            _plain(parent, directory=True)
        path = parent / LOCK_NAME.name
        try:
            _plain(path)
        except FileNotFoundError:
            pass
        handle = path.open("a+b")
        try:
            _plain(parent.parent, directory=True)
            _plain(parent, directory=True)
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
                    "(another recorder, maintenance or unavailable lock): " + str(error)) from None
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
        self._core_checked = False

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
        self._core_checked = False
        if identity is None:
            # Source development is not an authenticated frozen release.
            # main obtains identity from current_build_identity, not arguments.
            self._core_checked = True
            return None
        from core_recovery import ensure_core_reference
        from dependency_install import InstallProgress
        progress = InstallProgress(on_progress, stop_event)
        progress.check()
        result = ensure_core_reference(self.root, identity, progress=progress)
        progress.check()
        self._core_checked = True
        return result

    def prepare_dependencies(self, *, stop_event=None, on_progress=None,
                             on_removed=None, on_manifest_preserved=None,
                             authorize_repair=None,
                             authorize_manual=None, authorize_manifest_recovery=None,
                             authorize_action=None, automatic_recovery=False,
                             manual_components=()):
        """Called only after the core gate; no runtime binding before success."""
        if self.owner.handle is None or not self._core_checked:
            raise StartupError("Dependencies require completed core gate and ownership")
        from dependency_startup import prepare_dependencies
        extractor = None
        # A genuinely absent extractor permits ZIP. An unsafe or invalid
        # existing entry must fail, rather than silently selecting ZIP.
        for path in (self.root / "Tools", self.root / "Tools" / "7zr",
                     self.root / "Tools" / "7zr" / "7zr.exe"):
            try:
                _plain(path, directory=path.name != "7zr.exe")
            except FileNotFoundError:
                break
        else:
            extractor = path
        return prepare_dependencies(
            self.root, extractor=extractor, stop_event=stop_event,
            on_progress=on_progress, on_removed=on_removed,
            on_manifest_preserved=on_manifest_preserved,
            authorize_repair=authorize_repair, preserve_download_on_stop=True,
            authorize_manual=authorize_manual,
            authorize_manifest_recovery=authorize_manifest_recovery,
            authorize_action=authorize_action, automatic_recovery=automatic_recovery,
            manual_components=manual_components)

    def close_control(self):
        self.control.close()

    def close(self):
        """For isolated tests. Production retains owner until process exit."""
        try:
            self.close_control()
        finally:
            self.owner.close()
