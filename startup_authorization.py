"""Single-use, instance-local startup decisions.

No approval is persisted. The recorder owns the request and its allowed
choices; a client can only answer the current request. Authentication is
provided by the existing local control server, not by the request ID.
"""
import argparse
import math
import secrets
import threading
import time

from archive_extract import ArchiveCancelled


def manual_enrollment_arguments(arguments):
    """Manual enrollment is a per-launch request, never a saved approval."""
    parser = argparse.ArgumentParser(description="DouyinLiveRecorder startup")
    parser.add_argument("--manual-dependency", choices=("ffmpeg", "node"),
                        nargs="+", action="extend", default=[])
    return frozenset(parser.parse_args(arguments).manual_dependency)


class StartupAuthorization:
    def __init__(self, *, stop_event, announce=None, timeout=None):
        if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
            raise ValueError("Positive finite authorization timeout or None required")
        self.stop_event = stop_event
        self.announce = announce
        self.timeout = timeout
        self._condition = threading.Condition()
        self._pending = None
        self._answer = None
        self._deadline = None

    def _live(self):
        return (self._pending is not None and self._answer is None
                and not self.stop_event.is_set()
                and (self._deadline is None or time.monotonic() < self._deadline))

    def pending(self):
        with self._condition:
            if not self._live():
                return None
            return {**self._pending, "choices": list(self._pending["choices"])}

    def decide(self, request_id, decision):
        with self._condition:
            if (not self._live() or not isinstance(request_id, str)
                    or request_id != self._pending["request_id"]
                    or not isinstance(decision, str)
                    or decision not in self._pending["choices"]):
                return False
            self._answer = decision
            self._condition.notify_all()
            return True

    def _ask(self, component, status, reason, choices):
        if self.stop_event.is_set():
            raise ArchiveCancelled("Startup authorization cancelled")
        with self._condition:
            if self._pending is not None:
                raise RuntimeError("Concurrent startup authorization request")
            # Bound response size even for non-ASCII diagnostics; no secrets
            # or control tokens belong in the public request.
            request = {
                "request_id": secrets.token_hex(16),
                "component": component,
                "status": status,
                "reason": str(reason)[:240],
                "choices": list(choices),
                "timeout_seconds": self.timeout,
            }
            self._pending = request
            self._deadline = None if self.timeout is None else time.monotonic() + self.timeout
            self._answer = None
        try:
            if self.announce is not None:
                self.announce({**request, "choices": list(choices)})
            with self._condition:
                while True:
                    if self.stop_event.is_set():
                        raise ArchiveCancelled("Startup authorization cancelled")
                    if self._answer is not None:
                        return self._answer
                    if self._deadline is None:
                        self._condition.wait(0.1)
                    else:
                        remaining = self._deadline - time.monotonic()
                        if remaining <= 0:
                            return "abort"
                        self._condition.wait(min(remaining, 0.1))
        finally:
            with self._condition:
                self._pending = None
                self._answer = None
                self._deadline = None

    def choose_dependency(self, assessment):
        if assessment.component not in ("ffmpeg", "node"):
            raise ValueError("Unsupported dependency authorization")
        if assessment.status == "unregistered":
            choices = ("manual", "repair", "abort")
        elif assessment.status == "repair_required":
            choices = ("repair", "abort")
        else:
            raise ValueError("Unsupported dependency authorization state")
        return self._ask(assessment.component, assessment.status,
                         assessment.reason, choices)

    def recover_manifest(self, reason):
        return self._ask("manifest", "invalid", reason,
                         ("recover", "abort")) == "recover"
