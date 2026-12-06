"""Per-instance, local-only graceful shutdown control for DouyinLiveRecorder.

The recorder publishes a short-lived control descriptor in its own logs directory.
An external client supplies the per-instance token to a loopback TCP listener.
No process is ever killed by this module.
"""
import argparse
import hmac
import json
import os
import secrets
import socket
import tempfile
import threading
import time

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 4096


def descriptor_path(application_directory, pid):
    return os.path.join(
        application_directory, "logs", "runtime_control.%d.json" % int(pid)
    )


def _receive_line(connection):
    chunks = bytearray()
    deadline = time.monotonic() + 2.0
    while len(chunks) < MAX_MESSAGE_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("Control message deadline exceeded")
        connection.settimeout(remaining)
        part = connection.recv(1)
        if not part:
            break
        if part == b"\n":
            return json.loads(chunks.decode("utf-8"))
        chunks.extend(part)
    raise ValueError("Invalid or oversized control message")


def _send_json(connection, data):
    connection.sendall(
        (json.dumps(data, separators=(",", ":")) + "\n").encode("utf-8")
    )


class ShutdownControlServer:
    def __init__(self, application_directory, request_shutdown):
        self.pid = os.getpid()
        self.path = descriptor_path(application_directory, self.pid)
        self.instance_id = secrets.token_hex(16)
        self.token = secrets.token_hex(32)
        self.request_shutdown = request_shutdown
        self.authorization = None
        self._closed = threading.Event()
        self._socket = None
        self._thread = None

    def start(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            listener.settimeout(0.5)
            self._socket = listener
            descriptor = {
                "protocol_version": PROTOCOL_VERSION,
                "pid": self.pid,
                "instance_id": self.instance_id,
                "port": listener.getsockname()[1],
                "token": self.token,
            }
            temporary = None
            try:
                fd, temporary = tempfile.mkstemp(
                    prefix=".runtime_control.", suffix=".tmp",
                    dir=os.path.dirname(self.path)
                )
                with os.fdopen(fd, "w", encoding="utf-8") as output:
                    json.dump(descriptor, output)
                    output.write("\n")
                os.replace(temporary, self.path)
            finally:
                if temporary and os.path.exists(temporary):
                    os.unlink(temporary)
            self._thread = threading.Thread(
                target=self._serve, name="DLRShutdownControl", daemon=True
            )
            self._thread.start()
        except Exception:
            listener.close()
            self._socket = None
            # A descriptor may already have been published before thread
            # startup failed. Remove only this instance's descriptor.
            self._remove_descriptor()
            raise

    def _serve(self):
        while not self._closed.is_set():
            try:
                connection, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with connection:
                connection.settimeout(2.0)
                try:
                    request = _receive_line(connection)
                    authenticated = (
                        isinstance(request, dict)
                        and request.get("protocol_version") == PROTOCOL_VERSION
                        and request.get("pid") == self.pid
                        and request.get("instance_id") == self.instance_id
                        and isinstance(request.get("token"), str)
                        and hmac.compare_digest(request["token"], self.token)
                    )
                    if not authenticated:
                        _send_json(connection, {"status": "rejected"})
                        continue
                    command = request.get("command")
                    response = {
                        "status": "accepted",
                        "pid": self.pid,
                        "instance_id": self.instance_id,
                    }
                    if command == "shutdown":
                        self.request_shutdown("external_request")
                    elif command == "dependency_status" and self.authorization is not None:
                        response["pending"] = self.authorization.pending()
                    elif command == "dependency_decision" and self.authorization is not None:
                        if not self.authorization.decide(request.get("request_id"),
                                                         request.get("decision")):
                            response = {"status": "rejected"}
                    else:
                        response = {"status": "rejected"}
                    _send_json(connection, response)
                except (OSError, ValueError, TypeError, UnicodeError):
                    pass

    def close(self):
        self._closed.set()
        if self._socket is not None:
            self._socket.close()
        if self._thread is not None and self._thread.ident is not None:
            self._thread.join(timeout=2.0)
        self._remove_descriptor()

    def _remove_descriptor(self):
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                state = json.load(handle)
            if isinstance(state, dict) and state.get("instance_id") == self.instance_id:
                os.unlink(self.path)
        except (OSError, ValueError, TypeError):
            pass


def _request(application_directory, pid, command, *, expected_instance=None, fields=None):
    """Authenticate one local request using the target instance descriptor."""
    path = descriptor_path(application_directory, pid)
    with open(path, "r", encoding="utf-8") as handle:
        descriptor = json.load(handle)
    if (
        not isinstance(descriptor, dict)
        or descriptor.get("protocol_version") != PROTOCOL_VERSION
        or type(descriptor.get("pid")) is not int
        or descriptor["pid"] != int(pid)
        or not isinstance(descriptor.get("instance_id"), str)
        or not isinstance(descriptor.get("token"), str)
        or type(descriptor.get("port")) is not int
        or not (1 <= descriptor["port"] <= 65535)
    ):
        raise ValueError("Invalid shutdown control descriptor")

    if expected_instance is not None and descriptor["instance_id"] != expected_instance:
        raise RuntimeError("Control descriptor belongs to a different instance")
    request = {
        "protocol_version": PROTOCOL_VERSION,
        "command": command,
        "pid": int(pid),
        "instance_id": descriptor["instance_id"],
        "token": descriptor["token"],
    }
    if fields is not None:
        request.update(fields)
    with socket.create_connection(("127.0.0.1", descriptor["port"]), timeout=3.0) as connection:
        connection.settimeout(3.0)
        _send_json(connection, request)
        response = _receive_line(connection)
    if (
        not isinstance(response, dict)
        or response.get("status") != "accepted"
        or response.get("pid") != int(pid)
        or response.get("instance_id") != descriptor["instance_id"]
    ):
        raise RuntimeError("Control request rejected by recorder")
    return response


def request_shutdown(application_directory, pid):
    """Ask ONE instance in this installation to stop, never kill it."""
    return _request(application_directory, pid, "shutdown")


def dependency_status(application_directory, pid):
    return _request(application_directory, pid, "dependency_status")


def dependency_decision(application_directory, pid, instance_id, request_id, decision):
    if not isinstance(instance_id, str) or not instance_id:
        raise ValueError("Expected instance ID required")
    return _request(application_directory, pid, "dependency_decision",
                    expected_instance=instance_id,
                    fields={"request_id": request_id, "decision": decision})


def dependency_cli(arguments, application_directory):
    """Noninteractive client for a second terminal or automation/test harness."""
    parser = argparse.ArgumentParser(description="Inspect or answer one DLR startup request")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--dependency-status", action="store_true")
    modes.add_argument("--dependency-decision", action="store_true")
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--instance-id")
    parser.add_argument("--request-id")
    parser.add_argument("--decision", choices=("manual", "repair", "recover", "abort"))
    options = parser.parse_args(arguments)
    if options.pid <= 0:
        parser.error("--pid must be positive")
    try:
        if options.dependency_status:
            if any((options.instance_id, options.request_id, options.decision)):
                parser.error("Status takes only --pid")
            response = dependency_status(application_directory, options.pid)
        else:
            if not all((options.instance_id, options.request_id, options.decision)):
                parser.error("Decision requires --instance-id, --request-id and --decision")
            response = dependency_decision(
                application_directory, options.pid, options.instance_id,
                options.request_id, options.decision)
    except (OSError, ValueError, RuntimeError) as error:
        print("DLR dependency control failed: %s" % error)
        return 1
    print(json.dumps(response, ensure_ascii=True))
    return 0


def shutdown_cli(arguments, application_directory):
    parser = argparse.ArgumentParser(
        description="Request graceful shutdown of a DLR instance in this installation"
    )
    parser.add_argument("--stop", action="store_true", required=True)
    parser.add_argument("--pid", type=int, required=True)
    options = parser.parse_args(arguments)
    if options.pid <= 0:
        parser.error("--pid must be positive")
    try:
        request_shutdown(application_directory, options.pid)
    except (OSError, ValueError, RuntimeError) as error:
        print("DLR shutdown request failed: %s" % error)
        return 1
    print("DLR shutdown request accepted for PID %d" % options.pid)
    return 0
