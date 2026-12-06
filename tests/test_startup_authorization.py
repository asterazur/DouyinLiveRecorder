"""Authenticated startup decisions without starting the real recorder."""
import ast
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveCancelled, ArchiveError
from dependency_startup import Assessment
from shutdown_control import (ShutdownControlServer, dependency_status,
                              dependency_decision, request_shutdown,
                              dependency_cli, descriptor_path, _request)
from startup_authorization import StartupAuthorization

ROOT = Path(__file__).resolve().parents[1]


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.stop = threading.Event()
        self.announced = threading.Event()
        self.broker = StartupAuthorization(
            stop_event=self.stop, announce=lambda _: self.announced.set(), timeout=5)
        self.server = ShutdownControlServer(str(self.root), lambda _: self.stop.set())
        self.server.authorization = self.broker
        self.server.start()
        self.addCleanup(self.server.close)
        self.addCleanup(self.stop.set)
        self.pid = os.getpid()
        self.results = []
        self.errors = []

    def begin(self, status="unregistered", component="ffmpeg", manifest=False):
        self.announced.clear()
        def work():
            try:
                result = (self.broker.recover_manifest("bad reference") if manifest
                          else self.broker.choose_dependency(Assessment(component, status, "fixture")))
                self.results.append(result)
            except Exception as error:
                self.errors.append(error)
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 1)
        self.assertTrue(self.announced.wait(2))
        pending = dependency_status(self.root, self.pid)["pending"]
        self.assertIsNotNone(pending)
        return thread, pending

    def answer(self, request, decision, instance=None):
        return dependency_decision(
            self.root, self.pid, instance or self.server.instance_id,
            request["request_id"], decision)

    def done(self, thread):
        thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_idle_status_and_no_unsolicited_decision(self):
        self.assertIsNone(dependency_status(self.root, self.pid)["pending"])
        with self.assertRaises(RuntimeError):
            self.answer({"request_id": "unknown"}, "repair")

    def test_unregistered_one_choice_and_replay_refused(self):
        thread, request = self.begin()
        self.assertEqual(request["choices"], ["manual", "repair", "abort"])
        self.assertNotIn("token", request)
        self.assertEqual(self.answer(request, "manual")["status"], "accepted")
        self.done(thread)
        self.assertEqual(self.results, ["manual"])
        self.assertIsNone(dependency_status(self.root, self.pid)["pending"])
        with self.assertRaises(RuntimeError):
            self.answer(request, "manual")

    def test_repair_only_state_rejects_manual(self):
        thread, request = self.begin(status="repair_required")
        self.assertEqual(request["choices"], ["repair", "abort"])
        with self.assertRaises(RuntimeError):
            self.answer(request, "manual")
        self.answer(request, "repair")
        self.done(thread)
        self.assertEqual(self.results, ["repair"])

    def test_abort_does_not_authorize_repair(self):
        thread, request = self.begin()
        self.answer(request, "abort")
        self.done(thread)
        self.assertEqual(self.results, ["abort"])

    def test_manifest_request_has_distinct_choices(self):
        thread, request = self.begin(manifest=True)
        self.assertEqual(request["component"], "manifest")
        self.assertEqual(request["choices"], ["recover", "abort"])
        with self.assertRaises(RuntimeError):
            self.answer(request, "repair")
        self.answer(request, "recover")
        self.done(thread)
        self.assertEqual(self.results, [True])

    def test_manifest_abort_returns_false(self):
        thread, request = self.begin(manifest=True)
        self.answer(request, "abort")
        self.done(thread)
        self.assertEqual(self.results, [False])

    def test_old_request_cannot_authorize_new_component(self):
        first, request = self.begin()
        self.answer(request, "manual")
        self.done(first)
        second, new_request = self.begin(component="node")
        self.assertNotEqual(request["request_id"], new_request["request_id"])
        with self.assertRaises(RuntimeError):
            self.answer(request, "manual")
        self.answer(new_request, "repair")
        self.done(second)
        self.assertEqual(self.results, ["manual", "repair"])

    def test_wrong_instance_and_wrong_token_rejected(self):
        thread, request = self.begin()
        with self.assertRaises(RuntimeError):
            self.answer(request, "manual", instance="stale")
        with self.assertRaises(RuntimeError):
            _request(self.root, self.pid, "dependency_decision",
                     fields={"token": "wrong", "request_id": request["request_id"],
                             "decision": "manual"})
        self.answer(request, "abort")
        self.done(thread)
        self.assertEqual(self.results, ["abort"])

    def test_shutdown_interrupts_wait(self):
        thread, request = self.begin()
        request_shutdown(self.root, self.pid)
        self.done(thread)
        self.assertEqual(len(self.errors), 1)
        self.assertIsInstance(self.errors[0], ArchiveCancelled)
        with self.assertRaises(RuntimeError):
            self.answer(request, "repair")

    def test_timeout_denies_and_clears(self):
        self.broker.timeout = .05
        result = self.broker.choose_dependency(Assessment("ffmpeg", "unregistered"))
        self.assertEqual(result, "abort")
        self.assertIsNone(self.broker.pending())

    def test_no_default_timeout_and_shutdown_still_available(self):
        self.broker.timeout = None
        thread, request = self.begin()
        self.assertIsNone(request["timeout_seconds"])
        self.assertIsNone(self.broker._deadline)
        self.answer(request, "manual")
        self.done(thread)
        self.assertEqual(self.results, ["manual"])

    def test_manual_enrollment_arguments_are_explicit_and_component_specific(self):
        from startup_authorization import manual_enrollment_arguments
        self.assertEqual(manual_enrollment_arguments([]), frozenset())
        self.assertEqual(manual_enrollment_arguments(["--manual-dependency", "node"]),
                         frozenset({"node"}))
        self.assertEqual(manual_enrollment_arguments([
            "--manual-dependency", "node", "--manual-dependency", "ffmpeg"]),
            frozenset({"node", "ffmpeg"}))
        self.assertEqual(manual_enrollment_arguments([
            "--manual-dependency", "ffmpeg", "node"]), frozenset({"node", "ffmpeg"}))
        with self.assertRaises(SystemExit):
            manual_enrollment_arguments(["--manual-dependency"])
        with self.assertRaises(SystemExit):
            manual_enrollment_arguments(["--manual-dependency", "all"])

    def test_announcement_failure_clears_request(self):
        def fail(_):
            raise OSError("fixture")
        self.broker.announce = fail
        with self.assertRaises(OSError):
            self.broker.choose_dependency(Assessment("node", "unregistered"))
        self.assertIsNone(self.broker.pending())

    def test_concurrent_request_cannot_replace_pending(self):
        thread, request = self.begin()
        with self.assertRaises(RuntimeError):
            self.broker.recover_manifest("bad")
        self.assertEqual(self.broker.pending()["request_id"], request["request_id"])
        self.answer(request, "abort")
        self.done(thread)

    def test_cli_status_and_decision(self):
        thread, request = self.begin()
        with patch("builtins.print") as output:
            self.assertEqual(dependency_cli(["--dependency-status", "--pid", str(self.pid)], self.root), 0)
            response = json.loads(output.call_args.args[0])
            self.assertEqual(response["pending"]["request_id"], request["request_id"])
        self.assertEqual(dependency_cli([
            "--dependency-decision", "--pid", str(self.pid),
            "--instance-id", self.server.instance_id,
            "--request-id", request["request_id"], "--decision", "abort"], self.root), 0)
        self.done(thread)
        self.assertEqual(self.results, ["abort"])

    def test_main_wires_clients_and_policy_before_runtime(self):
        source = (ROOT / "main.py").read_text(encoding="utf-8-sig")
        ast.parse(source)
        self.assertLess(source.index('if "--dependency-status"'),
                        source.index("EarlyStartup(application_root()"))
        self.assertIn("authorize_action=_authorization.choose_dependency", source)
        self.assertIn("automatic_recovery=True, manual_components=_manual_components", source)
        self.assertNotIn("authorize_manifest_recovery=_authorization.recover_manifest", source)


if __name__ == "__main__":
    unittest.main()
