"""The Windows-only entry point must reject other OSs before side effects."""
import ast
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest

MAIN = Path(__file__).resolve().parents[1] / "main.py"


class PlatformScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(MAIN.read_text(encoding="utf-8-sig"))
        cls.guard = cls.tree.body[4]

    def test_guard_before_project_imports(self):
        # The module docstring and three standard-library imports are safe.
        self.assertIsInstance(self.guard, ast.If)
        self.assertEqual(ast.unparse(self.guard.test), "os.name != 'nt'")
        for node in self.tree.body[1:4]:
            self.assertIsInstance(node, ast.Import)
        self.assertEqual(
            [alias.name for node in self.tree.body[1:4] for alias in node.names],
            ["asyncio", "os", "sys"])
        self.assertFalse(self.guard.orelse)

    def evaluate_guard(self, name):
        module = ast.Module(body=[self.guard], type_ignores=[])
        exec(compile(module, str(MAIN), "exec"),
             {"os": SimpleNamespace(name=name), "sys": sys})

    def test_non_windows_fails_with_clear_message(self):
        for name in ("posix", "java"):
            with self.subTest(name=name), self.assertRaises(SystemExit) as result:
                self.evaluate_guard(name)
            self.assertIn("Windows only", result.exception.code)
            self.assertIn("Linux and macOS", result.exception.code)

    def test_windows_passes_guard(self):
        self.evaluate_guard("nt")


if __name__ == "__main__":
    unittest.main()
