"""Regression guard against the HexStrike-class bug (CVE-2025-35028,
CVSS 9.1, unauthenticated RCE as root): an MCP tool server must never build a
*locally executed* command with ``shell=True`` or ``os.system()``. Praetor's
local runners use argv lists (see tools/network/run_tool.py). This test
parses every module with ast — not a text grep — so a payload template that
merely contains the string ``shell=True`` (sent to a *target*, never
executed locally, e.g. tools/exploit/escalate_ssti.py) is not an actual call
and does not trip this.

Run: uv run python -m unittest tests.test_no_local_shell_injection -v
"""

import ast
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "praetor"

_SUBPROCESS_SHELL_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}


class _ShellCallVisitor(ast.NodeVisitor):
    def __init__(self):
        self.hits: list[tuple[int, str]] = []

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "system"
            and isinstance(func.value, ast.Name)
            and func.value.id == "os"
        ):
            self.hits.append((node.lineno, "os.system(...)"))
        elif isinstance(func, ast.Attribute) and func.attr in _SUBPROCESS_SHELL_FUNCS:
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.hits.append((node.lineno, f"subprocess.{func.attr}(..., shell=True)"))
        self.generic_visit(node)


class NoLocalShellInjectionTest(unittest.TestCase):
    def test_no_shell_true_or_os_system_calls_in_src(self):
        hits: list[str] = []
        for path in sorted(SRC.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            visitor = _ShellCallVisitor()
            visitor.visit(tree)
            for lineno, what in visitor.hits:
                hits.append(f"{path.relative_to(SRC)}:{lineno}: {what}")
        self.assertEqual(
            hits,
            [],
            "Local shell=True / os.system() call(s) found below. Use an argv "
            "list instead (see tools/network/run_tool.py for the pattern):\n"
            + "\n".join(hits),
        )


if __name__ == "__main__":
    unittest.main()
