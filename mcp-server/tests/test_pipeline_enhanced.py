"""Tests for enhanced pipeline_tool: parallel groups, JSON-path extraction,
conditionals, for-each loops, batch_call, and search_tools."""

from __future__ import annotations

import json
import os
import tempfile
import unittest


def _stub_mcp():
    """Minimal MCP stub with a tool manager that tracks registered tools."""
    captured: dict = {}

    class _ToolManager:
        def __init__(self):
            self._tools: dict = {}

    class _FakeTool:
        def __init__(self, f):
            self.fn = f
            self.name = f.__name__
            self.description = f.__doc__ or ""
            self.parameters = {}

        async def run(self, args, context=None):
            return await self.fn(**args)

    class _Stub:
        def __init__(self):
            self._tool_manager = _ToolManager()

        def tool(self, *a, **kw):
            def deco(fn):
                captured[fn.__name__] = fn
                self._tool_manager._tools[fn.__name__] = _FakeTool(fn)
                return fn
            return deco

    stub = _Stub()
    return stub, captured


def _register_echo_tools(stub):
    """Register simple echo tools for testing pipeline composition."""
    @stub.tool()
    async def echo(text: str = "") -> str:
        return json.dumps({"echo": text, "ok": True})

    @stub.tool()
    async def upper(text: str = "") -> str:
        return json.dumps({"result": text.upper(), "ok": True})

    @stub.tool()
    async def fail_tool() -> str:
        raise RuntimeError("intentional failure")

    @stub.tool()
    async def add(a: int = 0, b: int = 0) -> str:
        return json.dumps({"sum": a + b})

    @stub.tool()
    async def list_items() -> str:
        return json.dumps({"items": ["alpha", "beta", "gamma"]})


class TestSubstituteRefs(unittest.TestCase):
    """Unit tests for the enhanced _substitute_refs with JSON-path."""

    def test_basic_prev(self):
        from praetor.tools.pipeline_tool import _substitute_refs
        result = _substitute_refs("got $prev", ['hello'])
        self.assertEqual(result, "got hello")

    def test_step_ref(self):
        from praetor.tools.pipeline_tool import _substitute_refs
        result = _substitute_refs("$step.0 and $step.1", ['a', 'b'])
        self.assertEqual(result, "a and b")

    def test_jsonpath_extraction(self):
        from praetor.tools.pipeline_tool import _substitute_refs
        data = json.dumps({"name": "test", "id": 42})
        result = _substitute_refs("$prev:$.name", [data])
        self.assertEqual(result, "test")

    def test_jsonpath_nested(self):
        from praetor.tools.pipeline_tool import _substitute_refs
        data = json.dumps({"a": {"b": {"c": "deep"}}})
        result = _substitute_refs("$prev:$.a.b.c", [data])
        self.assertEqual(result, "deep")

    def test_jsonpath_array_index(self):
        from praetor.tools.pipeline_tool import _substitute_refs
        data = json.dumps({"items": ["x", "y", "z"]})
        result = _substitute_refs("$prev:$.items[1]", [data])
        self.assertEqual(result, "y")

    def test_jsonpath_wildcard(self):
        from praetor.tools.pipeline_tool import _extract_jsonpath
        data = json.dumps({"endpoints": [
            {"url": "/a"}, {"url": "/b"}, {"url": "/c"}
        ]})
        result = _extract_jsonpath(data, "$.endpoints[*].url")
        self.assertEqual(json.loads(result), ["/a", "/b", "/c"])

    def test_step_with_jsonpath(self):
        from praetor.tools.pipeline_tool import _substitute_refs
        data = json.dumps({"proxy_history_index": 99})
        result = _substitute_refs("$step.0:$.proxy_history_index", [data])
        self.assertEqual(result, "99")

    def test_jsonpath_graceful_fallback(self):
        from praetor.tools.pipeline_tool import _substitute_refs
        result = _substitute_refs("$prev:$.nonexistent", ['not json'])
        self.assertEqual(result, "not json")


class TestEvalCondition(unittest.TestCase):

    def test_contains(self):
        from praetor.tools.pipeline_tool import _eval_condition
        self.assertTrue(_eval_condition("hello contains 'ell'", []))
        self.assertFalse(_eval_condition("hello contains 'xyz'", []))

    def test_not_contains(self):
        from praetor.tools.pipeline_tool import _eval_condition
        self.assertTrue(_eval_condition("hello not_contains 'xyz'", []))
        self.assertFalse(_eval_condition("hello not_contains 'ell'", []))

    def test_equals(self):
        from praetor.tools.pipeline_tool import _eval_condition
        self.assertTrue(_eval_condition("200 == 200", []))
        self.assertFalse(_eval_condition("200 == 404", []))

    def test_empty_condition(self):
        from praetor.tools.pipeline_tool import _eval_condition
        self.assertTrue(_eval_condition("", []))
        self.assertTrue(_eval_condition(None, []))


class TestRunPipeline(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.orig_cwd = os.getcwd()
        os.chdir(self.tmpdir)

    def tearDown(self):
        os.chdir(self.orig_cwd)
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    async def _get_pipeline(self):
        """Register pipeline tools with echo helpers. Return captured dict."""
        import importlib
        import praetor.tools.pipeline_tool as pt
        importlib.reload(pt)
        stub, captured = _stub_mcp()
        _register_echo_tools(stub)
        pt.register(stub)
        return stub, captured

    async def test_sequential_basic(self):
        stub, captured = await self._get_pipeline()
        result = await captured["run_pipeline"](
            steps=[
                {"tool": "echo", "args": {"text": "hello"}},
                {"tool": "echo", "args": {"text": "world"}},
            ]
        )
        data = json.loads(result)
        self.assertEqual(data["echo"], "world")
        self.assertTrue(data["ok"])

    async def test_prev_forwarding(self):
        stub, captured = await self._get_pipeline()
        result = await captured["run_pipeline"](
            steps=[
                {"tool": "echo", "args": {"text": "hello"}},
                {"tool": "echo", "args": {"text": "got: $prev"}},
            ]
        )
        data = json.loads(result)
        self.assertIn("hello", data["echo"])

    async def test_jsonpath_forwarding(self):
        stub, captured = await self._get_pipeline()
        result = await captured["run_pipeline"](
            steps=[
                {"tool": "echo", "args": {"text": "test_value"}},
                {"tool": "echo", "args": {"text": "$step.0:$.echo"}},
            ]
        )
        data = json.loads(result)
        self.assertEqual(data["echo"], "test_value")

    async def test_conditional_skip(self):
        stub, captured = await self._get_pipeline()
        result = await captured["run_pipeline"](
            steps=[
                {"tool": "echo", "args": {"text": "no_error"}},
                {"tool": "fail_tool", "args": {},
                 "if": "$prev contains 'ERROR'"},
                {"tool": "echo", "args": {"text": "survived"}},
            ],
            return_all=True,
        )
        data = json.loads(result)
        self.assertEqual(len(data["results"]), 3)
        self.assertTrue(data["steps"][1].get("skipped"))

    async def test_conditional_execute(self):
        stub, captured = await self._get_pipeline()
        result = await captured["run_pipeline"](
            steps=[
                {"tool": "echo", "args": {"text": "has ERROR in it"}},
                {"tool": "echo", "args": {"text": "caught it"},
                 "if": "$prev contains 'ERROR'"},
            ],
            return_all=True,
        )
        data = json.loads(result)
        self.assertFalse(data["steps"][1].get("skipped"))

    async def test_parallel_group(self):
        stub, captured = await self._get_pipeline()
        result = await captured["run_pipeline"](
            steps=[
                {"parallel": [
                    {"tool": "echo", "args": {"text": "one"}},
                    {"tool": "echo", "args": {"text": "two"}},
                    {"tool": "echo", "args": {"text": "three"}},
                ]},
            ],
        )
        data = json.loads(result)
        self.assertIn("parallel_results", data)
        self.assertEqual(len(data["parallel_results"]), 3)

    async def test_for_each_loop(self):
        stub, captured = await self._get_pipeline()
        result = await captured["run_pipeline"](
            steps=[
                {"tool": "list_items", "args": {}},
                {"for_each": "$prev:$.items",
                 "tool": "upper",
                 "args": {"text": "$item"}},
            ],
        )
        data = json.loads(result)
        self.assertIn("loop_results", data)
        results = data["loop_results"]
        self.assertEqual(len(results), 3)
        first = json.loads(results[0])
        self.assertEqual(first["result"], "ALPHA")

    async def test_stop_on_error(self):
        stub, captured = await self._get_pipeline()
        result = await captured["run_pipeline"](
            steps=[
                {"tool": "echo", "args": {"text": "ok"}},
                {"tool": "fail_tool", "args": {}},
                {"tool": "echo", "args": {"text": "unreachable"}},
            ],
            stop_on_error=True,
        )
        data = json.loads(result)
        self.assertIn("error", data)
        self.assertEqual(data["completed"], 1)

    async def test_max_steps_limit(self):
        stub, captured = await self._get_pipeline()
        steps = [{"tool": "echo", "args": {"text": str(i)}} for i in range(35)]
        result = await captured["run_pipeline"](steps=steps)
        data = json.loads(result)
        self.assertIn("error", data)
        self.assertIn("max", data["error"])

    async def test_return_all(self):
        stub, captured = await self._get_pipeline()
        result = await captured["run_pipeline"](
            steps=[
                {"tool": "echo", "args": {"text": "a"}},
                {"tool": "echo", "args": {"text": "b"}},
            ],
            return_all=True,
        )
        data = json.loads(result)
        self.assertEqual(len(data["results"]), 2)
        self.assertEqual(len(data["steps"]), 2)


class TestBatchCall(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.orig_cwd = os.getcwd()
        os.chdir(self.tmpdir)

    def tearDown(self):
        os.chdir(self.orig_cwd)
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    async def _get_tools(self):
        import importlib
        import praetor.tools.pipeline_tool as pt
        importlib.reload(pt)
        stub, captured = _stub_mcp()
        _register_echo_tools(stub)
        pt.register(stub)
        return stub, captured

    async def test_parallel_execution(self):
        stub, captured = await self._get_tools()
        result = await captured["batch_call"](
            calls=[
                {"tool": "echo", "args": {"text": "one"}},
                {"tool": "echo", "args": {"text": "two"}},
                {"tool": "add", "args": {"a": 3, "b": 4}},
            ]
        )
        data = json.loads(result)
        self.assertEqual(len(data["results"]), 3)
        self.assertTrue(all(r["ok"] for r in data["results"]))
        sums = json.loads(data["results"][2]["result"])
        self.assertEqual(sums["sum"], 7)

    async def test_partial_failure(self):
        stub, captured = await self._get_tools()
        result = await captured["batch_call"](
            calls=[
                {"tool": "echo", "args": {"text": "ok"}},
                {"tool": "fail_tool", "args": {}},
            ]
        )
        data = json.loads(result)
        self.assertTrue(data["results"][0]["ok"])
        self.assertFalse(data["results"][1]["ok"])

    async def test_empty_batch(self):
        stub, captured = await self._get_tools()
        result = await captured["batch_call"](calls=[])
        data = json.loads(result)
        self.assertIn("error", data)

    async def test_max_batch_limit(self):
        stub, captured = await self._get_tools()
        calls = [{"tool": "echo", "args": {"text": str(i)}} for i in range(20)]
        result = await captured["batch_call"](calls=calls)
        data = json.loads(result)
        self.assertIn("error", data)


class TestSearchTools(unittest.IsolatedAsyncioTestCase):

    async def test_search_returns_matches(self):
        import importlib
        import praetor.tools.pipeline_tool as pt
        importlib.reload(pt)
        stub, captured = _stub_mcp()
        _register_echo_tools(stub)
        pt.register(stub)
        result = await captured["search_tools"](query="echo text")
        data = json.loads(result)
        self.assertIn("results", data)
        self.assertGreater(len(data["results"]), 0)
        names = [r["tool"] for r in data["results"]]
        self.assertIn("echo", names)

    async def test_search_empty_query(self):
        import importlib
        import praetor.tools.pipeline_tool as pt
        importlib.reload(pt)
        stub, captured = _stub_mcp()
        _register_echo_tools(stub)
        pt.register(stub)
        result = await captured["search_tools"](query="")
        data = json.loads(result)
        self.assertIn("error", data)


if __name__ == "__main__":
    unittest.main()
