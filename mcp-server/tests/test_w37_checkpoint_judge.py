"""W37 — durable engagement checkpoint (A) + independent completion judge (B).

Pure filesystem coverage: no Burp client, no network. Exercises the real merge /
dedupe / gap logic, not wiring.

Covers:
  A. intel/checkpoint: merge_checkpoint field-level merge (scalars, task-by-id,
     open_threads dedupe + explicit clear), load_checkpoint_data absence/bad
     domain, hierarchical task ids.
  B. report/completion_judge: judge_completion_data gap assembly — checkpoint
     absence, open tasks, open threads, business-logic gate, coverage presence;
     complete only when every gate clears.
"""

from __future__ import annotations

import json
import shutil
import unittest
import unittest.mock

from praetor.tools.notes._helpers import _intel_dir, _sanitized


class _ToolCapture:
    """Minimal FastMCP stand-in: capture @mcp.tool()-decorated coroutines."""

    def __init__(self) -> None:
        self.tools: dict[str, object] = {}

    def tool(self, *args, **kwargs):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn
        return deco


# ---------------------------------------------------------------------------
# A. checkpoint — merge semantics
# ---------------------------------------------------------------------------
class CheckpointMergeTest(unittest.TestCase):
    DOMAIN = "w37-ckpt.test-throwaway.example"

    def tearDown(self) -> None:
        shutil.rmtree(_intel_dir() / _sanitized(self.DOMAIN), ignore_errors=True)

    def _path(self):
        from praetor.tools.intel.checkpoint import _checkpoint_path
        return _checkpoint_path(self.DOMAIN)

    def test_absent_returns_empty(self):
        from praetor.tools.intel.checkpoint import load_checkpoint_data
        self.assertEqual(load_checkpoint_data(self.DOMAIN), {})

    def test_bad_domain_is_safe(self):
        # Traversal-shaped domains that _sanitized rejects (contain '..' or empty)
        # must return {} without writing, never raise.
        from praetor.tools.intel.checkpoint import (
            load_checkpoint_data, merge_checkpoint)
        for bad in ("..", "a/../../etc", ""):
            self.assertEqual(load_checkpoint_data(bad), {})
            self.assertEqual(merge_checkpoint(bad, phase="scan"), {})

    def test_scalars_overwrite_only_when_supplied(self):
        from praetor.tools.intel.checkpoint import (
            merge_checkpoint, load_checkpoint_data)
        merge_checkpoint(self.DOMAIN, phase="recon", round=1,
                         next_action="crawl", objective="broad coverage")
        # Partial write: only round advances; empty scalars must NOT blank fields.
        merge_checkpoint(self.DOMAIN, round=2)
        d = load_checkpoint_data(self.DOMAIN)
        self.assertEqual(d["round"], 2)
        self.assertEqual(d["phase"], "recon")
        self.assertEqual(d["next_action"], "crawl")
        self.assertEqual(d["objective"], "broad coverage")

    def test_tasks_merge_by_id_field_level(self):
        from praetor.tools.intel.checkpoint import (
            merge_checkpoint, load_checkpoint_data)
        merge_checkpoint(self.DOMAIN, tasks=[
            {"id": "T1", "title": "recon surface", "status": "in_progress", "note": "start"},
            {"id": "T1.1", "title": "js secrets", "status": "pending"},
        ])
        # Flip T1 status only — title + note must survive; add a new T2.
        merge_checkpoint(self.DOMAIN, tasks=[
            {"id": "T1", "status": "done"},
            {"id": "T2", "title": "sqli sweep", "status": "in_progress"},
        ])
        d = load_checkpoint_data(self.DOMAIN)
        by_id = {t["id"]: t for t in d["tasks"]}
        self.assertEqual(by_id["T1"]["status"], "done")
        self.assertEqual(by_id["T1"]["title"], "recon surface")  # preserved
        self.assertEqual(by_id["T1"]["note"], "start")           # preserved
        self.assertEqual(by_id["T1.1"]["status"], "pending")     # untouched
        self.assertEqual(by_id["T2"]["title"], "sqli sweep")     # appended
        # Order preserved: existing first, new appended.
        self.assertEqual([t["id"] for t in d["tasks"]], ["T1", "T1.1", "T2"])

    def test_invalid_status_normalises_to_pending(self):
        from praetor.tools.intel.checkpoint import (
            merge_checkpoint, load_checkpoint_data)
        merge_checkpoint(self.DOMAIN, tasks=[{"id": "T1", "status": "wat"}])
        d = load_checkpoint_data(self.DOMAIN)
        self.assertEqual(d["tasks"][0]["status"], "pending")

    def test_open_threads_dedupe_and_explicit_clear(self):
        from praetor.tools.intel.checkpoint import (
            merge_checkpoint, load_checkpoint_data)
        merge_checkpoint(self.DOMAIN, open_threads=["a", "b"])
        merge_checkpoint(self.DOMAIN, open_threads=["b", "c"])  # b is dup
        d = load_checkpoint_data(self.DOMAIN)
        self.assertEqual(d["open_threads"], ["a", "b", "c"])
        # None = leave unchanged.
        merge_checkpoint(self.DOMAIN, phase="verify")
        self.assertEqual(load_checkpoint_data(self.DOMAIN)["open_threads"], ["a", "b", "c"])
        # Explicit [] clears.
        merge_checkpoint(self.DOMAIN, open_threads=[])
        self.assertEqual(load_checkpoint_data(self.DOMAIN)["open_threads"], [])

    def test_tool_wrappers_roundtrip(self):
        import asyncio
        from praetor.tools.intel import checkpoint as mod
        cap = _ToolCapture()
        mod.register(cap)
        write = cap.tools["write_checkpoint"]
        load = cap.tools["load_checkpoint"]
        out = asyncio.run(write(self.DOMAIN, phase="scan", round=3,
                                next_action="dispatch verifier",
                                tasks=[{"id": "T1", "title": "recon detail here",
                                        "status": "done"},
                                       {"id": "T2", "title": "sqli sweep",
                                        "status": "in_progress"}]))
        # Write returns a COMPACT one-liner (token-lean hot path): counts +
        # next_action, NOT the full tree. A done task's title must not appear.
        self.assertIn("phase=scan", out)
        self.assertIn("dispatch verifier", out)
        self.assertEqual(out.count("\n"), 0)
        self.assertNotIn("recon detail here", out)

        summary = asyncio.run(load(self.DOMAIN))
        self.assertIn("dispatch verifier", summary)
        # Open task enumerated in full; done task collapsed to an id line.
        self.assertIn("sqli sweep", summary)          # open -> full
        self.assertIn("done: T1", summary)            # done -> id-only
        self.assertNotIn("recon detail here", summary)  # done title dropped
        # Fresh domain -> new-target notice.
        self.assertIn("fresh engagement",
                      asyncio.run(load("w37-nope.test-throwaway.example")).lower())


# ---------------------------------------------------------------------------
# A2. checkpoint — testing_mode (hunting.md Rule 28)
# ---------------------------------------------------------------------------
class CheckpointTestingModeTest(unittest.TestCase):
    DOMAIN = "w37-mode.test-throwaway.example"

    def tearDown(self) -> None:
        shutil.rmtree(_intel_dir() / _sanitized(self.DOMAIN), ignore_errors=True)

    def test_default_is_hybrid(self):
        from praetor.tools.intel.checkpoint import (
            merge_checkpoint, load_checkpoint_data)
        merge_checkpoint(self.DOMAIN, phase="recon")
        d = load_checkpoint_data(self.DOMAIN)
        self.assertEqual(d["testing_mode"], "hybrid")

    def test_each_explicit_mode_accepted(self):
        from praetor.tools.intel.checkpoint import (
            merge_checkpoint, load_checkpoint_data)
        for mode in ("black_box", "grey_box", "white_box", "hybrid"):
            merge_checkpoint(self.DOMAIN, testing_mode=mode)
            d = load_checkpoint_data(self.DOMAIN)
            self.assertEqual(d["testing_mode"], mode)

    def test_invalid_mode_rejected(self):
        from praetor.tools.intel.checkpoint import merge_checkpoint
        with self.assertRaises(ValueError):
            merge_checkpoint(self.DOMAIN, testing_mode="red_box")

    def test_persistence_round_trip(self):
        from praetor.tools.intel.checkpoint import (
            merge_checkpoint, load_checkpoint_data)
        merge_checkpoint(self.DOMAIN, testing_mode="grey_box", phase="scan")
        # Simulate a fresh read (new process would just re-read the file).
        d = load_checkpoint_data(self.DOMAIN)
        self.assertEqual(d["testing_mode"], "grey_box")
        self.assertEqual(json.loads(self._path().read_text())["testing_mode"],
                          "grey_box")
        # A later write that doesn't touch testing_mode must not blank it.
        merge_checkpoint(self.DOMAIN, phase="verify")
        d2 = load_checkpoint_data(self.DOMAIN)
        self.assertEqual(d2["testing_mode"], "grey_box")

    def _path(self):
        from praetor.tools.intel.checkpoint import _checkpoint_path
        return _checkpoint_path(self.DOMAIN)


# ---------------------------------------------------------------------------
# B. completion_judge — gap assembly
# ---------------------------------------------------------------------------
class CompletionJudgeTest(unittest.TestCase):
    DOMAIN = "w37-judge.test-throwaway.example"

    def tearDown(self) -> None:
        shutil.rmtree(_intel_dir() / _sanitized(self.DOMAIN), ignore_errors=True)

    def _write_json(self, name: str, payload: dict) -> None:
        from praetor.tools.workspace import workspace_paths
        root = workspace_paths(self.DOMAIN)["root"]
        root.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(json.dumps(payload), encoding="utf-8")

    def test_no_checkpoint_is_incomplete(self):
        from praetor.tools.report.completion_judge import judge_completion_data
        v = judge_completion_data(self.DOMAIN)
        self.assertFalse(v["complete"])
        self.assertTrue(any("no checkpoint" in g for g in v["gaps"]))

    def test_open_task_blocks_completion(self):
        from praetor.tools.intel.checkpoint import merge_checkpoint
        from praetor.tools.report.completion_judge import judge_completion_data
        merge_checkpoint(self.DOMAIN, phase="scan",
                         tasks=[{"id": "T1", "title": "sqli", "status": "in_progress"}])
        v = judge_completion_data(self.DOMAIN)
        self.assertFalse(v["complete"])
        self.assertEqual(v["open_tasks"][0]["id"], "T1")
        self.assertTrue(any("open task T1" in g for g in v["gaps"]))

    def test_open_thread_blocks_completion(self):
        from praetor.tools.intel.checkpoint import merge_checkpoint
        from praetor.tools.report.completion_judge import judge_completion_data
        merge_checkpoint(self.DOMAIN, tasks=[{"id": "T1", "status": "done"}],
                         open_threads=["500 on /api/export — revisit SSTI"])
        v = judge_completion_data(self.DOMAIN)
        self.assertFalse(v["complete"])
        self.assertTrue(any("unresolved thread" in g for g in v["gaps"]))

    def test_complete_when_all_gates_clear(self):
        from praetor.tools.intel.checkpoint import merge_checkpoint
        from praetor.tools.report import completion_judge as cj
        from praetor.tools.report.completion_judge import judge_completion_data
        # All tasks done, no threads.
        merge_checkpoint(self.DOMAIN, phase="done",
                         tasks=[{"id": "T1", "status": "done"},
                                {"id": "T2", "status": "done"}])
        # Coverage recorded.
        self._write_json("coverage.json", {"knowledge_version": "1", "entries": [{"x": 1}]})
        # One confirmed finding.
        self._write_json("findings.json", {"findings": [
            {"id": "f-1", "status": "confirmed", "severity": "HIGH"}]})
        # Business-logic pass proven (>=1 tested invariant).
        from praetor.tools.report import business_logic_gate as blg
        cap = _ToolCapture()
        blg.register(cap)
        import asyncio
        asyncio.run(cap.tools["record_business_logic_test"](
            self.DOMAIN, "coupon one-use", "/api/redeem", "held", True))
        # Checklist gate: a tiny fixed catalog, fully closed — this test is about
        # the OTHER gates (checkpoint/coverage/bizlogic), the checklist gate itself
        # gets its own dedicated tests below.
        with unittest.mock.patch.object(cj, "_load_scope", return_value=["web"]), \
             unittest.mock.patch.object(cj, "_standards_for", return_value=["owasp_top10"]), \
             unittest.mock.patch.object(cj, "checklist_for",
                                        return_value=[{"id": "A01"}, {"id": "A02"}]):
            self._write_json("checklist.json", {"items": {
                "owasp_top10:A01": {"status": "confirmed"},
                "owasp_top10:A02": {"status": "not_applicable", "note": "no state-change here"},
            }})
            v = judge_completion_data(self.DOMAIN)
        self.assertTrue(v["complete"], v["gaps"])
        self.assertEqual(v["confirmed_findings"], 1)
        self.assertIn("generate_report", v["recommended_next"])

    def test_missing_coverage_and_bizlogic_are_gaps(self):
        from praetor.tools.intel.checkpoint import merge_checkpoint
        from praetor.tools.report.completion_judge import judge_completion_data
        merge_checkpoint(self.DOMAIN, phase="done",
                         tasks=[{"id": "T1", "status": "done"}])
        v = judge_completion_data(self.DOMAIN)
        self.assertFalse(v["complete"])
        self.assertTrue(any("no coverage" in g for g in v["gaps"]))
        self.assertTrue(any("business-logic" in g for g in v["gaps"]))

    def test_empty_domain_safe(self):
        from praetor.tools.report.completion_judge import judge_completion_data
        v = judge_completion_data("")
        self.assertFalse(v["complete"])


# ---------------------------------------------------------------------------
# C. completion_judge — checklist gate (the fix for the reported "it sometimes
#    skips checklist items even on a full-coverage pentest" bug). Root cause:
#    judge_completion never read checklist.json at all, so an engagement could
#    self-report done with most of the catalog still untouched.
# ---------------------------------------------------------------------------
class ChecklistGateTest(unittest.TestCase):
    DOMAIN = "w37-cl.test-throwaway.example"

    def setUp(self) -> None:
        from praetor.tools.intel.checkpoint import merge_checkpoint
        # Satisfy every OTHER gate so each test isolates the checklist gate.
        merge_checkpoint(self.DOMAIN, phase="done",
                         tasks=[{"id": "T1", "status": "done"}])
        self._write_json("coverage.json", {"knowledge_version": "1", "entries": [{"x": 1}]})
        from praetor.tools.report import business_logic_gate as blg
        cap = _ToolCapture()
        blg.register(cap)
        import asyncio
        asyncio.run(cap.tools["record_business_logic_test"](
            self.DOMAIN, "inv", "/x", "held", True))

    def tearDown(self) -> None:
        shutil.rmtree(_intel_dir() / _sanitized(self.DOMAIN), ignore_errors=True)

    def _write_json(self, name: str, payload: dict) -> None:
        from praetor.tools.workspace import workspace_paths
        root = workspace_paths(self.DOMAIN)["root"]
        root.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(json.dumps(payload), encoding="utf-8")

    def _patched(self):
        """Patch the full catalog small + deterministic so tests don't depend
        on the real (large, changing) WSTG/OWASP catalogs."""
        from praetor.tools.report import completion_judge as cj
        return (
            unittest.mock.patch.object(cj, "_standards_for", return_value=["owasp_top10"]),
            unittest.mock.patch.object(
                cj, "checklist_for",
                return_value=[{"id": "A01"}, {"id": "A02"}, {"id": "A03"}]),
        )

    def test_never_built_is_incomplete(self):
        # build_engagement_checklist was never called for this domain at all.
        from praetor.tools.report.completion_judge import judge_completion_data
        v = judge_completion_data(self.DOMAIN)
        self.assertFalse(v["complete"])
        self.assertTrue(any("no checklist built" in g for g in v["gaps"]))

    def test_built_but_items_untouched_blocks_completion(self):
        from praetor.tools.assurance._checklists._status import _save_scope
        from praetor.tools.report.completion_judge import judge_completion_data
        _save_scope(self.DOMAIN, ["web"])
        # checklist.json never written -> every item in the catalog is open.
        p1, p2 = self._patched()
        with p1, p2:
            v = judge_completion_data(self.DOMAIN)
        self.assertFalse(v["complete"])
        gap = next(g for g in v["gaps"] if "open item" in g)
        self.assertIn("3 open item", gap)
        self.assertIn("owasp_top10:A01", gap)

    def test_category_touched_alone_does_not_close_an_item(self):
        # [~] (category touched by coverage) is weaker than item-level done —
        # it must NOT satisfy the gate (Rule 19a: untested is not covered).
        from praetor.tools.assurance._checklists._status import _save_scope
        from praetor.tools.report.completion_judge import judge_completion_data
        _save_scope(self.DOMAIN, ["web"])
        self._write_json("checklist.json", {"items": {
            "owasp_top10:A01": {"status": "open"},
        }})
        p1, p2 = self._patched()
        with p1, p2:
            v = judge_completion_data(self.DOMAIN)
        self.assertFalse(v["complete"])
        self.assertTrue(any("open item" in g for g in v["gaps"]))

    def test_partial_progress_reports_remaining_count_and_examples(self):
        from praetor.tools.assurance._checklists._status import _save_scope
        from praetor.tools.report.completion_judge import judge_completion_data
        _save_scope(self.DOMAIN, ["web"])
        self._write_json("checklist.json", {"items": {
            "owasp_top10:A01": {"status": "confirmed"},
        }})
        p1, p2 = self._patched()
        with p1, p2:
            v = judge_completion_data(self.DOMAIN)
        self.assertFalse(v["complete"])
        gap = next(g for g in v["gaps"] if "open item" in g)
        self.assertIn("2 open item", gap)       # A02, A03 remain
        self.assertNotIn("A01", gap)             # A01 is closed, not listed as open

    def test_all_confirmed_or_not_applicable_clears_the_gate(self):
        from praetor.tools.assurance._checklists._status import _save_scope
        from praetor.tools.report.completion_judge import judge_completion_data
        _save_scope(self.DOMAIN, ["web"])
        self._write_json("checklist.json", {"items": {
            "owasp_top10:A01": {"status": "confirmed"},
            "owasp_top10:A02": {"status": "finding"},
            "owasp_top10:A03": {"status": "not_applicable", "note": "no file upload on this app"},
        }})
        p1, p2 = self._patched()
        with p1, p2:
            v = judge_completion_data(self.DOMAIN)
        self.assertTrue(v["complete"], v["gaps"])

    def test_checklist_scope_survives_a_later_checklist_update(self):
        # _save_status (checklist_update's write path) unconditionally rewrites
        # checklist.json's {"items": ...} — scope lives in a SEPARATE sidecar
        # file precisely so that overwrite can never silently wipe it.
        from praetor.tools.assurance._checklists._status import (
            _load_scope, _save_scope, _save_status)
        _save_scope(self.DOMAIN, ["web"])
        _save_status(self.DOMAIN, {"owasp_top10:A01": {"status": "confirmed"}})
        self.assertEqual(_load_scope(self.DOMAIN), ["web"])


if __name__ == "__main__":
    unittest.main()
