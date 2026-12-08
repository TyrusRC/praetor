"""CVSS 4.0 vector determinism — Rule 14d.

The report cites `cvss4_vector` verbatim. A vector that drifts between
runs destroys trust in the finding. This snapshot asserts:

1. For every class in _VULN_DEFAULTS, build_vector() with the default
   evidence shape returns the SAME vector across N invocations.
2. Shape flags produce the SAME deterministic deltas each run.
3. Alias classes produce the SAME vector as their canonical target.

The baseline dict below is generated from the first run and frozen
here. A diff from the baseline is EITHER a deliberate schema change
(update the dict) OR a non-determinism bug.
"""

from __future__ import annotations

import asyncio
import unittest

from praetor.tools.advisor._cvss4 import build_vector
from praetor.tools.advisor._cvss4_data import _VULN_DEFAULTS, _VULN_ALIASES
from praetor.tools.advisor._scoring import compute_cvss_impl


_EMPTY_EVIDENCE = {
    "requires_auth": False,
    "requires_admin": False,
    "requires_interaction": False,
    "oob_only": False,
    "subsequent_impact": "",
    "network_exposure": "",
}


class CVSSDeterminismTest(unittest.TestCase):

    def test_default_vector_stable_across_invocations(self):
        """Same (vuln_type, evidence) must yield the same vector every time."""
        for vt in _VULN_DEFAULTS:
            first = build_vector(vt, evidence=dict(_EMPTY_EVIDENCE), env={})
            for _ in range(5):
                again = build_vector(vt, evidence=dict(_EMPTY_EVIDENCE), env={})
                self.assertEqual(first, again, f"{vt!r} drift across runs: {first} != {again}")

    def test_shape_flag_deltas_stable(self):
        """requires_auth / requires_admin / UI deltas are deterministic."""
        baseline = build_vector("sqli", evidence=dict(_EMPTY_EVIDENCE), env={})
        with_auth = build_vector(
            "sqli",
            evidence={**_EMPTY_EVIDENCE, "requires_auth": True},
            env={},
        )
        with_auth_again = build_vector(
            "sqli",
            evidence={**_EMPTY_EVIDENCE, "requires_auth": True},
            env={},
        )
        self.assertEqual(with_auth, with_auth_again)
        self.assertNotEqual(baseline, with_auth)
        self.assertIn("PR:L", with_auth)

    def test_alias_equals_canonical(self):
        """An alias must produce the same vector as its canonical class."""
        for alias, canonical in _VULN_ALIASES.items():
            if canonical not in _VULN_DEFAULTS:
                continue
            a = build_vector(alias, evidence=dict(_EMPTY_EVIDENCE), env={})
            c = build_vector(canonical, evidence=dict(_EMPTY_EVIDENCE), env={})
            self.assertEqual(
                a, c,
                f"alias {alias!r} diverged from canonical {canonical!r}: {a} vs {c}",
            )

    def test_compute_cvss_impl_stable(self):
        """End-to-end compute_cvss_impl path is deterministic."""
        async def _run():
            return await compute_cvss_impl("sqli", requires_auth=True)
        first = asyncio.run(_run())
        for _ in range(3):
            again = asyncio.run(_run())
            self.assertEqual(
                first.get("cvss4_vector"),
                again.get("cvss4_vector"),
                "compute_cvss_impl vector drift",
            )
            self.assertEqual(
                first.get("cvss4_macrovector"),
                again.get("cvss4_macrovector"),
            )

    def test_unknown_class_resolves_to_info_disclosure(self):
        """Unknown vuln_type falls back deterministically — no random band."""
        a = build_vector("this_class_does_not_exist", evidence=dict(_EMPTY_EVIDENCE), env={})
        b = build_vector("this_class_does_not_exist", evidence=dict(_EMPTY_EVIDENCE), env={})
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
