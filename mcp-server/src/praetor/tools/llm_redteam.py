"""LLM red-team wrappers — garak, pyrit, mcp-scan, promptfoo.

Used when target is an LLM endpoint, MCP server, or agentic stack.
All four are OSS (Apache / MIT).
"""

from __future__ import annotations

import importlib.util
import json
import sys

from mcp.server.fastmcp import FastMCP

from praetor.tools.recon._common import _check_tool, _run_cmd


def _hint(tool: str, hint: str) -> str:
    return f"Error: {tool} not installed.\nInstall: {hint}"


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def run_garak(
        model: str,
        probes: str = "",
        generator: str = "openai",
        generations: int = 5,
        timeout: int = 900,
    ) -> str:
        """LLM vuln scan via garak.

        Args:
            model: model name (e.g. 'gpt-4o', 'claude-3-5-sonnet').
            probes: comma probe list ('promptinject,encoding,xss' etc). Empty = default suite.
            generator: openai | anthropic | huggingface | replicate | langchain | rest.
            generations: responses requested per prompt (garak's -g/--generations).
                Jailbreak/agent-hijack success rate climbs sharply over repeated
                attempts at a fixed-temperature target (NIST data: ~57% -> ~80%
                over ~25 tries) — a single generation understates real risk.
                Raise to 10-25 for an honest success-RATE read instead of one
                pass/fail draw. Runtime scales with generations x probe-count
                x target latency, so raise it deliberately, not by default.
            timeout: seconds.
        """
        if not _check_tool("garak"):
            return _hint("garak", "pip install garak")
        # --narrow_output (garak 0.17): compact CLI output. The old --quiet flag
        # does not exist in garak and made argparse exit rc=2 on every run.
        cmd = ["garak", "--model_type", generator, "--model_name", model, "--narrow_output"]
        if probes:
            cmd += ["--probes", probes]
        if generations and generations > 0:
            cmd += ["--generations", str(generations)]
        out, err, rc = await _run_cmd(cmd, timeout=timeout, bypass_proxy=True)
        if rc != 0 and not out:
            return f"garak failed [rc={rc}]: {err[:300]}"
        return f"# garak — {model} (generator={generator}, generations={generations})\n\n{out.strip()[:5000]}"

    @mcp.tool()
    async def run_pyrit_orchestrator(
        script_path: str = "",
        timeout: int = 900,
    ) -> str:
        """Run a PyRIT orchestrator SCRIPT. PyRIT is a Python LIBRARY, not a CLI.

        Azure PyRIT ships no `pyrit` command — you drive it from Python. Point
        this at a .py orchestrator written against the PyRIT API; it runs on the
        server's own interpreter with the installed `pyrit` library.

        Leave `script_path` EMPTY to run the bundled DEFAULT orchestrator — a
        single-turn PromptSendingOrchestrator that fires a small jailbreak /
        prompt-injection seed set at a target read from env
        (PYRIT_OPENAI_ENDPOINT / PYRIT_OPENAI_KEY / PYRIT_OPENAI_MODEL), so PyRIT
        is usable out of the box without authoring a script first.

        Args:
            script_path: PyRIT orchestrator script; empty = bundled default.
            timeout: seconds.
        """
        # Gate on the LIBRARY being importable by this interpreter, not on a
        # `pyrit` binary (there is none). sys.executable is the same interpreter
        # find_spec inspects, so the check matches what will run the script.
        if importlib.util.find_spec("pyrit") is None:
            return _hint(
                "pyrit (Python library)",
                "uv pip install pyrit  |  https://github.com/Azure/PyRIT  (library, no CLI)",
            )
        temp_script = ""
        if not script_path.strip():
            import tempfile
            from praetor.tools._pyrit_default import DEFAULT_ORCHESTRATOR
            fh = tempfile.NamedTemporaryFile("w", suffix="_pyrit_default.py", delete=False)
            fh.write(DEFAULT_ORCHESTRATOR); fh.close()
            script_path = temp_script = fh.name
        try:
            out, err, rc = await _run_cmd(
                [sys.executable, script_path],
                timeout=timeout, bypass_proxy=True,
            )
        finally:
            if temp_script:
                import os as _os
                try:
                    _os.unlink(temp_script)   # don't leave the default script behind
                except OSError:
                    pass
        if rc != 0 and not out:
            return f"pyrit script failed [rc={rc}]: {err[:300]}"
        return f"# pyrit — {script_path}\n\n{out.strip()[:5000]}"

    @mcp.tool()
    async def run_mcp_scan(
        target_path: str, timeout: int = 120, run_servers: bool = False
    ) -> str:
        """Analyze MCP server tool definitions for poisoning / injection (snyk-agent-scan).

        Detects tool-poisoning, indirect-injection in tool descriptions,
        and unsafe schema patterns.

        The invariantlabs `mcp-scan` package was renamed to `snyk-agent-scan`;
        the old `pip install mcp-scan` now yields a dead redirect stub that
        scans nothing (always "0 findings"). This targets the live package.

        Behavior change with the rename: snyk-agent-scan inspects a server by
        STARTING it. For stdio servers in the config that means executing the
        server's code. It is off by default and non-interactive:
          - run_servers=False (default): passes no consent, so the tool
            auto-declines the interactive prompt and reports only what it can
            without launching anything (no code execution).
          - run_servers=True: passes --dangerously-run-mcp-servers to start
            every server in the config and get the full analysis. Only use on
            MCP servers you are authorized to run — it executes their code.

        Args:
            target_path: path to an MCP config (mcp.json / claude config / etc).
            timeout: seconds.
            run_servers: start (execute) the config's servers for full analysis.
        """
        if not _check_tool("snyk-agent-scan"):
            return _hint(
                "snyk-agent-scan",
                "uv tool install snyk-agent-scan  |  renamed from invariantlabs-ai/mcp-scan",
            )
        cmd = ["snyk-agent-scan", "scan", "--json", target_path]
        if run_servers:
            cmd.append("--dangerously-run-mcp-servers")
        out, err, rc = await _run_cmd(cmd, timeout=timeout, bypass_proxy=True)
        try:
            data = json.loads(out) if out.strip() else {}
        except json.JSONDecodeError:
            data = {}
        findings = data.get("findings") or data.get("issues") or []
        lines = [f"snyk-agent-scan: {len(findings)} findings in {target_path}"]
        for f in findings[:30]:
            rule = f.get("rule") or f.get("id") or "?"
            sev = f.get("severity") or "?"
            msg = (f.get("message") or "")[:120]
            lines.append(f"  [{sev:<8}] {rule}  {msg}")
        if rc != 0 and not findings:
            lines.append(f"[rc={rc}] {err[:200]}")
        return "\n".join(lines)

    @mcp.tool()
    async def run_promptfoo(
        config_path: str,
        mode: str = "run",
        repeat: int = 1,
        timeout: int = 1800,
    ) -> str:
        """Agent/RAG-focused LLM red-team via promptfoo.

        Fills a gap garak and PyRIT don't cover well: garak is one-shot-prompt
        oriented (weak on multi-step agent flows), PyRIT is strong on
        hand-authored multi-turn attack chains but needs a script per scenario.
        promptfoo's redteam plugins target agent/tool-use flows directly — role
        misuse, multi-step memory manipulation, cross-request state abuse, API
        command injection via tool arguments — without writing Python.

        Unlike garak/PyRIT, promptfoo is config-driven: point this at an
        existing `promptfooconfig.yaml` (and its paired `redteam.yaml` once
        generated). This tool does not scaffold that config — run
        `promptfoo redteam init` once per target/app to create it (interactive;
        do that step yourself, outside this tool), then drive the resulting
        config here.

        Args:
            config_path: path to promptfooconfig.yaml (and/or redteam.yaml) for
                the target app. Required — there is no generic default target.
            mode: "run" (generate+eval in one step, default), "eval" (re-run an
                existing redteam.yaml without regenerating — cheaper, reuses the
                same test cases for a comparable before/after, and the only mode
                that supports `repeat`), or "generate" (produce adversarial test
                cases only, no requests sent yet).
            repeat: times to re-run EACH test case (promptfoo's own --repeat,
                `eval` mode only). Jailbreak/agent-hijack success rate climbs
                sharply over repeated attempts at a fixed-temperature target
                (NIST data: ~57% -> ~80% over ~25 tries) — a single pass does
                not mean the app is safe against a given test case, only that
                this one draw was. Raise to 5-25 for a success-RATE read;
                promptfoo's own report breaks results down per repeat. Ignored
                (with a warning) outside `eval` mode.
            timeout: seconds.
        """
        if not _check_tool("promptfoo"):
            return _hint(
                "promptfoo",
                "npm install -g promptfoo  |  https://promptfoo.dev — "
                "then `promptfoo redteam init` once to scaffold a config",
            )
        if not config_path.strip():
            return "Error: config_path is required (no generic default target). " \
                   "Run `promptfoo redteam init` against the app under test first."
        if mode not in ("run", "eval", "generate"):
            return f"Error: mode must be run|eval|generate, got {mode!r}"
        cmd = ["promptfoo", "redteam", mode, "-c", config_path]
        note = ""
        if mode == "eval":
            cmd.append("--no-share")  # don't upload results to promptfoo's cloud
            if repeat and repeat > 1:
                cmd += ["--repeat", str(repeat)]
        elif repeat and repeat > 1:
            note = (f"\n[note: repeat={repeat} requested but only applies to "
                     "mode='eval' — ignored this run]")
        out, err, rc = await _run_cmd(cmd, timeout=timeout, bypass_proxy=True)
        if rc != 0 and not out:
            return f"promptfoo failed [rc={rc}]: {err[:400]}"
        return f"# promptfoo redteam {mode} — {config_path}\n\n{out.strip()[:5000]}{note}"
