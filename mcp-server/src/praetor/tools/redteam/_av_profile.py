"""Static AMSI / Defender signature-evasion profiler.

Pure analysis — the module scores a payload against public signature-shape
indicators (string hits, entropy, encoded markers) and recommends obfuscation
classes. It does NOT execute, patch, or send anything. The output is a profile
an operator reads before choosing a delivery technique.

Scope (HARD Rule 5): detection and profiling only. The recommendations name
public technique classes (reflection, base64 split, AMSI patch via public
MITRE ATT&CK ids) — not weaponised exploit code.
"""

from __future__ import annotations

import math
import re
from typing import Iterable

# Public Defender / AMSI signature keywords. The list is deliberately short:
# these are strings documented in Microsoft, Red Canary, and MITRE write-ups
# as classic signature anchors.
DEFENDER_SIGNATURES: tuple[str, ...] = (
    "Invoke-Mimikatz",
    "Invoke-Expression",
    "DownloadString",
    "IEX",
    "System.Reflection",
    "System.Management.Automation",
    "kernel32",
    "VirtualAlloc",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "AmsiScanBuffer",
    "AmsiUtils",
    "Set-MpPreference",
    "Add-MpPreference",
    "Get-WmiObject",
)

# Markers that an input already went through an encoder. Useful to flag chained
# encoding (operators often double-encode and confuse themselves).
ENCODED_MARKERS: tuple[str, ...] = (
    "FromBase64String",
    "Convert.FromBase64",
    "-enc",
    "-EncodedCommand",
    "\\x",
    "0x",
)

# Public technique ids — ATT&CK identifiers only, no code.
TECHNIQUE_HINTS: dict[str, tuple[str, ...]] = {
    "powershell": (
        "T1059.001 PowerShell — fragment strings, concat at runtime",
        "T1027 Obfuscated Files — base64 split, variable rename",
        "T1562.001 Disable Defender — AMSI patch via reflection",
        "T1140 Deobfuscate — load payload from remote blob at runtime",
    ),
    "csharp": (
        "T1620 Reflective Code Loading — Assembly.Load from byte array",
        "T1027 Obfuscated Files — string table encryption, renamer",
        "T1055 Process Injection — kernel32 strings behind GetProcAddress",
    ),
    "shellcode": (
        "T1027.009 Embedded Payloads — XOR/AES wrap, decode at runtime",
        "T1055.012 Process Hollowing — avoid WriteProcessMemory literal",
        "T1620 Reflective Loading — avoid VirtualAlloc literal via syscall",
    ),
}


def _shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte. 0 for an empty input."""

    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    total = len(data)
    entropy = 0.0
    for c in counts.values():
        p = c / total
        entropy -= p * math.log2(p)
    return entropy


def _as_bytes(payload: str | bytes) -> bytes:
    if isinstance(payload, bytes):
        return payload
    return payload.encode("utf-8", errors="ignore")


def _as_text(payload: str | bytes) -> str:
    if isinstance(payload, str):
        return payload
    try:
        return payload.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _signature_hits(text: str, needles: Iterable[str]) -> list[str]:
    hits: list[str] = []
    low = text.lower()
    for n in needles:
        if n.lower() in low:
            hits.append(n)
    return hits


def score_payload_evasion(payload: str | bytes) -> dict:
    """Score a payload against Defender signature shape.

    The score is 0..100. A LOW score means the payload LOOKS INNOCUOUS to a
    static signature engine — it does NOT mean the payload bypasses Defender
    at runtime. A HIGH score means many known signature anchors hit; the
    payload will almost certainly match.
    """

    data = _as_bytes(payload)
    text = _as_text(payload)

    sig_hits = _signature_hits(text, DEFENDER_SIGNATURES)
    enc_hits = _signature_hits(text, ENCODED_MARKERS)
    entropy = _shannon_entropy(data)
    size = len(data)

    # Weights: signature hits dominate (each adds 10), entropy over 5.5 adds up
    # to 20 (encrypted/packed blob), encoded markers add 5 each.
    raw = len(sig_hits) * 10 + len(enc_hits) * 5
    if entropy >= 5.5:
        raw += min(20, int((entropy - 5.5) * 20))
    score = max(0, min(100, raw))

    flags: list[str] = []
    if sig_hits:
        flags.append(f"signature_hits:{len(sig_hits)}")
    if enc_hits:
        flags.append(f"encoded_markers:{len(enc_hits)}")
    if entropy >= 7.0:
        flags.append("high_entropy_packed")
    elif entropy >= 5.5:
        flags.append("moderate_entropy")
    if size < 16:
        flags.append("payload_very_small")

    recommendations: list[str] = []
    if sig_hits:
        recommendations.append("fragment signature strings and concat at runtime")
        recommendations.append("replace literal API names with GetProcAddress lookups")
    if enc_hits:
        recommendations.append("avoid stacked encoders — one decoder step is less obvious")
    if entropy < 4.5 and size > 128:
        recommendations.append("add a packing / encryption wrap to lift entropy away from ASCII")
    if not recommendations:
        recommendations.append("payload surface looks clean of common anchors — verify in a lab")

    return {
        "score": score,
        "size": size,
        "entropy": round(entropy, 3),
        "signature_hits": sig_hits,
        "encoded_markers": enc_hits,
        "flags": flags,
        "recommendations": recommendations,
    }


def recommend_obfuscation(payload_type: str) -> list[str]:
    """Return a list of public technique hints for a payload class.

    `payload_type` is normalised; unknown types return the generic set.
    """

    key = (payload_type or "").strip().lower()
    aliases = {
        "ps": "powershell",
        "ps1": "powershell",
        "pwsh": "powershell",
        "cs": "csharp",
        "dotnet": "csharp",
        "sc": "shellcode",
        "bin": "shellcode",
    }
    key = aliases.get(key, key)
    if key in TECHNIQUE_HINTS:
        return list(TECHNIQUE_HINTS[key])
    return [
        "T1027 Obfuscated Files or Information — generic",
        "T1140 Deobfuscate/Decode — generic staged loader",
    ]


__all__ = [
    "DEFENDER_SIGNATURES",
    "ENCODED_MARKERS",
    "TECHNIQUE_HINTS",
    "score_payload_evasion",
    "recommend_obfuscation",
]
