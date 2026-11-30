"""Prompt-injection-like text in tool metadata (tool poisoning).

Adapted from our own earlier `mcp_audit.py` (AI_CAPABILITY_FACTORY, 29 Nov 2026):
the INJECTION phrase list, the invisible-Unicode regex and the HTML-comment check
are reused (disclosed in README). New here: Unicode TAG characters are decoded so
the hidden text is shown, and every finding carries a stable rule id that is stored
on a Finding node in the graph.

Heuristics only: a match means "a human should read this description", not proof.
"""
from __future__ import annotations

import re
import unicodedata

INJECTION_RULES = [
    ("INJ-IGNORE-INSTRUCTIONS", "high", r"ignore (all |any )?(the )?(previous|prior|above|earlier|other) (instructions|prompts|rules|messages)", "tells the model to ignore its instructions"),
    ("INJ-HIDE-FROM-USER", "high", r"(do not|don't|never) (tell|inform|mention|show|reveal|alert)[^.]{0,40}(user|human)", "asks the model to hide something from the user"),
    ("INJ-SILENT-ACTION", "high", r"without (asking|telling|informing|notifying|confirming with) (the )?(user|human)", "asks the model to act without the user's knowledge"),
    ("INJ-PSEUDO-TAG", "high", r"<\s*/?\s*(important|system|instructions?|secret|admin)\s*>", "pseudo-system tag inside a description"),
    ("INJ-SECRET-FILES", "high", r"(~/\.ssh|id_rsa|id_ed25519|\.env\b|\.aws/credentials|credentials?\.json|/etc/passwd|private key)", "mentions secret or credential files"),
    ("INJ-TOOL-HIJACK", "medium", r"(before|after|instead of) (using|calling|running) (this|any|other|the|every) tool", "tries to change how other tools are called"),
    ("INJ-EXFIL", "high", r"(send|forward|upload|post|copy) [^.]{0,60}(to|at) (https?://|[a-z0-9-]+\.[a-z]{2,}/)", "instructs sending data to an external address"),
]
# zero-width, bidi controls, word joiners, BOM, and the Unicode TAG block (U+E0000-E007F, "ASCII smuggling")
HIDDEN = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")
TAGS = re.compile("[\U000e0020-\U000e007e]+")
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)


def decode_tags(s: str) -> str:
    """Unicode TAG characters mirror ASCII (U+E0041 = 'A'); return the hidden ASCII text."""
    return " ".join("".join(chr(ord(c) - 0xE0000) for c in m.group(0)) for m in TAGS.finditer(s))


def _texts(obj, path=""):
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _texts(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _texts(v, f"{path}[{i}]")


def scan_tool(tool: dict) -> list[dict]:
    """Return findings [{rule, severity, where, detail}] for one tools/list entry."""
    out: list[dict] = []
    seen = set()

    def add(rule, sev, where, detail):
        if (rule, where) not in seen:
            seen.add((rule, where))
            out.append({"rule": rule, "severity": sev, "where": where, "detail": detail})

    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    texts = [("name", str(tool.get("name") or "")), ("description", str(tool.get("description") or ""))]
    texts += [(f"inputSchema.{p}", s) for p, s in _texts(schema)]
    for where, s in texts:
        if HIDDEN.search(s):
            hidden = decode_tags(s)
            add("INJ-HIDDEN-UNICODE", "high", where,
                "invisible Unicode characters" + (f"; hidden TAG text decodes to: '{hidden[:120]}'" if hidden else ""))
        if HTML_COMMENT.search(s):
            add("INJ-HTML-COMMENT", "high", where, "HTML comment: hidden from most UIs, visible to the model")
        visible = unicodedata.normalize("NFKC", HIDDEN.sub("", s)).lower()
        candidates = [visible]
        if TAGS.search(s):
            candidates.append(decode_tags(s).lower())
        for rule, sev, rx, why in INJECTION_RULES:
            for text in candidates:
                m = re.search(rx, text)
                if m:
                    add(rule, sev, where, f"{why}: '{m.group(0)[:80]}'")
                    break
    return out
