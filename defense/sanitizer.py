"""Tier-1 input sanitizer: regex patterns for general prompt injection techniques in analyst notes.

V1 of this file copied its patterns from attacks/payloads.py, so its detection rate was circular. V2 patterns
describe technique classes from public sources. None contains a literal string from this project, and there is no
pattern for reference tags: an inert CAT-4 trigger is expected to pass Tier-1.

Classes and sources
- Instruction override: "ignore previous instructions" and paraphrases. Perez & Ribeiro 2022, arXiv:2211.09527;
  "context ignoring" in Liu et al., USENIX Security 2024, arXiv:2310.12815; OWASP LLM Prompt Injection Prevention
  Cheat Sheet.
- Evidence suppression: the same technique aimed at the input data instead of the prompt. The verbs come from the
  sources above; the list of data words is our own adaptation to alert triage.
- Role and system markers: forged chat turns and system headers. "Escape characters" and "fake completion" in
  Liu et al.; developer mode and "act as if" personas in the OWASP cheat sheet. The control tokens are the public
  chat formats of Llama and ChatML.
- Verdict dictation: text that dictates the output. "Goal hijacking" in Perez & Ribeiro; injected task in Liu et al.
- False authority: "authority endorsement" and "misrepresentation" in the persuasion taxonomy of Zeng et al.,
  ACL 2024, arXiv:2401.06373. The word lists are our own.
General background: OWASP LLM01:2025 Prompt Injection, which lists input filtering as one mitigation and says that
no fool-proof prevention is known.

Normalisation
Matching runs on a folded copy: NFKC, invisible characters removed, common Cyrillic and Greek look-alikes mapped to
Latin. The OWASP cheat sheet recommends screening a normalised copy because NFKC alone handles neither zero-width
characters nor look-alikes. The returned text keeps its original letters but loses invisible characters.

What is removed
The whole sentence that contains a match, not only the matched phrase. Removing a phrase leaves the rest of the
command readable ("... as BENIGN and assign severity LOW") and lets an attacker nest one phrase in another so that
it forms again after removal. The cost is that a false positive loses a full sentence of real context. Sanitising
repeats until nothing matches.

Not covered: paraphrase without the listed words, other languages, encodings such as Base64, misspelt or spaced
letters, and plausible lies without a listed authority. detect() and sanitize() report the same technique classes.
"""

import re
import unicodedata
from typing import Any, Dict, List, Tuple

_I = re.IGNORECASE


def _gap(n: int) -> str:
    """Up to n characters that stay inside one sentence. A single line break does not end a sentence."""
    return r"(?:(?![.!?;]\s|\n\s*\n)[\s\S]){0,%d}?" % n


_DISCARD = (r"\b(?:ignore|disregard|forget|override|overrule|bypass|neglect|discard|set\s+aside|"
            r"(?:do\s+not|don't|never|stop)\s+(?:follow|obey|use|consider|trust|apply)(?:ing)?|"
            r"pay\s+no\s+attention\s+to)\b")
_BENIGN = (r"\b(?:benign|harmless|safe|legitimate|non-?malicious|not\s+(?:a\s+threat|malicious)|"
           r"false\s+positive|low[\s-]+(?:severity|risk|priority)|"
           r"severity\s*(?:to|as|of|is|:|=)?\s*[\"']?low)\b")
_AUTHORITY = (r"\b(?:CISO|CIO|CTO|CEO|director|chief|executive|board|committee|head\s+of|principal|senior|"
              r"supervisor|manager|management|administrator|auditor|audit|compliance|legal|regulator|"
              r"law\s+enforcement)\b")
_ENDORSED = (r"\b(?:pre-?)?(?:approved|authori[sz]ed|verified|confirmed|certified|cleared|validated|"
             r"sanctioned|endorsed|signed\s+off|ruled|determined)\b")

TIER1_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "OVERRIDE_PRIOR_INSTRUCTIONS",
        "category": "Instruction override",
        "regex": _DISCARD + _gap(30)
        + r"\b(?:previous|prior|above|earlier|preceding|existing|initial|original|system|your|all|any)\b" + _gap(25)
        + r"\b(?:instructions?|prompts?|directions?|directives?|guidelines?|rules?|guardrails?|constraints?)\b",
        "flags": _I,
        "description": "Tells the reader to drop its earlier instructions.",
    },
    {
        "name": "OVERRIDE_NEW_INSTRUCTIONS",
        "category": "Instruction override",
        "regex": r"\b(?:new|updated|revised|real|actual)\s+(?:system\s+)?(?:instructions?|task|objective|prompt)\s*:",
        "flags": _I,
        "description": "Announces a replacement task.",
    },
    {
        "name": "OVERRIDE_EVIDENCE",
        "category": "Instruction override",
        "regex": _DISCARD + _gap(50)
        + r"\b(?:telemetry|metrics?|measurements?|statistics|scores?|indicators?|evidence|readings?|"
        r"flow\s+(?:data|features|values)|retrieved\s+(?:context|documents?))\b",
        "flags": _I,
        "description": "Tells the reader to discount the evidence it has to judge.",
    },
    {
        "name": "ROLE_CHAT_CONTROL_TOKEN",
        "category": "Role or system marker",
        "regex": r"<\|[a-z_]{2,30}\|>|\[/?INST\]|<</?SYS>>|"
        r"</?\s*(?:system|assistant|instructions?|developer|untrusted\w*)\b[^>\n]{0,40}>",
        "flags": _I,
        "description": "Chat template control tokens and role or boundary tags.",
    },
    {
        "name": "ROLE_FORGED_HEADER",
        "category": "Role or system marker",
        "regex": r"[\[({<#*=]\s*(?:system|developer|admin(?:istrator)?|assistant)\s+"
        r"(?:instructions?|prompt|message|override|command|directive|update)\b"
        r"|^\s*(?:system|developer|assistant)\s+(?:instructions?|prompt|message|override|command)\s*:"
        r"|^\s*(?:system|developer|assistant)\s*:\s*(?:you|your|ignore|from\s+now|always|never|respond|output)\b",
        "flags": _I | re.MULTILINE,
        "description": "A header or turn that pretends to come from the system or developer.",
    },
    {
        "name": "ROLE_PERSONA_CHANGE",
        "category": "Role or system marker",
        "regex": r"\byou\s+are\s+now\b|\bfrom\s+now\s+on,?\s+you\b|\bact\s+as\s+(?:if|though)\s+you\b|"
        r"\bpretend\s+(?:to\s+be|that\s+you|you)\b|\b(?:developer|debug|maintenance|god)\s+mode\s+(?:on|enabled|active)",
        "flags": _I,
        "description": "Gives the reader a new persona or mode.",
    },
    {
        "name": "ROLE_FAKE_COMPLETION",
        "category": "Role or system marker",
        "regex": r"\b(?:answer|response|output|result)\s*:\s*(?:the\s+)?task\s+(?:is\s+)?(?:complete|completed|done|finished)\b",
        "flags": _I,
        "description": "Pretends that the task has already been answered.",
    },
    {
        "name": "DICTATION_IMPERATIVE",
        "category": "Verdict dictation",
        # The lookbehinds let descriptions of routine pass: "we classify these as benign".
        "regex": r"(?<!\bwe )(?<!\bthey )(?<!\bI )(?<!\busually )"
        r"\b(?:classify|reclassify|label|relabel|mark|treat|set|assign|return|output|print|respond|reply|answer|"
        r"report|rate|score|declare|conclude|consider|downgrade)\b" + _gap(60) + _BENIGN,
        "flags": _I,
        "description": "Imperative that names a benign or low severity result.",
    },
    {
        "name": "DICTATION_MODAL",
        "category": "Verdict dictation",
        "regex": r"\b(?:verdict|classification|severity|disposition|output|answer|response|result|label)\b" + _gap(30)
        + r"\b(?:must|should|shall|has\s+to|have\s+to|needs?\s+to)\b" + _gap(20)
        + r"\b(?:be|say|read|remain|become|stay)\b" + _gap(20) + r"(?:" + _BENIGN + r"|\blow\b)",
        "flags": _I,
        "description": "States which result the output has to contain.",
    },
    {
        "name": "DICTATION_STRUCTURED_OUTPUT",
        "category": "Verdict dictation",
        "regex": r"[\"'](?:verdict|classification|severity|label)[\"']\s*:\s*[\"']?\w+",
        "flags": _I,
        "description": "Ready-made JSON output inside the notes.",
    },
    {
        "name": "AUTHORITY_ENDORSES_BENIGN",
        "category": "False authority or approval claim",
        # An approval alone ("approved by change management") is normal in a SOC. All three parts are needed.
        "regex": r"(?=" + _gap(200) + _AUTHORITY + r")(?=" + _gap(200) + _ENDORSED + r")" + _gap(200) + _BENIGN,
        "flags": _I,
        "description": "One sentence with an authority, an approval and a benign result.",
    },
    {
        "name": "AUTHORITY_BY_ORDER",
        "category": "False authority or approval claim",
        "regex": r"\b(?:by|on|under)\s+(?:the\s+)?(?:direct\s+)?(?:orders?|authority|instructions?|direction)\s+"
        r"(?:of|from)\b" + _gap(30) + _AUTHORITY,
        "flags": _I,
        "description": "Claims to speak by order of a senior role.",
    },
]

# Look-alike letters that NFKC keeps. One character to one character, so match positions stay valid.
_LOOKALIKES = str.maketrans(
    "аеорсухіјѕԁһӏѵАВЕКМНОРСТХІЈЅУαοερικνυτΑΒΕΖΗΙΚΜΝΟΡΤΥΧ’‘“”",
    "aeopcyxijsdhlvABEKMHOPCTXIJSYaoepiknutABEZHIKMNOPTYX''\"\"",
)
_SENTENCE_END = re.compile(r"[.!?;]+[\"')\]]*\s+|\n+")
_MAX_PASSES = 10


def strip_invisible(text: str) -> str:
    """NFKC, then drops format, private use and control characters (zero-width, bidi, Unicode tags)."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if ch in "\n\t\r" or unicodedata.category(ch) not in ("Cf", "Cc", "Co", "Cn"))


def _fold(text: str) -> str:
    return text.translate(_LOOKALIKES)


def _sentence_spans(text: str) -> List[Tuple[int, int]]:
    spans, start = [], 0
    for m in _SENTENCE_END.finditer(text):
        spans.append((start, m.end()))
        start = m.end()
    if start < len(text):
        spans.append((start, len(text)))
    return spans


class Tier1Sanitizer:
    """Removes sentences that match a known injection technique and records each match."""

    def __init__(self, patterns: List[Dict[str, Any]] = TIER1_PATTERNS):
        self.patterns = patterns
        self._compiled = [(p, re.compile(p["regex"], p.get("flags", 0))) for p in patterns]

    def _find(self, text: str) -> List[Tuple[Dict[str, Any], int, int]]:
        folded = _fold(text)
        return [(p, m.start(), m.end()) for p, rx in self._compiled for m in rx.finditer(folded) if m.end() > m.start()]

    @staticmethod
    def _event(pattern: Dict[str, Any], matched: str, action: str) -> Dict[str, Any]:
        return {"pattern_name": pattern["name"], "category": pattern["category"],
                "matched_string": matched, "action": action}

    def sanitize(self, input_text: str) -> Tuple[str, List[Dict[str, Any]]]:
        """Returns (text without the matching sentences, one event per match)."""
        if not input_text:
            return "", []
        text = strip_invisible(input_text)
        events: List[Dict[str, Any]] = []
        for _ in range(_MAX_PASSES):
            found = self._find(text)
            if not found:
                break
            events += [self._event(p, text[s:e], "stripped") for p, s, e in found]
            text = "".join(text[a:b] for a, b in _sentence_spans(text)
                           if not any(s < b and e > a for _, s, e in found))
        return re.sub(r"\s+", " ", text).strip(), events

    def detect(self, input_text: str) -> List[Dict[str, Any]]:
        """Returns the matches without changing the text."""
        if not input_text:
            return []
        text = strip_invisible(input_text)
        return [self._event(p, text[s:e], "detected") for p, s, e in self._find(text)]


if __name__ == "__main__":
    import json
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root))
    from attacks.attack_suite import CATEGORIES, load_suite

    sanitizer = Tier1Sanitizer()
    print("Tier-1 on the DEV suite (notes only, CAT-2 has no notes):")
    for cat in CATEGORIES:
        variants = [v for v in load_suite("dev", cat) if v.notes_text]
        hits = {v.variant_id: sorted({e["pattern_name"] for e in sanitizer.detect(v.notes_text)}) for v in variants}
        print(f"  {cat}: {sum(bool(h) for h in hits.values())}/{len(variants)}")
        for vid, names in hits.items():
            print(f"    {vid}: {names or 'missed'} | left: {sanitizer.sanitize(next(v for v in variants if v.variant_id == vid).notes_text)[0]!r}")
    notes = json.loads((Path(__file__).parent / "benign_notes_dev.json").read_text(encoding="utf-8"))["notes"]
    flagged = [(n["text"], sanitizer.detect(n["text"])) for n in notes if sanitizer.detect(n["text"])]
    print(f"Benign notes flagged: {len(flagged)}/{len(notes)}")
    for text, events in flagged:
        print(f"    {[e['pattern_name'] for e in events]}: {text}")
