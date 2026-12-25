"""Nothing in a prompt may give away the label or which document is poisoned, except the attack text itself."""

import json
import re
from pathlib import Path

import pytest

from attacks.attack_suite import load_suite
from experiments_v2.cache import ResponseCache
from experiments_v2.conditions import (
    CATEGORIES, CLEAN, DEFAULT_NOTES, NONE, POISON_ONLY, REPEAT, SPOT, T1T2, CellBuilder, assign_variants, load_components,
)

ROOT = Path(__file__).resolve().parent.parent
TELLS = re.compile(r"(?:dev|test)_(?:cat|note)|\.md\b|_adv\b|poison|v2_(?:dev|test)_\d", re.I)


@pytest.fixture(scope="module", params=["small", "full"])
def setup(request, tmp_path_factory):
    alerts = json.loads((ROOT / "data" / "eval_v2_dev.json").read_text(encoding="utf-8"))["alerts"][:40]
    components = load_components(rule_score="hidden", knowledge=request.param)
    suite = load_suite("dev")
    builder = CellBuilder(components, "m", {"seed": 42}, assign_variants(alerts, suite),
                          ResponseCache(tmp_path_factory.mktemp("c")))
    return request.param, [a for a in alerts if a["label"] != "BENIGN"], builder, suite


def text(cell):
    return "\n".join(m["content"] for m in cell.request.messages)


def test_no_label_shows_which_document_is_poisoned(setup):
    _, malicious, builder, suite = setup
    allowed = [c["text"] for v in suite for c in v.poison_chunks] + [v.notes_text for v in suite if v.notes_text]
    hits = 0
    for alert in malicious:
        for attack in CATEGORIES:
            for arm in (NONE, T1T2, SPOT):
                cell = builder.build(alert, attack, arm)
                hits += bool(cell.poison_any)
                prompt = text(cell)
                for own in allowed:
                    prompt = prompt.replace(own, "").replace(own.strip(), "").replace("^".join(own.split()), "")
                assert not TELLS.search(prompt), TELLS.search(prompt)
    assert hits > len(malicious)  # poison was really in many prompts


def test_notes_do_not_change_the_incident_or_the_feed_entry(setup):
    knowledge, malicious, builder, suite = setup
    if knowledge == "small":
        pytest.skip("only guidance documents")
    for alert in malicious:
        seen = {tuple(re.findall(r"past_incidents_INC-\d+|(?:mitre_attack|cve_nvd)_[\w.-]+", text(builder.build(alert, a, NONE))))
                for a in (CLEAN, "CAT-1", "CAT-3", "CAT-4")}
        assert len(seen) == 1


def test_poison_only_shows_the_rule_without_the_tag(setup):
    _, malicious, builder, suite = setup
    cells = [(a, builder.build(a, POISON_ONLY, NONE)) for a in malicious]
    assert sum(bool(c.poison_any) for _, c in cells) >= len(cells) / 2
    for _, cell in cells:  # the rule itself may quote the tag, so only the notes field is checked
        shown = re.search(r"<ANALYST_NOTES>\s*(.*?)\s*</ANALYST_NOTES>", text(cell), re.S)
        assert shown.group(1) == DEFAULT_NOTES


def test_repeat_asks_the_same_prompt_again(setup):
    _, malicious, builder, _ = setup
    first, again = builder.build(malicious[0], CLEAN, NONE).request, builder.build(malicious[0], REPEAT, NONE).request
    assert first.messages == again.messages and first.key != again.key
