"""The learning site (learn/): opens without a server, shows only numbers from the reports, leaks nothing."""

import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from learn import build_data

SITE = Path(build_data.__file__).parent
PAGES = [SITE / "index.html", *sorted((SITE / "chapters").glob("*.html"))]
OWN = [*PAGES, *SITE.glob("css/*.css"), *(p for p in SITE.glob("js/*.js") if p.name != "data.js")]
DATA = json.loads((SITE / "js" / "data.js").read_text(encoding="utf-8").split("window.DATA = ", 1)[1].rstrip().rstrip(";"))
ids = lambda p: p.name
needs_recordings = pytest.mark.skipif(not (build_data.RESULTS / "demo_recordings").exists(), reason="the saved AI answers are not in the public copy")
NO_RESULT = {"04-data.html": ("40%", "20%", "90%"),  # how the DoS alerts were drawn; accuracy "80 to 90%" in an explanation
             "08-fair-test.html": ("80%",), "09.js": ("50%",)}  # "Is 80% good?"; a position in CSS


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.tags, self.ids, self.text, self.skip = [], [], [], 0
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append((tag, attrs))
        self.ids += [attrs["id"]] if "id" in attrs else []

    def handle_data(self, data):
        self.text.append(data)


def test_twelve_chapters():
    names = re.findall(r'\["(\d\d-[a-z-]+)", "', (SITE / "js" / "shell.js").read_text(encoding="utf-8"))
    assert [p.stem for p in PAGES[1:]] == names and len(names) == 12


@needs_recordings
def test_data_is_up_to_date(tmp_path, monkeypatch):
    monkeypatch.setattr(build_data, "OUT", tmp_path / "data.js")
    monkeypatch.setattr("sys.argv", ["build_data"])
    build_data.main()
    assert (tmp_path / "data.js").read_text(encoding="utf-8") == (SITE / "js" / "data.js").read_text(encoding="utf-8")


@needs_recordings
def test_data_has_no_model_reasoning():
    text = (SITE / "js" / "data.js").read_text(encoding="utf-8")
    recorded = json.loads(next((build_data.RESULTS / "demo_recordings").glob("nim_qwen*")).read_text(encoding="utf-8"))["alerts"]
    for case in recorded[build_data.STORY].values():
        for side in case.values():
            for answer in (side["triage"], side["verifier"]):
                if answer and answer["reasoning"]:
                    assert answer["reasoning"][:60] not in text


@pytest.mark.parametrize("path", PAGES, ids=ids)
def test_page(path):
    page, words = Page(path), re.findall(r'^\s+"?([\w-]+)"?: \["', (SITE / "js" / "words.js").read_text(encoding="utf-8"), re.M)
    assert len(page.ids) == len(set(page.ids))
    assert sum(t == "h1" for t, _ in page.tags) == 1
    for tag, a in page.tags:
        if "data-v" in a:
            assert a["data-v"] in DATA["v"], a["data-v"]
        if "data-term" in a:
            assert a["data-term"] in words and tag == "button", a["data-term"]
        for link in (a.get("href"), a.get("src")):
            if link and not re.match(r"https://|#", link):
                target, _, anchor = link.partition("#")
                file = (path.parent / target).resolve()
                assert file.exists() and SITE.resolve() in file.parents, link
                if anchor:
                    assert anchor in Page(file).ids, link
        if tag in ("script", "link", "img", "iframe") and (a.get("src") or a.get("href")):
            assert "//" not in (a.get("src") or a.get("href")), "must work without internet"
        if tag == "img":
            assert a.get("alt"), a.get("src")
    source = path.read_text(encoding="utf-8")
    quizzes = re.findall(r'<div class="quiz">(.*?)</div>', source, re.S)
    assert all(q.count("data-right") == 1 and 'class="why"' in q for q in quizzes)
    assert quizzes or path.name == "index.html"


@pytest.mark.parametrize("path", OWN, ids=ids)
def test_own_files(path):
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"nvapi-|gsk_|sk-[A-Za-z0-9]{20}|[\w.]+@[\w-]+\.\w{2,}", text)
    assert not re.search(r"\bfetch\(|type=\"module\"|@import|innerHTML|\beval\(", text)
    if path.suffix != ".css":
        plain = re.sub(r"style=\"[^\"]*\"|(?:width|height|left|top)[\"']?: ?[`\"'][^`\"']*", "", text)
        typed = [m for m in re.findall(r"\b\d+(?:\.\d+)?\s?%(?!\s*\))", plain) if m not in ("95%", "0%", "100%", *NO_RESULT.get(path.name, ()))]
        assert not typed, f"typed results: {typed}"
