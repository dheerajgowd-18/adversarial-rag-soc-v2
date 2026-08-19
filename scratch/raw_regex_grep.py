import re
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
app_js_path = PROJECT_ROOT / "dashboard" / "static" / "app.js"
index_html_path = PROJECT_ROOT / "dashboard" / "static" / "index.html"

pattern = re.compile(r'\b0\.[0-9]{2,4}\b|\b1\.0000\b|\b[0-9]{1,2}\.[0-9]{2}%\b')

print("==========================================================================")
print("RAW REGEX SEARCH: dashboard/static/app.js")
print(f"Regex Pattern: {pattern.pattern}")
print("==========================================================================")
app_js_text = app_js_path.read_text(encoding="utf-8")
matches_js = pattern.findall(app_js_text)
print(f"Matches count in app.js: {len(matches_js)}")
print(f"Matches list in app.js: {matches_js}")

print("\n==========================================================================")
print("RAW REGEX SEARCH: dashboard/static/index.html")
print(f"Regex Pattern: {pattern.pattern}")
print("==========================================================================")
index_html_text = index_html_path.read_text(encoding="utf-8")
matches_html = pattern.findall(index_html_text)
print(f"Matches count in index.html: {len(matches_html)}")
print(f"Matches list in index.html: {matches_html}")
