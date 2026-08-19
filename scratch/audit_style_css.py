import re
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
style_css_path = PROJECT_ROOT / "dashboard" / "static" / "style.css"

pattern = re.compile(r'\b0\.[0-9]{2,4}\b|\b1\.0000\b|\b[0-9]{1,2}\.[0-9]{2}%\b')

print("==========================================================================")
print("RAW REGEX SEARCH: dashboard/static/style.css")
print(f"Regex Pattern: {pattern.pattern}")
print("==========================================================================")
style_css_text = style_css_path.read_text(encoding="utf-8")
matches_css = pattern.findall(style_css_text)
print(f"Matches count in style.css: {len(matches_css)}")
print(f"Matches list in style.css: {matches_css}")
