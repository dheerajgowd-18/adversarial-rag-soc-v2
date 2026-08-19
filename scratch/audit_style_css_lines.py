import re
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
style_css_path = PROJECT_ROOT / "dashboard" / "static" / "style.css"

pattern = re.compile(r'\b0\.[0-9]{2,4}\b|\b1\.0000\b|\b[0-9]{1,2}\.[0-9]{2}%\b')

print("=== STYLE.CSS MATCHED LINES ANALYSIS ===")
lines = style_css_path.read_text(encoding="utf-8").splitlines()
for idx, line in enumerate(lines, 1):
    m = pattern.findall(line)
    if m:
        print(f"Line {idx:3d}: {line.strip()} ---> Matches: {m}")
