import re
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
DASHBOARD_DIR = PROJECT_ROOT / "dashboard"

keywords = [
    "groq",
    "client.chat.completions",
    "llama-3.1-8b-instant",
    "chatcompletion",
    "completions.create"
]

print("==========================================================================")
print("AUDIT: LIVE LLM CALL DEPENDENCIES IN DASHBOARD")
print("==========================================================================")

files_checked = list(DASHBOARD_DIR.rglob("*"))
file_results = []

for file_path in files_checked:
    if file_path.is_dir() or file_path.suffix in [".pyc"]:
        continue
    content = file_path.read_text(encoding="utf-8")
    found_kw = []
    for kw in keywords:
        if kw.lower() in content.lower():
            found_kw.append(kw)
    file_results.append({
        "file": str(file_path.relative_to(PROJECT_ROOT)),
        "found_keywords": found_kw
    })

print(f"Total Dashboard Files Scanned: {len(file_results)}")
for r in file_results:
    print(f"  - {r['file']}: Found Keywords -> {r['found_keywords']}")

print("\n==========================================================================")
print("DASHBOARD APP.PY CODE REVIEW")
print("==========================================================================")
app_py_content = (DASHBOARD_DIR / "app.py").read_text(encoding="utf-8")
print(app_py_content)
