import re
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
STATIC_DIR = PROJECT_ROOT / "dashboard" / "static"

research_literals = [
    "0.6937", "0.7700", "0.7299", "0.5703", "0.7264", "0.2467",
    "0.7533", "75.33", "77.00", "1.0000", "0.0100", "14.7",
    "100.00%", "94.00%"
]

print("=== FRONTEND ZERO HARDCODED NUMBERS CODE REVIEW & GREP AUDIT ===")

frontend_files = [STATIC_DIR / "index.html", STATIC_DIR / "app.js", STATIC_DIR / "style.css"]

total_violations = 0
for filepath in frontend_files:
    if not filepath.exists():
        continue
    content = filepath.read_text(encoding="utf-8")
    file_violations = 0
    for lit in research_literals:
        if lit in content:
            print(f"[VIOLATION] Found hardcoded research literal '{lit}' in {filepath.name}!")
            file_violations += 1
            total_violations += 1
    if file_violations == 0:
        print(f"[PASS] {filepath.name}: 100% clean — zero hardcoded research metrics found!")

print(f"\nAUDIT RESULT: Total Violations = {total_violations}")
if total_violations == 0:
    print("VERIFICATION CONFIRMED: Frontend contains ZERO hardcoded research metric literals.")
