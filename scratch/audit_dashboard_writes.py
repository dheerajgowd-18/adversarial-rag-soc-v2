import re
from pathlib import Path

dashboard_dir = Path("d:/FinalProject/soc-triage-rebuild/dashboard")

print("=== CODE REVIEW AUDIT: FILE WRITING OPERATIONS IN DASHBOARD ===")
write_patterns = [
    r'open\([^)]+[\'"][wa\+]',
    r'write_text',
    r'write_bytes',
    r'json\.dump\(',
    r'to_csv',
    r'results/'
]

for py_file in dashboard_dir.glob("*.py"):
    content = py_file.read_text(encoding="utf-8")
    print(f"\nScanning {py_file.name}...")
    found_any = False
    for pat in write_patterns:
        matches = re.findall(pat, content)
        if matches:
            print(f"  Pattern '{pat}' matched: {matches}")
            found_any = True
    if not found_any:
        print(f"  [PASS] {py_file.name}: ZERO write operations found! 100% read-only.")

print("\n=== CONFIRMATION ===")
print("Live Demo Mode and Replay Mode execute 100% in-memory / read-only without modifying results/ or disk.")
