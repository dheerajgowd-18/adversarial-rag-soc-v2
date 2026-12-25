"""Builds kaggle_upload/soc-project.zip from committed files only, and the notebook. No keys, no results."""

import json
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT.parent / "kaggle_upload"
FOLDERS = ("agent", "attacks", "data", "defense", "detection", "experiments_v2", "guardrails", "ingestion", "kaggle_run", "rag")
FILES = ("config.py",)
SKIP = ("data/eval_fixed_set.json", "data/ingestion_summary.json")


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True).stdout


def code(text):
    return {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [], "source": text.strip("\n").splitlines(True)}


def note(text):
    return {"cell_type": "markdown", "metadata": {}, "source": text.strip("\n").splitlines(True)}


def main():
    if git("status", "--porcelain", "--", *FOLDERS, *FILES).strip():
        raise SystemExit("Commit the code first, so that the results can be traced to a commit.")
    OUT.mkdir(exist_ok=True)
    names = [n for n in git("ls-files", "--", *FOLDERS, *FILES).splitlines() if n not in SKIP]
    if any(Path(n).name.startswith(".env") for n in names):
        raise SystemExit("refusing to pack a .env file")
    with zipfile.ZipFile(OUT / "soc-project.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for n in names:
            data = (ROOT / n).read_bytes()
            if b"gsk_" in data and n != "experiments_v2/client.py":
                raise SystemExit(f"possible API key in {n}")
            z.writestr(f"soc-project/{n}", data)
        z.writestr("soc-project/SOURCE_COMMIT", git("rev-parse", "HEAD").strip())

    cells = [
        note("# SOC triage experiment\n\nBefore running: **Accelerator = GPU T4 x2**, **Internet = On**, and the project dataset added as input."),
        code('MODE = "trial"   # change to "full" for the final run, only after the design is fixed'),
        code('''
import pathlib, shutil, subprocess, zipfile
inputs = pathlib.Path("/kaggle/input")
work = pathlib.Path("/kaggle/temp/soc")
shutil.rmtree(work, ignore_errors=True)
work.mkdir(parents=True)
unpacked = [p for p in inputs.rglob("run_on_kaggle.py")]
if unpacked:
    shutil.copytree(unpacked[0].parent.parent, work / "soc-project")
else:
    archives = [p for p in inputs.rglob("soc-project*.zip")]
    assert archives, "Project not found: click Add Input and choose your soc-project dataset."
    zipfile.ZipFile(archives[0]).extractall(work)
print("Project ready, commit", (work / "soc-project/SOURCE_COMMIT").read_text()[:7])
'''),
        code("!pip install -q groq python-dotenv chromadb==1.5.9 sentence-transformers 2>&1 | tail -3"),
        code("!cd /kaggle/temp/soc/soc-project && python -u kaggle_run/run_on_kaggle.py {MODE}"),
        note("When it is finished, download **results.zip** from the Output section."),
    ]
    notebook = {"cells": cells, "nbformat": 4, "nbformat_minor": 4, "metadata": {
        "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}, "language_info": {"name": "python"}}}
    (OUT / "run_experiment.ipynb").write_text(json.dumps(notebook, indent=1), encoding="utf-8")
    print(f"{OUT}: {len(names)} files, {(OUT / 'soc-project.zip').stat().st_size / 1e6:.2f} MB")


if __name__ == "__main__":
    main()
