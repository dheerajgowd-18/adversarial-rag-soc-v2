"""Builds kaggle_upload/soc-project.zip from committed files only, and the notebook. No keys, no results."""

import json
import re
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
            if re.search(rb"gsk_[A-Za-z0-9]{20,}", data):
                raise SystemExit(f"possible API key in {n}")
            z.writestr(f"soc-project/{n}", data)
        z.writestr("soc-project/SOURCE_COMMIT", git("rev-parse", "HEAD").strip())

    write_notebook("run_experiment.ipynb", KAGGLE_CELLS)
    write_notebook("run_experiment_colab.ipynb", COLAB_CELLS, {"accelerator": "GPU", "colab": {"provenance": [], "gpuType": "T4"}})
    print(f"{OUT}: {len(names)} files, {(OUT / 'soc-project.zip').stat().st_size / 1e6:.2f} MB")


KAGGLE_CELLS = [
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
COLAB_CELLS = [
    note("# SOC triage experiment (Google Colab)\n\nBefore running: **Runtime > Change runtime type > T4 GPU**. "
         "In Google Drive, make a folder **soc** and put **soc-project.zip** in it.\n\n"
         "If Colab disconnects, choose Run all again: it continues from the answers saved in your Drive."),
    code('MODE = "trial"   # change to "full" for the final run, only after the design is fixed'),
    code('''
import pathlib, shutil, zipfile
from google.colab import drive
drive.mount("/content/drive")
save = pathlib.Path("/content/drive/MyDrive/soc")
archive = save / "soc-project.zip"
assert archive.exists(), "Put soc-project.zip into a folder named soc in your Google Drive."
work = pathlib.Path("/content/work")
shutil.rmtree(work, ignore_errors=True)
zipfile.ZipFile(archive).extractall(work)
print("Project ready, commit", (work / "soc-project/SOURCE_COMMIT").read_text()[:7])
'''),
    code("!pip install -q groq python-dotenv chromadb==1.5.9 sentence-transformers 2>&1 | tail -3"),
    code("!cd /content/work/soc-project && python -u kaggle_run/run_on_kaggle.py {MODE} "
         "--model qwen3.5:9b-q4_K_M --save-dir /content/drive/MyDrive/soc"),
    note("When it is finished, download **results.zip** from the **soc** folder in your Google Drive."),
]


def write_notebook(name, cells, extra=None):
    notebook = {"cells": cells, "nbformat": 4, "nbformat_minor": 4, "metadata": {
        "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}, "language_info": {"name": "python"}, **(extra or {})}}
    (OUT / name).write_text(json.dumps(notebook, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
