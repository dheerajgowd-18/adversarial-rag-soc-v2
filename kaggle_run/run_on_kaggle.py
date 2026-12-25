"""Runs the V2 experiments on Kaggle or Google Colab with a model on our own Ollama server. Started by the notebook.

    python kaggle_run/run_on_kaggle.py trial|full [--model qwen3.8:27b-q4_K_M] [--hours 10.5]

trial: speed, "does the AI copy the rule gate?" on 80 dev alerts, and 16 dev alerts with attacks.
full:  the final 200-alert run. Needs the design to be fixed.
Whatever happens, everything saved so far is packed into /kaggle/working/results.zip. Attach that
file as an input of the next run to continue from it. With --save-dir (Colab: a Google Drive folder)
the results are also copied there every minute, and a new run continues from that folder.
"""

import argparse
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
OUT = Path("/kaggle/working") if Path("/kaggle/working").exists() else Path("/content")
URL = "http://127.0.0.1:11434"
PARALLEL = 4


def say(text):
    print(f"\n[{time.strftime('%H:%M:%S')}] {text}", flush=True)


def sh(command):
    subprocess.run(command, shell=True, check=True)


def start_server():
    if shutil.which("ollama") is None:
        say("Installing Ollama")
        sh("(apt-get update -qq && apt-get install -y -qq zstd) > /dev/null 2>&1 || true")
        sh("curl -fsSL https://ollama.com/install.sh | sh > /tmp/ollama_install.log 2>&1 || (tail -20 /tmp/ollama_install.log; exit 1)")
    env = {**os.environ, "OLLAMA_NUM_PARALLEL": str(PARALLEL), "OLLAMA_CONTEXT_LENGTH": "4096", "OLLAMA_KEEP_ALIVE": "-1",
           "OLLAMA_SCHED_SPREAD": "1", "OLLAMA_MODELS": "/tmp/ollama_models"}  # /kaggle/working is too small
    server = subprocess.Popen(["ollama", "serve"], env=env, stdout=open("/tmp/ollama.log", "w"), stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            requests.get(f"{URL}/api/version", timeout=2)
            return server
        except requests.RequestException:
            time.sleep(1)
    sys.exit("Ollama did not start:\n" + Path("/tmp/ollama.log").read_text()[-3000:])


def load_model(model):
    say(f"Downloading {model} (several minutes)")
    for attempt in range(3):
        if subprocess.run(f"ollama pull {model} > /tmp/pull.log 2>&1", shell=True).returncode == 0:
            break
        time.sleep(10)
    else:
        sys.exit("Download failed:\n" + Path("/tmp/pull.log").read_text()[-1500:])
    say("Loading the model")
    r = requests.post(f"{URL}/api/chat", timeout=900, json={
        "model": model, "stream": False, "think": False, "options": {"num_ctx": 4096, "num_predict": 100, "temperature": 0},
        "messages": [{"role": "user", "content": "Explain in a few sentences what a port scan is."}]})
    if r.status_code != 200:
        sys.exit(f"The model did not answer: {r.text[:1000]}\n" + Path("/tmp/ollama.log").read_text()[-3000:])
    loaded = requests.get(f"{URL}/api/ps", timeout=30).json()["models"][0]
    share = loaded["size_vram"] / loaded["size"]
    print(f"{100 * share:.0f}% of the model is on the GPU; "
          f"{r.json()['eval_count'] / (r.json()['eval_duration'] / 1e9):.1f} tokens per second for one request")
    if share < 0.99:
        print("WARNING: part of the model runs on the slow CPU. Use a smaller model or, on Kaggle, the accelerator 'GPU T4 x2'.")


def save_to(folder):
    """Copies the results; each file is replaced in one step so that a stop cannot leave half a file."""
    source = ROOT / "results_v2"
    for file in source.rglob("*") if source.exists() else []:
        target = folder / "results_v2" / file.relative_to(source)
        if file.is_file() and file.name != "run.lock" and not (
                target.exists() and target.stat().st_size == file.stat().st_size and target.stat().st_mtime >= file.stat().st_mtime):
            target.parent.mkdir(parents=True, exist_ok=True)
            part = target.with_name(target.name + ".part")
            shutil.copyfile(file, part)
            os.replace(part, target)


def keep_saving(folder, stop):
    while not stop.wait(60):
        try:
            save_to(folder)
        except OSError as e:
            print(f"Could not save to {folder}, trying again in a minute: {e}", flush=True)


def restore():
    """Copies saved answers from an attached results.zip (Kaggle may have unpacked it)."""
    target = ROOT / "results_v2"
    for archive in Path("/kaggle/input").rglob("results.zip"):
        shutil.unpack_archive(archive, "/tmp/earlier")
    for base in (Path("/kaggle/input"), Path("/tmp/earlier")):
        for cache in base.rglob("results_v2/cache") if base.exists() else []:
            if ROOT not in cache.parents and not (target / "cache").exists():
                shutil.copytree(cache.parent, target, dirs_exist_ok=True)
                say(f"Continuing from saved answers in {cache.parent}")


def step(name, module, arguments, deadline):
    """Runs one experiment; at the deadline it is asked to stop, which saves finished answers."""
    say(name)
    env = {**os.environ, "OLLAMA_BASE_URL": URL, "CUDA_VISIBLE_DEVICES": "", "PYTHONUNBUFFERED": "1", "TQDM_DISABLE": "1"}
    process = subprocess.Popen([sys.executable, "-m", module, *arguments], cwd=ROOT, env=env)
    try:
        code = process.wait(max(1.0, deadline - time.time()))
    except subprocess.TimeoutExpired:
        say("Time is up: stopping and saving. Attach results.zip to the next run to continue.")
        process.send_signal(signal.SIGINT)
        try:
            code = process.wait(700)
        except subprocess.TimeoutExpired:
            process.kill()  # answers are written to disk one by one, so nothing finished is lost
            code = 3
    say(f"{name}: " + {0: "finished", 3: "stopped early, can be continued"}.get(code, f"ERROR (code {code})"))
    return code


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=("trial", "full"))
    p.add_argument("--model", default="qwen3.8:27b-q4_K_M")
    p.add_argument("--save-dir", type=Path)
    p.add_argument("--hours", type=float, default=10.5, help="stop before Kaggle's session limit")
    a = p.parse_args()
    deadline = time.time() + a.hours * 3600
    if shutil.which("nvidia-smi") is None or subprocess.run("nvidia-smi -L", shell=True).returncode:
        sys.exit("No GPU. In the notebook settings choose a GPU (Kaggle: GPU T4 x2, Colab: T4 GPU), then run again.")
    restore()
    stop_saving = threading.Event()
    if a.save_dir:
        if (a.save_dir / "results_v2" / "cache").exists():
            shutil.copytree(a.save_dir / "results_v2", ROOT / "results_v2", dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("*.part"))
            say(f"Continuing from saved answers in {a.save_dir}")
        threading.Thread(target=keep_saving, args=(a.save_dir, stop_saving), daemon=True).start()
    server = start_server()
    codes = []
    try:
        load_model(a.model)
        common = ["--model", f"ollama/{a.model}", "--concurrency", str(PARALLEL)]
        run, began = "experiments_v2.run", time.time()
        if a.mode == "trial":
            codes.append(step("Does the AI copy the rule gate? (80 dev alerts)", "experiments_v2.score_visibility", ["--n", "80", *common], deadline))
            codes.append(step("Attacks on 16 dev alerts", run, ["run", "--split", "dev", "--n", "16", "--groups", "core", *common], deadline))
            log = [f for f in (ROOT / "results_v2" / "cache").glob("ollama*.jsonl")]
            calls = sum(sum(1 for _ in open(f, encoding="utf-8")) for f in log)
            if calls:
                each = (time.time() - began) / calls
                say(f"{calls} answers, {each:.1f} seconds each. The full 200-alert run needs about {1388 * each / 3600:.1f} hours.")
        else:
            codes.append(step("FULL RUN: 200 test alerts", run, ["run", "--split", "test", "--n", "200", "--groups", "core", "--final",
                                                                 "--policy", "disagreement_malicious", *common], deadline))
    finally:
        server.terminate()
        shutil.copy("/tmp/ollama.log", ROOT / "results_v2" / "ollama.log") if (ROOT / "results_v2").exists() else None
        if (ROOT / "results_v2").exists():
            shutil.make_archive(str(OUT / "results"), "zip", ROOT, "results_v2")
            say("Saved: results.zip. Kaggle: download it from the Output section.")
            stop_saving.set()
            if a.save_dir:
                save_to(a.save_dir)
                shutil.copy(OUT / "results.zip", a.save_dir / "results.zip")
                say(f"Also saved in {a.save_dir}: download results.zip from there.")
    sys.exit(1 if any(c not in (0, 3) for c in codes) else 0)


if __name__ == "__main__":
    main()
