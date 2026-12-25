# Run the second model on another laptop

> **Now: do steps 1 to 6 (setup and small trial), then send the results (step 9).**
> Do not start the full test. The team locks the design first and then sends the exact command, perhaps with a new ZIP.

Model: `nim/nvidia/nemotron-3.5-lightning-30b-a3b`. The commands below already contain it.

**Use your own free NVIDIA account and your own key.** Do not use a teammate's key and do not give yours to anyone.
Keys must not be shared, and NVIDIA's trial terms do not allow making the service available to others.

You need Windows, internet, and a few GB of free disk space. No graphics card is needed.
Type all commands in the **Command Prompt** (Start menu, type `cmd`), not in PowerShell.

## 1. Install Python 3.10

Get the Windows 64-bit installer of Python 3.10 from https://www.python.org/downloads/windows/ . In the installer, tick
"Add Python to PATH". Then check:

```bat
py -3.10 --version
```

## 2. Get the project folder

The project owner makes a ZIP in PowerShell, inside the project folder:

```powershell
$c = git rev-parse HEAD
git archive --format=zip "--add-virtual-file=SOURCE_COMMIT:$c" -o ..\soc-triage.zip HEAD -- . ":(exclude)results*" ":(exclude)paper"
```

This ZIP has no `.env`, no keys and no old answers. Do not zip the folder by hand: that would include the owner's `.env`.

You: unpack it to `C:\soc-triage`, so that `C:\soc-triage\README.md` exists. Do not change any file in it.

## 3. Install the packages

```bat
cd /d C:\soc-triage
py -3.10 -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

This can take several minutes. In every new window, first repeat the `cd` line and the `activate` line.

## 4. Put your key in .env

1. Make a free account at https://build.nvidia.com and create an API key.
2. Run:

```bat
copy .env.example .env
notepad .env
```

3. Write your key directly after `NVIDIA_API_KEY=`, without spaces. Save and close.

## 5. Check without using your quota

```bat
python -m experiments_v2.run plan --split dev --model nim/nvidia/nemotron-3.5-lightning-30b-a3b --knowledge full --n 8 --groups core
```

It must say "No calls were made" and show 55 calls (the number can change a little when the design is locked).
The first time, it downloads a small search model (`all-MiniLM-L6-v2`).

## 6. Small trial

This sends at most 20 requests, then stops by itself:

```bat
python -m experiments_v2.run run --split dev --model nim/nvidia/nemotron-3.5-lightning-30b-a3b --knowledge full --n 8 --groups core --max-calls 20
```

`Status: max_calls` is correct here. Now finish the small trial with the same command, without the limit:

```bat
python -m experiments_v2.run run --split dev --model nim/nvidia/nemotron-3.5-lightning-30b-a3b --knowledge full --n 8 --groups core
```

`Status: done` means that it worked. **Stop here and send the results (step 9).** The team checks them and then sends you
the exact command for the full run. Do not use `--split test` on your own.

## 7. Watch the progress

Open a second Command Prompt, repeat `cd` and `activate` from step 3, then:

```bat
python -m experiments_v2.progress
```

It only reads files. Ctrl+C closes this view, not the run.

## 8. Stop and continue

- Stop: press Ctrl+C **once** in the window of the run and wait for the `Status:` line.
- Continue: type exactly the same command again. Saved answers are not asked again.
- The laptop must stay on and must not sleep. After a crash or restart, the same command continues.

| Message | What to do |
|---|---|
| `Status: quota` | The limit is used up. Repeat the command at the time it shows |
| `Status: failed_requests` | Some requests failed. Repeat the command |
| `Status: fatal` with HTTP 401 or 403 | The key is wrong or not allowed. Check `.env` |
| `Status: fatal` with HTTP 404 | The model name is wrong or not available. Ask the team |
| `Status: fatal`, "failures in a row" | Internet or server problem. Wait a little, then repeat |
| `NVIDIA_API_KEY is missing in .env` | Do step 4 again |
| `another run is using ...` | A run is already open in another window |

## 9. Send the results back

Close the run first. Then right-click the folder `C:\soc-triage\results_v2` and make a ZIP of **this folder only**.
It has the saved answers (`cache`), the reports and the run logs. The logs have a short code made from your key, not the key.

**Never send `.env` or the whole project folder.** If your key was seen by someone, delete it on the NVIDIA page and make
a new one.

## What was checked

Checked on 25 December 2026 (Windows 11, Python 3.10.8), with a made-up model name, in a copy unpacked from such a ZIP:

- **Worked:** both ZIP commands (step 2), `py -3.10 --version`, `copy .env.example .env`, the `plan` command (no calls),
  the refusal when the key is missing, and `progress`.
- **Worked with a fake AI instead of NVIDIA:** the two `run` commands of step 6: stop at 20 requests, continue, finish.
- **Only partly checked:** `pip install`: pip found a matching set of all packages, but nothing was installed.
- **Checked with NVIDIA:** the model above answered one small question in the right format.
- **Not checked:** the whole trial with NVIDIA, the NVIDIA account pages, Ctrl+C during a real run, the first download of the
  search model, and a completely new laptop.
