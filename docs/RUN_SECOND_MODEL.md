# Run the final test with a second model

Main model: `nim/qwen/qwen4-35b-a3b`. Second model: `nim/nvidia/nemotron-3.5-lightning-30b-a3b`. Both get the same alerts
and the same prompts. Use only your own NVIDIA account and key.

Only one run can write to a `results_v2` folder at a time. To run both models at the same time, use a second copy of the
project folder with the same commit, its own `venv` and its own `.env`.

```bat
python -m experiments_v2.run run --split test --final --policy disagreement_malicious --model nim/nvidia/nemotron-3.5-lightning-30b-a3b --rule-score hidden --knowledge full --n 200 --n-extra 120 --groups core no_rag ordinary_notes repeat spotlighting controls ablation
```

For the main model change only `--model`. `--concurrency 8` sends more requests at a time and does not change the answers
that are asked for. The size (200 and 120 alerts) and the groups are fixed; do not enlarge them later.

| Message | What to do |
|---|---|
| `Status: done` | Finished |
| `Status: quota` or `failed_requests` | Repeat the same command. Saved answers are not asked again |
| `Status: fatal` with 401 or 403 | The key is wrong. Check `.env` |
| `Status: fatal` with 404 | The model is not available any more |
| `Refused: changed since the first final run` | A locked file or package changed. Undo the change |
| `another run is using ...` | A run is already open for this folder |

Watch the progress with `python -m experiments_v2.progress`. It only reads files.

## Bring the results together

Copy only the model's file from `results_v2/cache/` and its folder from `results_v2/test/` into the main project. Then write the
report again there with the same command, but `report` instead of `run` and without `--final`. It makes no calls.
