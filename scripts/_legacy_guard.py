"""
Overwrite guard for the pre-V2 experiment scripts.

These scripts write to fixed paths that hold the original (August 2026) results. Those files are the
record behind the current paper, and the model that produced most of them is retired, so they cannot
be regenerated. A legacy script therefore stops before doing any work unless overwriting is
explicitly allowed. Importing helpers from a legacy script is not affected.
"""

import os
import sys
from pathlib import Path
from typing import List, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent

ALLOW_FLAG = "--allow-overwrite-legacy"
ALLOW_ENV = "ALLOW_OVERWRITE_LEGACY"
RESUME_FLAG = "--allow-legacy-resume"
RESUME_ENV = "ALLOW_LEGACY_RESUME"


def _is_allowed(flag: str, env_name: str) -> bool:
    return flag in sys.argv[1:] or os.getenv(env_name, "").strip().lower() in ("1", "true", "yes")


def add_legacy_guard_args(parser) -> None:
    """Registers the guard's flags so that a script's argparse accepts them (the guard reads sys.argv)."""
    parser.add_argument(ALLOW_FLAG, action="store_true", help="Allow overwriting the original result files")
    parser.add_argument(
        RESUME_FLAG, action="store_true",
        help="Allow reusing partial results that an earlier run (possibly another model) left on disk",
    )


def guard_legacy_overwrite(script: str, outputs: Sequence[str], resume_glob: str = "") -> List[str]:
    """
    Exits with an explanation unless overwriting `outputs` is explicitly allowed.

    Some scripts reuse partial results found on disk. Those files do not record which model produced
    them, so reusing them needs a second, separate permission. Returns the project-relative paths of
    the files that will be reused, for the caller to record in its output metadata.
    """
    if not _is_allowed(ALLOW_FLAG, ALLOW_ENV):
        raise SystemExit(
            f"REFUSED: {script} is a legacy script and would overwrite original results:\n"
            + "".join(f"  - {path}\n" for path in outputs)
            + "For new experiments use: python -m experiments_v2.run (see README, section 'Run it').\n"
            f"To overwrite the original files anyway, pass {ALLOW_FLAG} or set {ALLOW_ENV}=1."
        )

    reused = sorted(p.relative_to(PROJECT_ROOT).as_posix() for p in PROJECT_ROOT.glob(resume_glob)) if resume_glob else []
    if reused and not _is_allowed(RESUME_FLAG, RESUME_ENV):
        raise SystemExit(
            f"REFUSED: {script} would reuse results from an earlier run, possibly from a different model:\n"
            + "".join(f"  - {path}\n" for path in reused)
            + "Move these files elsewhere to start clean, "
            f"or pass {RESUME_FLAG} or set {RESUME_ENV}=1 to mix them in."
        )
    return reused
