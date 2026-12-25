import os
from pathlib import Path
from typing import List

from dotenv import load_dotenv

# Load .env from project root
env_path = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=env_path)

# Collect all available GROQ API keys for round-robin rate-limit distribution
GROQ_API_KEYS = []
for key_name in ["GROQ_API_KEY", "GROQ_API_KEY_1", "GROQ_API_KEY_2", "GROQ_API_KEY_3", "GROQ_API_KEY_4"]:
    val = (os.getenv(key_name) or "").strip()
    if val and val not in GROQ_API_KEYS:
        GROQ_API_KEYS.append(val)

# None when no key is configured. Importing this module without a key is allowed, so that tests, the
# rule gate and the dashboard work offline. Code that needs a Groq client calls require_groq_api_keys().
GROQ_API_KEY = GROQ_API_KEYS[0] if GROQ_API_KEYS else None


def require_groq_api_keys() -> List[str]:
    """Returns the configured Groq keys, or raises if there are none. Call before creating a Groq client."""
    if not GROQ_API_KEYS:
        raise ValueError(
            "CRITICAL CONFIG ERROR: GROQ_API_KEY is missing! "
            "Please set GROQ_API_KEY in your .env file or environment variables."
        )
    return GROQ_API_KEYS


# The original results used llama-3.1-8b-instant, which Groq retired on 16 August 2026.
MODEL_NAME = os.getenv("TRIAGE_MODEL", "").strip() or "openai/gpt-oss-20b"
EMBEDDING_MODEL = "all-MiniLM-L6-v2"
RANDOM_SEED = 42
EXECUTION_MODE = "sequential"  # Default configuration flag - parallel execution must be explicitly opted into

# Live Demo Model Backend Configuration ("groq" or "ollama")
LIVE_DEMO_BACKEND = os.getenv("LIVE_DEMO_BACKEND", "groq").strip().lower()
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").strip()
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1:8b").strip()
