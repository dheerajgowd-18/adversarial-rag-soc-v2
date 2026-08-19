import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env from project root
env_path = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=env_path)

# Collect all available GROQ API keys for round-robin rate-limit distribution
GROQ_API_KEYS = []
for key_name in ["GROQ_API_KEY", "GROQ_API_KEY_1", "GROQ_API_KEY_2", "GROQ_API_KEY_3", "GROQ_API_KEY_4"]:
    val = os.getenv(key_name)
    if val and val.strip() and val not in GROQ_API_KEYS:
        GROQ_API_KEYS.append(val.strip())

if not GROQ_API_KEYS:
    raise ValueError(
        "CRITICAL CONFIG ERROR: GROQ_API_KEY is missing! "
        "Please set GROQ_API_KEY in your .env file or environment variables."
    )

GROQ_API_KEY = GROQ_API_KEYS[0]

MODEL_NAME = "llama-3.1-8b-instant"
EMBEDDING_MODEL = "all-MiniLM-L6-v2"
RANDOM_SEED = 42
EXECUTION_MODE = "sequential"  # Default configuration flag - parallel execution must be explicitly opted into
