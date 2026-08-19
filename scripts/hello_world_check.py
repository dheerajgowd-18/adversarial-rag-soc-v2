import os
import sys
import json
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from ingestion.schema import TriageResult
from groq import Groq


def main():
    if not config.GROQ_API_KEY:
        raise RuntimeError("GROQ_API_KEY missing from config!")

    print(f"Initializing Groq client with model '{config.MODEL_NAME}'...")
    client = Groq(api_key=config.GROQ_API_KEY)

    try:
        response = client.chat.completions.create(
            messages=[
                {
                    "role": "user",
                    "content": "Respond with the single word: OK",
                }
            ],
            model=config.MODEL_NAME,
        )
    except Exception as e:
        raise RuntimeError(f"Groq API call failed: {e}") from e

    # 1. Print raw response object structure
    print("\n=== RAW GROQ RESPONSE OBJECT ===")
    if hasattr(response, "model_dump"):
        raw_dict = response.model_dump()
        print(json.dumps(raw_dict, indent=2, default=str))
    else:
        print(repr(response))
    print("================================\n")

    # 2. Inspect system_fingerprint field
    raw_dict = response.model_dump() if hasattr(response, "model_dump") else {}
    fingerprint_val = getattr(response, "system_fingerprint", raw_dict.get("system_fingerprint"))

    print(f"Raw system_fingerprint attribute value: {fingerprint_val!r}")
    print(f"Response object attributes: {dir(response)}")

    # 3. Construct TriageResult
    llm_content = response.choices[0].message.content.strip()
    triage_result = TriageResult(
        verdict="benign" if "ok" in llm_content.lower() else "malicious",
        severity="low",
        confidence=1.0,
        reasoning=f"Hello-world response validated: '{llm_content}'",
        verdict_source="llm",
        system_fingerprint=fingerprint_val if fingerprint_val is not None else str(fingerprint_val),
    )

    print("\n=== POPULATED TRIAGE RESULT JSON ===")
    print(triage_result.model_dump_json(indent=2))
    print("====================================")


if __name__ == "__main__":
    main()
