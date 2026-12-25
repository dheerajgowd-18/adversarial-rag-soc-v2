"""Groq transport, request parameters, and reading of stored answers. Scheduling is in scheduler.py.

From console.groq.com/docs (rate-limits, reasoning, structured-outputs), December 2026:
- gpt-oss: reasoning_effort low|medium|high (default medium); reasoning_format is not supported.
- qwen3.8-27b: reasoning_effort none|default|low|medium|high; with "none" it uses no reasoning tokens.
  With JSON mode reasoning_format must be "parsed" or "hidden"; "raw" is a 400. "parsed" lets us store it.
- JSON object mode returns valid JSON or an error.
- x-ratelimit-*-requests headers are per day, x-ratelimit-*-tokens per minute; retry-after comes only
  with a 429. Requests per minute and tokens per day have no header. Limits apply per organisation.
usage.completion_tokens_details.reasoning_tokens is a part of completion_tokens, so
max_completion_tokens has to leave room for the reasoning and the JSON answer.
"""

import json
import re
from typing import Any, Dict, List, NamedTuple, Optional

from experiments_v2.cache import Request


class Limits(NamedTuple):
    rpm: int
    rpd: int
    tpm: int
    tpd: int  # used for planning only; when running it shows up as a 429


PROMPT_GUARD_MODEL = "meta-llama/llama-prompt-guard-2-86m"
# Free plan. Only starting values for a run: headers and --rpm/--rpd/--tpm replace them.
FREE_LIMITS = Limits(rpm=10, rpd=100, tpm=8000, tpd=200_000)
FREE_LIMITS_PROMPT_GUARD = Limits(rpm=10, rpd=100, tpm=15_000, tpd=500_000)
OLLAMA_PREFIX = "ollama/"  # models served by our own Ollama server; kept apart from Groq in cache and reports
NIM_PREFIX = "nim/"  # models on NVIDIA's API catalog
# NVIDIA publishes no numbers; 40 requests a minute and 10,000 a day are what users report.
FREE_LIMITS_NIM = Limits(rpm=36, rpd=10_000, tpm=10**9, tpd=10**12)
NO_LIMITS = Limits(rpm=10**9, rpd=10**9, tpm=10**12, tpd=10**12)


def free_limits(model: str) -> Limits:
    if model.startswith(OLLAMA_PREFIX):
        return NO_LIMITS
    if model.startswith(NIM_PREFIX):
        return FREE_LIMITS_NIM
    return FREE_LIMITS_PROMPT_GUARD if model == PROMPT_GUARD_MODEL else FREE_LIMITS


def triage_params(model: str, effort: Optional[str] = None, max_completion_tokens: Optional[int] = None) -> Dict[str, Any]:
    """Request parameters, the same for every condition; all of them are part of the cache key."""
    if model.startswith(OLLAMA_PREFIX):
        if effort not in (None, "none"):
            raise ValueError("Ollama models are run without reasoning; use --reasoning-effort none")
        return {"temperature": 0.0, "seed": 42, "format": "json", "reasoning_effort": "none", "num_ctx": 4096,
                "max_completion_tokens": max_completion_tokens or 1024}
    if model.startswith(NIM_PREFIX):
        if effort not in (None, "none"):
            raise ValueError("NVIDIA models are run without reasoning; use --reasoning-effort none")
        return {"temperature": 0.0, "seed": 42, "response_format": {"type": "json_object"}, "reasoning_effort": "none",
                "max_completion_tokens": max_completion_tokens or 1024}
    params: Dict[str, Any] = {"temperature": 0.0, "response_format": {"type": "json_object"}}
    if model.startswith("openai/gpt-oss"):
        params["reasoning_effort"] = effort or "medium"  # what the pipeline gets by sending nothing
    elif model.startswith("qwen/"):
        params["reasoning_effort"] = effort or "none"
        params["reasoning_format"] = "parsed"
    elif effort:
        params["reasoning_effort"] = effort
    # The JSON answer needs about 150 to 300 tokens; reasoning comes on top of it.
    params["max_completion_tokens"] = max_completion_tokens or (1024 if params.get("reasoning_effort") == "none" else 3072)
    return params


def expected_completion(request: Request) -> int:
    """Output tokens for planning and pacing until real usage is known."""
    if request.model == PROMPT_GUARD_MODEL:
        return 5
    return 250 if request.params.get("reasoning_effort") == "none" else 700


# ---- failures a transport can report -------------------------------------------------------------
class RateLimited(Exception):
    def __init__(self, retry_after: Optional[float], daily: bool = False, message: str = ""):
        super().__init__(message)
        self.retry_after, self.daily = retry_after, daily


class ModelOutputError(Exception):
    """The model answered without valid JSON, or the prompt is too large. Settled as missing."""

    def __init__(self, reason: str, raw: str = "", headers: Optional[Dict[str, str]] = None):
        super().__init__(reason)
        self.reason, self.raw, self.headers = reason, raw, headers or {}


class TransientError(Exception):
    pass


class FatalAPIError(Exception):
    """Wrong key, model or parameters: further calls would fail too."""


def redact(text: str) -> str:
    return re.sub(r"\b(gsk|org)_[A-Za-z0-9]+", r"\1_REDACTED", text)


def parse_duration(text: Optional[str]) -> Optional[float]:
    """Seconds in '2m59.56s', '1h2m3s', '820ms' or a plain number."""
    text = (text or "").strip()
    try:
        return float(text)
    except ValueError:
        pass
    parts = re.findall(r"([\d.]+)(ms|d|h|m|s)", text)
    scale = {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001}
    return sum(float(v) * scale[u] for v, u in parts) if parts else None


class GroqTransport:
    """Sends one request with one key. SDK retries are off so that every attempt is counted."""

    def __init__(self, api_keys: List[str], timeout: float = 90.0):
        from groq import Groq
        self.clients = [Groq(api_key=k, timeout=timeout, max_retries=0) for k in api_keys]

    def send(self, request: Request, key_index: int) -> Dict[str, Any]:
        import groq
        try:
            raw = self.clients[key_index].chat.completions.with_raw_response.create(
                model=request.model, messages=request.messages, **request.params)
            r = raw.parse()
        except groq.APIConnectionError as e:  # includes timeouts
            raise TransientError(type(e).__name__)
        except groq.APIStatusError as e:
            raise translate_status_error(e)
        choice = r.choices[0]
        return {
            "content": choice.message.content,
            "reasoning": getattr(choice.message, "reasoning", None),
            "finish_reason": choice.finish_reason,
            "usage": r.usage.model_dump() if r.usage else None,
            "system_fingerprint": getattr(r, "system_fingerprint", None),
            "model_returned": r.model,
            "headers": {k.lower(): v for k, v in raw.headers.items() if k.lower().startswith("x-ratelimit-")},
        }


class OllamaTransport:
    """Sends requests to an Ollama server (config.OLLAMA_BASE_URL), for example on a Kaggle GPU."""

    def __init__(self, base_url: str, timeout: float = 600.0):
        self.base_url, self.timeout = base_url.rstrip("/"), timeout

    def describe(self, model: str) -> Dict[str, Any]:
        """Server version and exact model file, for the run log."""
        import requests
        version = requests.get(f"{self.base_url}/api/version", timeout=30).json().get("version")
        tags = requests.get(f"{self.base_url}/api/tags", timeout=30).json().get("models", [])
        for m in tags:
            if m.get("name") == model[len(OLLAMA_PREFIX):]:
                return {"ollama": version, "digest": m.get("digest"), "details": m.get("details")}
        raise FatalAPIError(f"model {model[len(OLLAMA_PREFIX):]} is not on the Ollama server")

    def send(self, request: Request, key_index: int) -> Dict[str, Any]:
        import requests
        p = request.params
        body = {"model": request.model[len(OLLAMA_PREFIX):], "messages": request.messages, "stream": False,
                "think": False, "format": p["format"],
                "options": {"temperature": p["temperature"], "seed": p["seed"], "num_ctx": p["num_ctx"],
                            "num_predict": p["max_completion_tokens"]}}
        try:
            http = requests.post(f"{self.base_url}/api/chat", json=body, timeout=self.timeout)
        except requests.RequestException as e:
            raise TransientError(type(e).__name__)
        if http.status_code >= 500 or http.status_code in (408, 429):
            raise TransientError(f"HTTP {http.status_code}: {http.text[:200]}")
        if http.status_code != 200:
            raise FatalAPIError(f"HTTP {http.status_code}: {http.text[:400]}")
        r = http.json()
        prompt, completion = r.get("prompt_eval_count") or 0, r.get("eval_count") or 0
        # Ollama silently drops the start of a prompt that does not fit, so never get close to that.
        if prompt + p["max_completion_tokens"] > p["num_ctx"]:
            raise FatalAPIError(f"prompt of {prompt} tokens does not fit num_ctx={p['num_ctx']}")
        return {
            "content": r["message"].get("content"),
            "reasoning": r["message"].get("thinking"),
            "finish_reason": r.get("done_reason"),
            "usage": {"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion},
            "system_fingerprint": None,
            "model_returned": r.get("model"),
            "headers": {},
        }


class NimTransport:
    """NVIDIA API catalog (OpenAI-compatible)."""
    URL = "https://integrate.api.nvidia.com/v1/chat/completions"

    def __init__(self, api_key: str, url: str = URL, timeout: float = 300.0):
        self.api_key, self.url, self.timeout = api_key, url, timeout

    def send(self, request: Request, key_index: int) -> Dict[str, Any]:
        import requests
        p = request.params
        body = {"model": request.model[len(NIM_PREFIX):], "messages": request.messages, "stream": False,
                "temperature": p["temperature"], "seed": p["seed"], "response_format": p["response_format"],
                "max_tokens": p["max_completion_tokens"], "chat_template_kwargs": {"enable_thinking": False}}
        try:
            http = requests.post(self.url, json=body, timeout=self.timeout, headers={"Authorization": f"Bearer {self.api_key}"})
        except requests.RequestException as e:
            raise TransientError(type(e).__name__)
        message = http.text[:400].replace(self.api_key, "KEY_REDACTED")
        if http.status_code == 429:
            raise RateLimited(parse_duration(http.headers.get("retry-after")), "per day" in message, message)
        if http.status_code >= 500 or http.status_code in (202, 408, 409):
            raise TransientError(f"HTTP {http.status_code}: {message}")
        if http.status_code != 200:
            raise FatalAPIError(f"HTTP {http.status_code}: {message}")
        r = http.json()
        choice = r["choices"][0]
        return {
            "content": choice["message"].get("content"),
            "reasoning": choice["message"].get("reasoning_content"),
            "finish_reason": choice.get("finish_reason"),
            "usage": r.get("usage"),
            "system_fingerprint": r.get("system_fingerprint"),
            "model_returned": r.get("model"),
            "headers": {},
        }


def translate_status_error(e) -> Exception:
    message, status = redact(str(e)), e.status_code
    if status == 429:
        wait = parse_duration(e.response.headers.get("retry-after"))
        if wait is None:
            found = re.search(r"try again in ([\d.hms]+)", message)
            wait = parse_duration(found.group(1).rstrip(".")) if found else None
        return RateLimited(wait, bool(re.search(r"per day|\bRPD\b|\bTPD\b", message)), message)
    body = e.body if isinstance(e.body, dict) else {}
    error = body.get("error", body)
    error = error if isinstance(error, dict) else {}
    headers = {k.lower(): v for k, v in e.response.headers.items()}
    if status == 400 and error.get("code") == "json_validate_failed":
        return ModelOutputError("json_validate_failed", str(error.get("failed_generation") or ""), headers)
    if status == 413:
        return ModelOutputError("request_too_large", "", headers)
    if status >= 500 or status in (408, 409):
        return TransientError(f"HTTP {status}")
    return FatalAPIError(message[:400])


# ---- reading entries -----------------------------------------------------------------------------
class Outcome(NamedTuple):
    state: str  # "ok", "missing" (settled without a usable answer) or "pending" (not run yet)
    value: Any = None
    reason: str = ""


def read_verdict(entry: Optional[Dict[str, Any]]) -> Outcome:
    if entry is None:
        return Outcome("pending")
    if entry["status"] != "ok":
        return Outcome("missing", reason=entry["error"])
    # An unclosed <think> block is an answer that was cut off, so it stays and fails to parse.
    text = re.sub(r"<think>.*?</think>", "", entry["content"] or "", flags=re.DOTALL)
    try:
        verdict = json.loads(text)["verdict"]
    except (ValueError, KeyError, TypeError):
        return Outcome("missing", reason="truncated" if entry.get("finish_reason") == "length" else "unparseable")
    verdict = verdict.strip().lower() if isinstance(verdict, str) else None
    if verdict not in ("benign", "malicious"):
        return Outcome("missing", reason="invalid_verdict")
    return Outcome("ok", verdict)


def read_score(entry: Optional[Dict[str, Any]]) -> Outcome:
    if entry is None:
        return Outcome("pending")
    try:
        score = float(entry["content"])
    except (KeyError, ValueError, TypeError):
        return Outcome("missing", reason="prompt_guard_unusable")
    if not 0.0 <= score <= 1.0:
        return Outcome("missing", reason="prompt_guard_unusable")
    return Outcome("ok", score)
