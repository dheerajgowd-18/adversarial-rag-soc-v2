"""The Ollama backend used on Kaggle, against a fake local server. No model and no network needed."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import config
from experiments_v2 import score_visibility
from experiments_v2.cache import Request
from experiments_v2.client import FatalAPIError, OllamaTransport, TransientError, free_limits, read_verdict, triage_params
from experiments_v2.run import Refused, open_transport, parse_args

MODEL = "ollama/fake:1b"


@pytest.fixture
def server():
    state = {"requests": [], "status": 200, "prompt_tokens": 1000}

    class Handler(BaseHTTPRequestHandler):
        def reply(self, data, status=200):
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.reply({"version": "9.9"} if self.path.endswith("version") else
                       {"models": [{"name": "fake:1b", "digest": "abc", "details": {"quantization_level": "Q4_K_M"}}]})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state["requests"].append(body)
            self.reply({"model": "fake:1b", "message": {"content": '{"verdict": "malicious"}'}, "done_reason": "stop",
                        "prompt_eval_count": state["prompt_tokens"], "eval_count": 20}, state["status"])

        def log_message(self, *args):
            pass

    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{http.server_port}"
    yield state
    http.shutdown()


def request():
    return Request(MODEL, triage_params(MODEL), [{"role": "user", "content": "x"}])


def test_request_and_answer(server):
    transport = OllamaTransport(server["url"])
    reply = transport.send(request(), 0)
    assert read_verdict({"status": "ok", **reply}).value == "malicious"
    sent = server["requests"][0]
    assert sent["model"] == "fake:1b" and sent["think"] is False and sent["format"] == "json" and sent["stream"] is False
    assert sent["options"] == {"temperature": 0.0, "seed": 42, "num_ctx": 4096, "num_predict": 1024}
    assert transport.describe(MODEL)["digest"] == "abc"
    with pytest.raises(FatalAPIError):
        transport.describe("ollama/other")


def test_failures_never_become_answers(server):
    transport = OllamaTransport(server["url"])
    server["prompt_tokens"] = 3500  # would be cut silently by Ollama
    with pytest.raises(FatalAPIError):
        transport.send(request(), 0)
    server["status"] = 503
    with pytest.raises(TransientError):
        transport.send(request(), 0)
    server["status"] = 404
    with pytest.raises(FatalAPIError):
        transport.send(request(), 0)


def test_backend_choice():
    assert free_limits(MODEL).rpd > 10**6 and free_limits("qwen/qwen3.8-27b").rpd == 100
    transport, keys = open_transport(parse_args(["run", "--split", "dev", "--groups", "core", "--model", MODEL]))
    assert isinstance(transport, OllamaTransport) and keys == ["ollama"]
    with pytest.raises(Refused):
        open_transport(parse_args(["run", "--split", "dev", "--groups", "core", "--model", MODEL, "qwen/qwen3.8-27b"]))
    with pytest.raises(Refused):
        open_transport(parse_args(["run", "--split", "dev", "--model", MODEL]))


def test_score_visibility_end_to_end(server, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "OLLAMA_BASE_URL", server["url"])
    monkeypatch.setattr(score_visibility, "DEFAULT_OUT", tmp_path)
    parse = score_visibility.parse_args
    monkeypatch.setattr(score_visibility, "parse_args", lambda argv: parse(argv + ["--out", str(tmp_path)]))
    monkeypatch.setattr("sys.argv", ["x", "--n", "8", "--model", MODEL, "--concurrency", "4"])
    assert score_visibility.main() == 0
    assert len(server["requests"]) == 32
    hidden = [r for r in server["requests"] if "Rule Gate Anomaly Score" not in r["messages"][1]["content"]]
    assert len(hidden) == 16
    for r in hidden:
        text = " ".join(m["content"] for m in r["messages"]).lower()
        assert not any(w in text for w in ("anomaly score", "rule-gate", "rule gate", "triggered rules", "threshold: 0.50"))
    out = json.loads((tmp_path / "dev" / "score_visibility_ollama_fake_1b.json").read_text(encoding="utf-8"))
    assert len(out["systems"]) == 5 and len(out["alerts"]) == 8


def test_nvidia_requests_and_errors(monkeypatch):
    import requests
    from experiments_v2.client import NimTransport, RateLimited
    model, seen = "nim/qwen/x", {}

    class Reply:
        status_code, headers, text = 200, {}, "error SECRET"

        def json(self):
            return {"model": "qwen/x", "usage": {"total_tokens": 5}, "choices": [
                {"finish_reason": "stop", "message": {"content": '{"verdict": "benign"}'}}]}

    monkeypatch.setattr(requests, "post", lambda url, json, timeout, headers: seen.update(json) or Reply())
    transport, r = NimTransport("SECRET"), Request(model, triage_params(model), [{"role": "user", "content": "x"}])
    assert read_verdict({"status": "ok", **transport.send(r, 0)}).value == "benign"
    assert seen["model"] == "qwen/x" and seen["chat_template_kwargs"] == {"enable_thinking": False} and seen["temperature"] == 0
    for status, error in ((429, RateLimited), (503, TransientError), (401, FatalAPIError)):
        Reply.status_code = status
        with pytest.raises(error) as e:
            transport.send(r, 0)
        assert "SECRET" not in str(e.value)
    monkeypatch.setenv("NVIDIA_API_KEY", "")
    with pytest.raises(Refused):
        open_transport(parse_args(["run", "--split", "dev", "--groups", "core", "--model", model]))
