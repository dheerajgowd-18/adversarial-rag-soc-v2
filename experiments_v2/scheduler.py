"""Runs ordered request queues within the rate limits, with one or more requests at a time per key.

There is one limiter per (key, model), because every model has its own quota. Workers for one model
share one ordered queue, so the finished work is always close to a prefix of the work order. More
keys are not assumed to mean more quota: keys of one organisation share it, and only the response
headers and 429 answers tell what is left.
"""

import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

from experiments_v2.cache import Request, ResponseCache, append_jsonl, read_jsonl
from experiments_v2.client import (
    Limits, ModelOutputError, RateLimited, TransientError, expected_completion, free_limits, parse_duration,
)
from experiments_v2.progress import write_plan

DAY = 86400.0
LONG_WAIT = 120.0  # a longer retry-after can only come from a daily limit
DEFAULT_WAIT = 15.0  # after a 429 without any retry time
MAX_TRIES = 3  # per request, for connection and server errors
MAX_FAILURES_IN_A_ROW = 6


def prompt_tokens(request: Request) -> int:
    return int(sum(len(m["content"]) for m in request.messages) / 3.8)


class SlotLimiter:
    """Limits of one key for one model. All methods take the current time, so it can be tested alone.

    Per minute: a local rolling window and the server's remaining-tokens header, whichever asks for
    the longer wait. Requests per day: the header when there is one, otherwise the count of the last
    24 hours. Tokens per day: only known from a 429.
    """

    def __init__(self, limits: Limits, minute: float = 60.0):
        self.limits, self.minute = limits, minute
        self.window: List[List[float]] = []  # [time, tokens]
        self.open: List[List[float]] = []  # tickets of requests in flight
        self.blocked_until = 0.0
        self.exhausted_until = 0.0
        self.remaining_day = limits.rpd
        self.server_tokens: Optional[Tuple[float, float]] = None  # (time, remaining this minute)

    def restore(self, records: List[Dict[str, Any]], now: float) -> None:
        """Continues from the usage log. After a refill interval one probe is always allowed, because
        its headers are better information than this estimate."""
        records = [r for r in records if now - r["t"] < DAY]
        if not records:
            return
        with_header = [i for i, r in enumerate(records) if r.get("remaining") is not None]
        if with_header:
            last = records[with_header[-1]]
            self.limits = self.limits._replace(rpd=last.get("rpd") or self.limits.rpd)
            sent_since = sum(r["event"] == "sent" for r in records[with_header[-1] + 1:])
            left = last["remaining"] - sent_since + int((now - last["t"]) * self.limits.rpd / DAY)
        else:
            left = self.limits.rpd - sum(r["event"] == "sent" for r in records)
        self.remaining_day = min(self.limits.rpd, max(left, 0))
        self.exhausted_until = max((r.get("exhausted_until") or 0 for r in records), default=0)
        if self.remaining_day == 0 and self.exhausted_until <= now:
            if now - records[-1]["t"] >= self._refill():
                self.remaining_day = 1
            else:
                self.exhausted_until = records[-1]["t"] + self._refill()

    def _refill(self) -> float:
        return DAY / self.limits.rpd

    def day_is_over(self, now: float) -> bool:
        return self.exhausted_until > now or (self.remaining_day <= 0 and not self.open)

    def wait(self, now: float, tokens: int) -> float:
        """Seconds until a request of this size may be sent."""
        self.window = [w for w in self.window if now - w[0] < self.minute]
        wait = max(0.0, self.blocked_until - now)
        if self.remaining_day <= 0:  # the last requests of the day are in flight; their headers decide
            wait = max(wait, 1.0)
        count, used = len(self.window), sum(w[1] for w in self.window)
        for sent, n in self.window:
            if count < self.limits.rpm and used + tokens <= self.limits.tpm:
                break
            wait = max(wait, sent + self.minute - now)
            count, used = count - 1, used - n
        if self.server_tokens:
            seen, remaining = self.server_tokens
            per_second = self.limits.tpm / self.minute
            available = min(self.limits.tpm, remaining + (now - seen) * per_second)
            wait = max(wait, (min(tokens, self.limits.tpm) - available) / per_second)
        return wait

    def reserve(self, now: float, tokens: int) -> List[float]:
        ticket = [now, tokens]
        self.window.append(ticket)
        self.open.append(ticket)
        self.remaining_day -= 1
        if self.server_tokens:
            self.server_tokens = (self.server_tokens[0], self.server_tokens[1] - tokens)
        return ticket

    @staticmethod
    def _drop(tickets: List[List[float]], ticket: List[float]) -> List[List[float]]:
        return [t for t in tickets if t is not ticket]

    def settle(self, now: float, ticket: List[float], used: Optional[int], headers: Dict[str, str]) -> Optional[int]:
        """Corrects the estimates from real usage and headers. Returns the day's remaining requests if known."""
        self.open = self._drop(self.open, ticket)
        if used:
            ticket[1] = used

        def number(name: str) -> Optional[int]:
            value = str(headers.get(name, ""))
            return int(value) if value.isdigit() else None

        rpd, tpm = number("x-ratelimit-limit-requests"), number("x-ratelimit-limit-tokens")
        self.limits = self.limits._replace(rpd=rpd or self.limits.rpd, tpm=tpm or self.limits.tpm)
        tokens_left, requests_left = number("x-ratelimit-remaining-tokens"), number("x-ratelimit-remaining-requests")
        # The server may or may not have counted requests still in flight; assume it has not.
        if tokens_left is not None:
            self.server_tokens = (now, tokens_left - sum(t[1] for t in self.open))
        if requests_left is not None:
            self.remaining_day = requests_left - len(self.open)
        if self.remaining_day <= 0 and not self.open:
            reset = parse_duration(headers.get("x-ratelimit-reset-requests"))
            self.exhausted_until = now + min(reset or DAY, self._refill())
        return requests_left

    def rate_limited(self, now: float, ticket: List[float], error: RateLimited) -> None:
        """The request was refused. Short waits are served here, long ones end this slot's day."""
        self.open = self._drop(self.open, ticket)
        self.window = self._drop(self.window, ticket)
        self.remaining_day += 1
        wait = error.retry_after
        if (wait is None and error.daily) or (wait or 0) > LONG_WAIT:
            self.exhausted_until = now + (wait or self._refill())
        else:
            self.blocked_until = max(self.blocked_until, now + (DEFAULT_WAIT if wait is None else wait) + 0.25)


class RunResult(NamedTuple):
    status: str  # done, quota, max_calls, fatal or interrupted
    calls: Dict[str, int]
    resume_at: Dict[str, float]  # model -> time the first key can send again
    failures: List[Dict[str, str]]  # not settled; tried again by the next run
    detail: str = ""


class Scheduler:
    def __init__(self, cache: ResponseCache, transport, key_ids: List[str], usage_log: Path,
                 max_calls: Optional[int] = None, concurrency: int = 1,
                 limits: Callable[[str], Limits] = free_limits, minute: float = 60.0,
                 log: Callable[[str], None] = lambda s: None):
        self.cache, self.transport, self.key_ids = cache, transport, key_ids
        self.usage_log, self.max_calls, self.concurrency, self.log = usage_log, max_calls, concurrency, log
        self._limits, self._minute = limits, minute
        self._history = read_jsonl(usage_log)
        self._slots: Dict[Tuple[int, str], SlotLimiter] = {}
        self._completion: Dict[str, float] = {}  # running mean of completion tokens per model
        self._cond = threading.Condition()  # guards everything below, the cache and the usage log
        self._queues: Dict[str, deque] = {}
        self._in_flight: Dict[str, str] = {}  # request key -> model
        self._tries: Dict[str, int] = {}
        self._stop: Optional[Tuple[str, str]] = None
        self._bad_streak = 0
        self.calls: Dict[str, int] = {}
        self.failures: Dict[str, str] = {}

    def slot(self, key_index: int, model: str) -> SlotLimiter:
        if (key_index, model) not in self._slots:
            limiter = SlotLimiter(self._limits(model), self._minute)
            limiter.restore([r for r in self._history if r["key"] == self.key_ids[key_index] and r["model"] == model],
                            time.time())
            self._slots[key_index, model] = limiter
        return self._slots[key_index, model]

    def estimate(self, request: Request) -> int:
        completion = self._completion.get(request.model, expected_completion(request))
        return prompt_tokens(request) + int(1.2 * completion)

    def run(self, queues: Dict[str, List[Request]]) -> RunResult:
        """Sends every request that is not cached. Each queue holds the requests of one model, in order."""
        self._stop, self._tries, self.failures, self._queues = None, {}, {}, {}
        write_plan(self.usage_log.parent, queues)
        for model, requests in queues.items():
            unique = {r.key: r for r in requests if self.cache.get(r.key) is None}
            if unique:
                self._queues[model] = deque(unique.items())
                for k in range(len(self.key_ids)):
                    self.slot(k, model)
        workers = [threading.Thread(target=self._guarded_worker, args=(k, m), daemon=True)
                   for m in self._queues for k in range(len(self.key_ids)) for _ in range(self.concurrency)]
        for w in workers:
            w.start()
        try:
            for w in workers:
                while w.is_alive():
                    w.join(0.2)
        except KeyboardInterrupt:
            self._halt("interrupted", "stopped by the user; answers in flight were saved")
            for w in workers:
                w.join(100)

        resume_at = {}
        for model, queue in self._queues.items():
            if queue and not self._stop:
                resume_at[model] = min(self.slot(k, model).exhausted_until for k in range(len(self.key_ids)))
        status, detail = self._stop or ("quota" if resume_at else "done", "")
        return RunResult(status, dict(self.calls), resume_at,
                         [{"key": k, "error": e} for k, e in self.failures.items()], detail)

    def _halt(self, status: str, detail: str) -> None:
        with self._cond:
            self._stop = self._stop or (status, detail)
            self._cond.notify_all()

    def _guarded_worker(self, key_index: int, model: str) -> None:
        try:
            self._worker(key_index, model)
        except Exception as e:  # a bug or a full disk must stop the run, not lose a worker silently
            self._halt("fatal", f"{type(e).__name__}: {e}")

    def _take(self, key_index: int, model: str) -> Optional[Tuple[str, Request, List[float]]]:
        """Waits until this slot may send, then takes the next request. None ends the worker."""
        queue, limiter = self._queues[model], self.slot(key_index, model)
        while not self._stop:
            if not queue:
                if model not in self._in_flight.values():
                    return None
                self._cond.wait(1.0)  # a request in flight may come back to the queue
                continue
            now = time.time()
            if limiter.day_is_over(now):
                return None
            key, request = queue[0]
            tokens = self.estimate(request)
            wait = limiter.wait(now, tokens)
            if wait > 0:
                self._cond.wait(wait)
                continue
            if self.max_calls is not None and sum(self.calls.values()) >= self.max_calls:
                self._stop = ("max_calls", f"--max-calls {self.max_calls} reached")
                break
            queue.popleft()
            self._in_flight[key] = model
            self.calls[model] = self.calls.get(model, 0) + 1
            return key, request, limiter.reserve(now, tokens)
        return None

    def _worker(self, key_index: int, model: str) -> None:
        while True:
            with self._cond:
                job = self._take(key_index, model)
                if job is None:
                    self._cond.notify_all()
                    return
            key, request, ticket = job
            stamp = {"time": datetime.now(timezone.utc).isoformat(), "key_index": key_index + 1}
            reply, error = None, None
            try:
                reply = self.transport.send(request, key_index)
            except Exception as e:
                error = e
            with self._cond:
                try:
                    self._finish(key_index, key, request, ticket, stamp, reply, error)
                finally:
                    self._in_flight.pop(key, None)
                    self._cond.notify_all()
            if isinstance(error, TransientError):
                time.sleep(min(2.0 ** self._tries.get(key, 1), 8.0) * self._minute / 60)

    def _finish(self, key_index, key, request, ticket, stamp, reply, error) -> None:
        now, model = time.time(), request.model
        limiter, queue = self.slot(key_index, model), self._queues[model]
        used, headers, event, remaining = None, {}, "sent", None
        requeue = True
        if reply is not None or isinstance(error, ModelOutputError):
            requeue, self._bad_streak = False, 0
            if reply is not None:
                reply = dict(reply)
                headers = reply.pop("headers", None) or {}
                usage = reply.get("usage") or {}
                used = usage.get("total_tokens")
                if usage.get("completion_tokens"):
                    mean = self._completion.get(model, usage["completion_tokens"])
                    self._completion[model] = 0.9 * mean + 0.1 * usage["completion_tokens"]
                self.cache.put(request, {"status": "ok", **reply, **stamp})
            else:
                headers = error.headers
                self.cache.put(request, {"status": "error", "error": error.reason, "content": error.raw, **stamp})
        elif isinstance(error, RateLimited):
            event = "refused"
            limiter.rate_limited(now, ticket, error)
            if limiter.exhausted_until > now:
                self.log(f"  key {key_index + 1}: daily quota used up for {model}")
        elif isinstance(error, TransientError):
            self._tries[key] = self._tries.get(key, 0) + 1
            self._bad_streak += 1
            if self._bad_streak >= MAX_FAILURES_IN_A_ROW:
                self._stop = self._stop or ("fatal", f"{self._bad_streak} failures in a row, last: {error}")
            elif self._tries[key] >= MAX_TRIES:
                self.failures[key] = str(error)
                requeue = False
        else:
            self._stop = self._stop or ("fatal", f"{type(error).__name__}: {error}")
        if requeue:
            queue.appendleft((key, request))
        elif len(queue) % 25 == 0:
            self.log(f"  {model}: {len(queue)} waiting, {sum(self.calls.values())} calls sent")
        if event == "sent":
            remaining = limiter.settle(now, ticket, used, headers)
        append_jsonl(self.usage_log, {
            "t": now, "key": self.key_ids[key_index], "model": model, "event": event, "tokens": used,
            "remaining": remaining, "rpd": limiter.limits.rpd,
            "exhausted_until": limiter.exhausted_until if limiter.exhausted_until > now else None})
