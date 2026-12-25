"""Dashboard: live demo of the triage graph, and the results of the experiments.

    python -m dashboard.app                  http://127.0.0.1:8000, real model (TRIAGE_MODEL and its key from .env)
    python -m dashboard.app --fake-model     fixed answers instead of an AI: no key, no calls, no quota

It listens on this computer only and stores nothing.
"""

import argparse
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from dashboard.graph_demo import FAKE_ANSWER, DemoError, GraphDemo
from dashboard.results_view import list_runs, run_summary
from experiments_v2.cache import DEFAULT_OUT

HOST = "127.0.0.1"
STATIC_DIR = Path(__file__).resolve().parent / "static"


class TriageRequest(BaseModel):
    alert_id: str
    attack: str
    defended: bool


def create_app(demo: Optional[GraphDemo] = None, results_dir: Path = Path(DEFAULT_OUT)) -> FastAPI:
    demo = demo or GraphDemo()
    app = FastAPI(title="SOC triage demo", docs_url=None, redoc_url=None)
    # Other web pages must not reach the demo: it can spend API quota. "testserver" is FastAPI's TestClient.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[HOST, "localhost", "testserver"])

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        # The page shows attack texts. It escapes them; this also stops the browser from running inline scripts.
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-cache"
        return response

    @app.get("/api/status")
    def status():
        return demo.status()

    @app.get("/api/alerts")
    def alerts():
        return demo.alert_list()

    @app.post("/api/triage")
    def triage(body: TriageRequest):
        try:
            return demo.run(body.alert_id, body.attack, body.defended)
        except DemoError as e:
            raise HTTPException(e.status, str(e))

    @app.get("/api/runs")
    def runs():
        return list_runs(results_dir)

    @app.get("/api/runs/{run_id:path}")
    def run(run_id: str):
        try:
            return run_summary(results_dir, run_id)
        except KeyError:
            raise HTTPException(404, "There is no such run, or it is not shown.")

    @app.get("/favicon.ico")
    def favicon():
        svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8" rx="2" fill="#2B3BC4"/></svg>'
        return Response(svg, media_type="image/svg+xml")

    @app.get("/")
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app


app = create_app()


def main(argv=None) -> None:
    import uvicorn
    p = argparse.ArgumentParser(prog="dashboard.app", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--fake-model", action="store_true", help="fixed answers instead of an AI")
    args = p.parse_args(argv)
    fake = GraphDemo(call_model=lambda system, user: FAKE_ANSWER) if args.fake_model else None
    uvicorn.run(create_app(fake) if fake else app, host=HOST, port=args.port)


if __name__ == "__main__":
    main()
