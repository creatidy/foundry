"""Explicit Linux-only rehearsal with installed component pins and a fake Codex backend."""

import argparse
import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import sqlite3
import subprocess
import sys
import tempfile
from unittest.mock import patch

from mi_publication_fixture import EXPECTED_SHA256, publish_fixture
from worker_mi_acceptance import _assert_retained, run_in_container

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import issue_work
import router_kilo


def rehearsal(root, backend):
    from scarcity_router.control_api import SESSION_COOKIE_NAME, _derive_csrf, format_utc, hash_token
    from scarcity_router.server_store import ServerStore

    state = root / "router"
    state.mkdir(mode=0o700)
    now = datetime.now(timezone.utc)
    session = secrets.token_hex(32)
    csrf = _derive_csrf(session)
    store = ServerStore.open(state)
    # Fixture-only synthetic verifiers; no administrator bootstrap claim is used.
    store.set_admin_identity(password_salt_hex="12" * 32, password_hash_hex="34" * 32,
                             pbkdf2_iterations=600_000, at=format_utc(now))
    store.create_session(session_hash=hash_token(session), csrf_hash=hash_token(csrf),
                         created_at=format_utc(now), expires_at=format_utc(now + timedelta(minutes=5)))
    store.close()
    mi = root / "mi"
    mi.mkdir(mode=0o700)
    publication = mi / f"{EXPECTED_SHA256}.json"
    trust = publish_fixture(mi, publication_path=str(publication))
    (mi / "trust.json").write_text(json.dumps(trust))
    env = {"HOME": str(root), "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}
    args = [sys.executable, "-I", "-m", "scarcity_router.control_server", "--host", "127.0.0.1", "--port", "0",
            "--worker-listen-host", "127.0.0.1", "--worker-listen-port", "0", "--data-dir", str(state),
            "--mi-config", str(mi / "trust.json")]
    with subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0) as proc:
        try:
            http_port = worker_port = None
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                for _ in range(10):
                    if not selector.select(10):
                        break
                    line = proc.stdout.readline().decode()
                    if not line or line.startswith("server:"):
                        raise RuntimeError(f"Synthetic Router refused startup: {line.strip()}")
                    if match := re.search(r"component listening on http://127\.0\.0\.1:(\d+)", line):
                        http_port = int(match[1])
                    if match := re.search(r"listener on srw://127\.0\.0\.1:(\d+)", line):
                        worker_port = int(match[1])
                    if http_port and worker_port:
                        break
            if not http_port or not worker_port:
                raise TimeoutError("synthetic Router listeners not confirmed")
            origin = f"http://127.0.0.1:{http_port}"
            cookie = f"{SESSION_COOKIE_NAME}={session}"
            scratch = root / "workers"
            db_path = state / "server-state.sqlite3"

            def execute_product(ready, *_):
                assert ready()
                connection = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
                try:
                    connection.request("POST", "/control/clients", b'{"label":"issue workflow fixture"}', {
                        "Cookie": cookie, "X-Scarcity-CSRF": csrf, "Content-Type": "application/json"})
                    response = connection.getresponse()
                    assert response.status == 200
                    client = json.loads(response.read())
                finally:
                    connection.close()
                issue = {"url": "https://forgejo.creatidy.com/demo/fixture/issues/7",
                         "title": "Synthetic bug", "body": "Synthetic issue body", "body_truncated": False}
                argv = ["--issue", issue["url"], "--router", origin, "--work-dir", str(root / "kernel"), "--execute"]
                out, refusal = io.StringIO(), io.StringIO()
                with patch.object(issue_work, "load_issue", return_value=issue), patch.dict(
                        os.environ, {"FOUNDRY_SR_INFERENCE_KEY": client["api_key"]}, clear=True):
                    with patch.dict(os.environ, {"FOUNDRY_ROUTER_ORIGIN": origin}), contextlib.redirect_stdout(io.StringIO()) as advice:
                        assert router_kilo.main(["--advice"]) == 0
                    assert "SR selection (no inference): openai/gpt-6-sol" in advice.getvalue()
                    assert "Verified MI projection:" in advice.getvalue()
                    assert "gpt-6-sol" in router_kilo.catalog(origin, client["api_key"])
                    with contextlib.redirect_stdout(out):
                        assert issue_work.main(argv) == 0
                    with contextlib.redirect_stderr(refusal):
                        assert issue_work.main(argv + ["--minimum-context", "4097"]) == 1
                assert "SR selected no target" in refusal.getvalue()
                report = json.loads(out.getvalue())
                assert report["kernel_status"] == "finished" and report["summary"] == "Hello"
                with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
                    audit = [json.loads(row[0]) for row in db.execute("SELECT payload FROM audit_records")]
                completed = [row for row in audit if row.get("result_status") == "completed"]
                assert len(completed) == 1
                actual = completed[0]
                assert actual["request_id"] == report["sr_request_id"] and actual["decision_id"] == report["decision_id"]
                assert actual["executed_target"] == actual["selected_target"]
                assert actual["executed_target"]["resource_id"] == report["resource"]
                retained = ServerStore.open(state, migrate=False)
                try:
                    receipt_id = retained.get_mi_receipt_for_request(actual["client_id"], actual["request_id"])
                    decision, context = _assert_retained(json.loads(retained.get_mi_receipt(receipt_id)),
                                                        retained.get_retained_mi_cut, receipt_id=receipt_id)
                    assert decision["approved"] is True and context["operation"] == "admit"
                    match = [entry for entry in context["evaluated_catalog"]["entries"]
                             if entry["identity"] == decision["target"]["model"]]
                    assert len(match) == 1 and match[0]["hard_properties"]["input_context_tokens"] == 4096
                finally:
                    retained.close()
                traces = [(path.parent.name, json.loads(line)) for path in scratch.glob("*/trace.jsonl")
                          for line in path.read_text().splitlines()]
                turns = [(source, event["params"]) for source, event in traces
                         if event.get("event") == "request" and event.get("method") == "turn/start"]
                assert len(turns) == 1 and report["resource"].startswith(turns[0][0] + ":")
                assert turns[0][1]["model"] == "gpt-6-sol" and turns[0][1]["effort"] == "high"
                print("Kernel report reopened; exact SR execution and same-request MI admission verified; 4097-token control did not dispatch.")

            run_in_container({"isolated": True, "admin_cookie": cookie, "admin_csrf": csrf,
                              "http_port": http_port, "worker_port": worker_port, "transport": "local-http",
                              "ca_file": None, "store_file": str(db_path), "scratch": str(scratch),
                              "backend_file": str(backend)}, execute_product)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", type=Path, required=True)
    args = parser.parse_args()
    backend = args.backend.resolve(strict=True)
    if hashlib.sha256(backend.read_bytes()).hexdigest() != "bdf43e964675a9f119137aa4876c7280559218b18ba437262288ff132c85af14":
        parser.error("The fake app server must match the pinned Router's test fixture")
    with tempfile.TemporaryDirectory(prefix="foundry-rehearsal-") as temp:
        rehearsal(Path(temp), backend)
