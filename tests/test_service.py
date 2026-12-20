"""End to end: isolated job, virus scanner hand-off, and the web API."""

import base64
import shutil
import time

import pytest
from conftest import EICAR, clean_mail, phishing_mail
from fastapi.testclient import TestClient

from mailsandbox.backends import BackendError, validate_result
from mailsandbox.clamav import Clamd
from mailsandbox.findings import compute_verdict, finding, iter_nodes
from mailsandbox.gateway.app import clean_filename, create_app
from mailsandbox.runner import run_analysis

HEADERS = {"X-Requested-With": "mailsandbox"}


# -- verdict rules ------------------------------------------------------------

def test_verdict_rules():
    f = lambda sev: finding(sev, "x", "x")  # noqa: E731
    assert compute_verdict([])["level"] == "clean"
    assert compute_verdict([f("low"), f("info")])["level"] == "clean"
    assert compute_verdict([f("medium")])["level"] == "notice"
    assert compute_verdict([f("medium"), f("medium")])["level"] == "suspicious"
    assert compute_verdict([f("high")])["level"] == "suspicious"
    assert compute_verdict([f("critical"), f("low")])["level"] == "malicious"
    # An incomplete check can never be reported as plain "clean".
    assert compute_verdict([], incomplete=True)["level"] == "notice"


# -- runner -------------------------------------------------------------------

def test_runner_merges_virus_scan(tmp_path, settings, fake_clamd):
    sample = tmp_path / "mail.eml"
    sample.write_bytes(phishing_mail())
    result = run_analysis(sample, "mail.eml", settings, Clamd(*fake_clamd))
    report = result.report
    assert report["verdict"]["level"] == "malicious"
    assert report["engines"]["clamav"]["available"] and report["engines"]["clamav"]["scanned"] >= 4
    hits = [f for f in report["findings"] if f["code"] == "av.detected"]
    assert [f["file"] for f in hits] == ["eicar.com"]
    by_name = {n["name"]: n for n in iter_nodes(report["root"])}
    assert by_name["info.pdf"]["av"]["result"] == "clean"
    assert "n1-body.html" in result.artifacts
    assert not any(settings.work_dir.iterdir()), "work directory must be cleaned up"


def test_virus_hit_is_reported_on_innermost_file_only(tmp_path, settings, fake_clamd):
    import zipfile

    from conftest import make_zip

    sample = tmp_path / "a.zip"
    sample.write_bytes(make_zip({"eicar.com": EICAR}, zipfile.ZIP_STORED))  # scanner sees it in both
    report = run_analysis(sample, "a.zip", settings, Clamd(*fake_clamd)).report
    assert [f["file"] for f in report["findings"] if f["code"] == "av.detected"] == ["eicar.com"]
    assert report["root"]["av"] == {"result": "found", "signature": "Test.EICAR", "inherited": True}


def test_missing_virus_scanner_is_never_silent(tmp_path, settings):
    sample = tmp_path / "mail.eml"
    sample.write_bytes(clean_mail())
    report = run_analysis(sample, "mail.eml", settings).report
    assert report["engines"]["clamav"]["available"] is False
    assert report["verdict"] == {**report["verdict"], "level": "notice", "incomplete": True}


def test_job_failure_fails_closed(tmp_path, settings, fake_clamd):
    sample = tmp_path / "x.bin"
    sample.write_bytes(EICAR)
    settings.job_timeout = 0  # the job is killed before it can report
    report = run_analysis(sample, "x.bin", settings, Clamd(*fake_clamd)).report
    codes = {f["code"] for f in report["findings"]}
    assert "analysis.failed" in codes
    assert "av.detected" in codes, "the virus scanner must still see the file"
    assert report["verdict"]["level"] == "malicious"


@pytest.mark.skipif(not shutil.which("pdftoppm"), reason="poppler not installed")
def test_documents_are_rendered_to_png(tmp_path, settings):
    from mailsandbox.runner import detect_isolation

    if detect_isolation(settings)[1] == "none":
        pytest.skip("no network isolation available on this machine")
    pdf = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
           b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
           b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n"
           b"xref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000052 00000 n \n"
           b"0000000101 00000 n \ntrailer<</Size 4/Root 1 0 R>>\nstartxref\n164\n%%EOF")
    sample = tmp_path / "a.pdf"
    sample.write_bytes(pdf)
    result = run_analysis(sample, "a.pdf", settings)
    assert result.report["root"]["preview"]["pages"] == ["n1-p1.png"]
    assert result.artifacts["n1-p1.png"].startswith(b"\x89PNG")


# -- answers from the analyzer are untrusted ----------------------------------

def test_validate_result_filters_artifacts():
    report = {"root": {}, "verdict": {"level": "clean"}}
    good_png = base64.b64encode(b"\x89PNG\r\n\x1a\n....").decode()
    payload = {"report": report, "artifacts": {
        "n1-p1.png": good_png,
        "n2-p1.png": base64.b64encode(b"<html>not a png").decode(),
        "../../etc/passwd": good_png,
        "evil.html": good_png,
        "n1-body.html": base64.b64encode(b"<p>x</p>").decode(),
    }}
    assert sorted(validate_result(payload).artifacts) == ["n1-body.html", "n1-p1.png"]
    with pytest.raises(BackendError):
        validate_result({"report": {"root": {}, "verdict": {"level": "totally-fine"}}})
    with pytest.raises(BackendError):
        validate_result(["nope"])


def test_clean_filename():
    assert clean_filename("..%2F..%2Fetc%2Fpasswd") == "passwd"
    assert clean_filename("C:\\Users\\x\\Rechnung.pdf") == "Rechnung.pdf"
    assert clean_filename("a%00b%0d%0a.eml") == "ab.eml"
    assert clean_filename("") == "upload"


# -- web API ------------------------------------------------------------------

@pytest.fixture
def client(settings):
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def lookup(client, ids):
    response = client.post("/api/analyses/lookup", json={"ids": ids}, headers=HEADERS)
    assert response.status_code == 200
    return response.json()


def wait_done(client, analysis_id, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        record = client.get(f"/api/analyses/{analysis_id}").json()
        if record["status"] in ("done", "error"):
            return record
        time.sleep(0.1)
    raise AssertionError("analysis did not finish")


def test_upload_analyse_view_delete(client, settings):
    response = client.post("/api/analyses", content=phishing_mail(), headers={**HEADERS, "X-Filename": "Mahnung.eml"})
    assert response.status_code == 201
    analysis_id = response.json()["id"]
    record = wait_done(client, analysis_id)
    assert record["status"] == "done" and record["filename"] == "Mahnung.eml"
    assert record["report"]["verdict"]["level"] == "malicious"
    assert lookup(client, [analysis_id])[0]["verdict"] == "malicious"
    # The original is gone once the analysis has finished.
    assert not list((settings.data_dir / "quarantine").iterdir())

    body = client.get(f"/api/analyses/{analysis_id}/artifacts/n1-body.html")
    assert body.status_code == 200
    csp = body.headers["content-security-policy"]
    assert csp.startswith("sandbox;") and "default-src 'none'" in csp
    assert body.headers["x-content-type-options"] == "nosniff"
    assert "<script" not in body.text and "evil.example/post" not in body.text

    assert client.delete(f"/api/analyses/{analysis_id}", headers=HEADERS).status_code == 204
    assert client.get(f"/api/analyses/{analysis_id}").status_code == 404
    assert not (settings.data_dir / "artifacts" / analysis_id).exists()


def test_page_has_strict_security_headers(client):
    response = client.get("/")
    assert response.status_code == 200
    csp = response.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe" not in csp


def test_cross_site_requests_are_rejected(client):
    assert client.post("/api/analyses", content=b"x").status_code == 403
    cross = {**HEADERS, "Sec-Fetch-Site": "cross-site"}
    assert client.post("/api/analyses", content=b"x", headers=cross).status_code == 403
    assert client.delete("/api/analyses/" + "0" * 32).status_code == 403


def test_upload_limits(client, settings):
    settings.max_upload_mb = 1
    big = client.post("/api/analyses", content=b"x" * (1024 * 1024 + 1), headers=HEADERS)
    assert big.status_code == 413
    assert client.post("/api/analyses", content=b"", headers=HEADERS).status_code == 400
    assert not list((settings.data_dir / "quarantine").iterdir())


def test_artifact_paths_cannot_escape(client):
    analysis_id = client.post("/api/analyses", content=clean_mail(), headers=HEADERS).json()["id"]
    wait_done(client, analysis_id)
    for name in ("..%2F..%2Fmailsandbox.sqlite3", "n1-body.html%00.png", "report.json", "n1-body.htm"):
        assert client.get(f"/api/analyses/{analysis_id}/artifacts/{name}").status_code == 404
    assert client.get("/api/analyses/..%2Fx").status_code == 404
    assert client.get("/api/analyses/" + "g" * 32).status_code == 404


def test_there_is_no_login_and_no_way_to_list_analyses(client):
    """Anonymous: no credentials are ever asked for, and the only way to an
    analysis is knowing its id."""
    mine = client.post("/api/analyses", content=clean_mail(), headers=HEADERS).json()["id"]
    theirs = client.post("/api/analyses", content=phishing_mail(), headers=HEADERS).json()["id"]
    wait_done(client, mine)
    wait_done(client, theirs)

    for path in ("/", "/api/health", f"/api/analyses/{mine}"):
        response = client.get(path, headers={"Authorization": "Basic Zm9vOmJhcg=="})
        assert response.status_code == 200 and "www-authenticate" not in response.headers
    assert "set-cookie" not in client.get("/").headers

    assert client.get("/api/analyses").status_code in (404, 405), "no listing endpoint"
    assert lookup(client, []) == []
    assert [r["id"] for r in lookup(client, [mine])] == [mine]
    # Guessing or malformed ids yield nothing, and nothing about other analyses.
    assert lookup(client, ["0" * 32, "x", 7, "../" + theirs, mine.upper()]) == []
    assert "report" not in lookup(client, [mine])[0]
    assert client.post("/api/analyses/lookup", json={"ids": ["0" * 32] * 201}, headers=HEADERS).status_code == 400
    assert client.post("/api/analyses/lookup", content=b"nope", headers=HEADERS).status_code == 400
    assert client.post("/api/analyses/lookup", json={"ids": [mine]}).status_code == 403  # CSRF rule still applies


def test_uploads_are_refused_while_the_queue_is_full(settings):
    import threading

    from mailsandbox.runner import AnalysisResult

    release = threading.Event()

    class SlowBackend:
        def analyze(self, path, filename):
            release.wait(10)
            return AnalysisResult({"root": {}, "verdict": {"level": "clean"}}, {})

        def health(self):
            return {}

    settings.max_pending = 3
    with TestClient(create_app(settings, SlowBackend())) as client:
        ids = [client.post("/api/analyses", content=b"x", headers=HEADERS) for _ in range(3)]
        assert [r.status_code for r in ids] == [201, 201, 201]
        assert client.post("/api/analyses", content=b"x", headers=HEADERS).status_code == 429
        release.set()
        for response in ids:
            wait_done(client, response.json()["id"])
        assert client.post("/api/analyses", content=b"x", headers=HEADERS).status_code == 201


def test_logs_do_not_contain_analysis_ids(settings, caplog):
    class FailingBackend:
        def analyze(self, path, filename):
            raise RuntimeError("kaputt")

        def health(self):
            return {}

    with TestClient(create_app(settings, FailingBackend())) as client:
        analysis_id = client.post("/api/analyses", content=b"x", headers=HEADERS).json()["id"]
        assert wait_done(client, analysis_id)["status"] == "error"
    assert caplog.records, "the failure itself is still logged"
    assert analysis_id not in caplog.text


def test_old_analyses_are_purged(client, settings):
    analysis_id = client.post("/api/analyses", content=clean_mail(), headers=HEADERS).json()["id"]
    wait_done(client, analysis_id)
    store = client.app.state.store
    store._execute("UPDATE analyses SET created_at = created_at - ?", (settings.retention_hours * 3600 + 60,))
    assert lookup(client, [analysis_id]) == []
    assert not (settings.data_dir / "artifacts" / analysis_id).exists()
    assert client.get(f"/api/analyses/{analysis_id}").status_code == 404


# -- findings of the independent review ----------------------------------------

def test_unknown_host_header_is_refused(client):
    """DNS rebinding: a foreign host name pointing at us must not get data."""
    for path in ("/", "/api/health", "/api/analyses/" + "0" * 32):
        assert client.get(path, headers={"Host": "attacker.example:8080"}).status_code == 421
    assert client.delete("/api/analyses/" + "0" * 32, headers={**HEADERS, "Host": "attacker.example"}).status_code == 421
    assert client.post("/api/analyses/lookup", json={"ids": []},
                       headers={**HEADERS, "Host": "attacker.example"}).status_code == 421
    assert client.get("/api/health", headers={"Host": "testserver:8080"}).status_code == 200


def test_scanner_errors_make_the_result_incomplete(tmp_path, settings, fake_clamd, monkeypatch):
    monkeypatch.setattr(Clamd, "scan_file", lambda self, path: ("error", "size limit exceeded"))
    sample = tmp_path / "mail.eml"
    sample.write_bytes(clean_mail())
    report = run_analysis(sample, "mail.eml", settings, Clamd(*fake_clamd)).report
    assert report["engines"]["clamav"]["errors"] >= 1
    assert report["verdict"]["incomplete"] is True and report["verdict"]["level"] == "notice"


def test_delete_while_running_leaves_nothing_behind(settings):
    import threading

    from mailsandbox.runner import AnalysisResult

    release = threading.Event()

    class SlowBackend:
        def analyze(self, path, filename):
            release.wait(10)
            return AnalysisResult({"root": {}, "verdict": {"level": "clean"}}, {"n1-body.html": b"<p>x</p>"})

        def health(self):
            return {}

    with TestClient(create_app(settings, SlowBackend())) as client:
        analysis_id = client.post("/api/analyses", content=b"x", headers=HEADERS).json()["id"]
        assert client.delete(f"/api/analyses/{analysis_id}", headers=HEADERS).status_code == 204
        release.set()
        time.sleep(0.5)
        assert not (settings.data_dir / "artifacts" / analysis_id).exists()
        assert lookup(client, [analysis_id]) == []


@pytest.mark.skipif(not shutil.which("pdftoppm"), reason="poppler not installed")
@pytest.mark.parametrize("mode", ["namespace", "container"])
def test_hanging_converter_does_not_outlive_the_job(tmp_path, settings, monkeypatch, mode):
    import os

    from mailsandbox import runner

    if mode == "container":
        # As in Docker: no namespaces of our own, the surrounding container is
        # the isolation. Cleanup then rests on the session kill alone.
        monkeypatch.setattr(runner, "_isolation_cache", ([], "none"))
        settings.network_isolated = True
    elif runner.detect_isolation(settings)[1] != "netns":
        pytest.skip("no namespace isolation available on this machine")
    duration = str(700_000 + time.time_ns() % 100_000)  # unique, so we can find the process
    fakebin = tmp_path / "bin"
    fakebin.mkdir()
    script = fakebin / "pdftoppm"
    script.write_text(f"#!/bin/sh\nexec sleep {duration}\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fakebin}:{os.environ['PATH']}")
    settings.job_timeout = 3
    sample = tmp_path / "a.pdf"
    sample.write_bytes(b"%PDF-1.4\n%%EOF")
    report = run_analysis(sample, "a.pdf", settings).report
    assert "analysis.failed" in {f["code"] for f in report["findings"]}

    def survivors():
        found = []
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    cmdline = open(f"/proc/{entry}/cmdline", "rb").read()
                except OSError:
                    continue
                if duration.encode() in cmdline:
                    found.append(cmdline)
        return found

    deadline = time.time() + 3
    while survivors() and time.time() < deadline:
        time.sleep(0.1)
    assert survivors() == []
