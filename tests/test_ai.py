"""AI mode: OpenAI-compatible call, grounding, redaction and offline fallback (against a fake local model server)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from netsteg import ai as AI
from netsteg.assistant import Assistant
from netsteg.scan_server import ScanSession
from test_forensics import zip_after_iend

SEEN = []


class FakeModel(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        SEEN.append({"body": body, "auth": self.headers.get("Authorization")})
        if body["model"] == "broken":
            self.send_response(500); self.end_headers(); self.wfile.write(b"boom"); return
        user = body["messages"][-1]["content"]
        reply = "## Answer\n* The file " + ("FILE_1" if "FILE_1" in user else "quarterly_chart.png") + " hides a ZIP. [x](http://evil)"
        out = json.dumps({"choices": [{"message": {"role": "assistant", "content": reply}}]}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(out)


@pytest.fixture()
def fake():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    SEEN.clear()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/v1"
    httpd.shutdown()
    httpd.server_close()


def session(tmp_path):
    s = ScanSession(tmp_path / "s")
    s.scan("quarterly_chart.png", zip_after_iend())
    return s


def test_ai_answer_is_grounded_and_cleaned(tmp_path, fake):
    s = session(tmp_path)
    c = AI.AIClient(fake, "gpt-oss", key="k123")
    r = Assistant(s).ask("what is hidden in quarterly_chart?", ai=c, history=[{"role": "user", "content": "hi"}])
    assert r["mode"] == "ai" and r["model"] == "gpt-oss"
    assert r["answer"].startswith("Answer\n- The file quarterly_chart.png") and "http://evil" not in r["answer"]
    assert r["links"] and r["links"][0]["href"].startswith("/file/")         # links from the tool, not the model
    sent = SEEN[0]
    assert sent["auth"] == "Bearer k123"
    msgs = sent["body"]["messages"]
    assert msgs[0]["role"] == "system" and "ONLY from the EVIDENCE" in msgs[0]["content"]
    assert msgs[1] == {"role": "user", "content": "hi"}
    assert "secret_plan.txt" in msgs[-1]["content"] and "EVIDENCE" in msgs[-1]["content"]


def test_redaction_masks_names_and_ips_then_restores(tmp_path, fake):
    s = session(tmp_path)
    c = AI.AIClient(fake, "gpt-oss", redact=True)
    r = Assistant(s).ask("what is hidden in quarterly_chart? also 10.0.0.5", ai=c)
    sent = SEEN[0]["body"]["messages"][-1]["content"]
    assert "quarterly_chart" not in sent and "10.0.0.5" not in sent and "FILE_1" in sent and "HOST_1" in sent
    assert "quarterly_chart.png hides a ZIP" in r["answer"]


def test_falls_back_offline_on_error(tmp_path, fake):
    s = session(tmp_path)
    r = Assistant(s).ask("what is hidden in quarterly_chart?", ai=AI.AIClient(fake, "broken"))
    assert r["mode"] == "offline" and "secret_plan.txt" in r["answer"] and "AI unavailable" in r["note"]


def test_settings_need_a_key_for_online_providers(monkeypatch):
    for v in ("NETSTEG_AI", "NETSTEG_AI_URL", "NETSTEG_AI_KEY", "GROQ_API_KEY"):
        monkeypatch.delenv(v, raising=False)
    assert AI.AIClient.from_settings() is None
    with pytest.raises(ValueError, match="GROQ_API_KEY"):
        AI.AIClient.from_settings("groq")
    monkeypatch.setenv("GROQ_API_KEY", "x")
    c = AI.AIClient.from_settings("groq")
    assert c.host == "api.groq.com" and not c.local and c.model == "openai/gpt-oss-120b"
    o = AI.AIClient.from_settings("ollama")
    assert o.local and o.key is None or o.local


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.org/x", "localhost:11434"])
def test_ai_url_must_be_http(url):
    # urllib opens file:// and ftp:// too; an AI endpoint is only ever http(s).
    with pytest.raises(ValueError, match="http"):
        AI.AIClient(url, "m")
