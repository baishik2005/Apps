import os, sys, tempfile
os.environ["SCAMSHIELD_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
import app as appmod

c = appmod.app.test_client()

CASES = [
    ("URGENT: your SBI account will be blocked in 24 hrs. Share OTP 482913 or click http://sbi-kyc-update.xyz/login", "general", {"Medium", "High"}),
    ("Dear candidate, you are selected for work from home internship. Pay Rs 999 registration fee. Contact hr.jobs2024@gmail.com", "job", {"Medium", "High"}),
    ("Your OTP for HDFC transaction is 123456. Do not share it with anyone. -HDFC Bank", "general", {"Low"}),
    ("Hi, your interview is scheduled tomorrow 11am. Please join via the Teams link in the calendar invite.", "general", {"Low"}),
    ("http://192.168.4.4/paypal-login/verify", "url", {"Medium", "High"}),
]

@pytest.mark.parametrize("text,mode,levels", CASES)
def test_contract(text, mode, levels):
    r = c.post("/api/analyze", json={"text": text, "mode": mode})
    assert r.status_code == 200
    d = r.get_json()
    assert d["risk_level"] in levels, d
    for k in ("id", "scanned_at", "findings", "recommendations", "risk_score", "category", "highlight_spans"):
        assert k in d
    for f in d["findings"]:
        assert {"id", "label", "detail", "points"} <= set(f)
        if f.get("matchedText"):
            assert f["matchedText"] in text
    g = c.get(f"/api/scan/{d['id']}")
    assert g.status_code == 200 and g.get_json()["rawResult"]["findings"] == d["findings"]

def test_history_and_clear():
    h = c.get("/api/history").get_json()
    assert h["count"] >= 1
    rec = h["history"][0]
    for k in ("id", "scanType", "content", "scannedAt", "riskScore", "riskLevel", "rawResult"):
        assert k in rec
    assert c.delete("/api/history").get_json()["deleted"] >= 1
    assert c.get("/api/history").get_json()["count"] == 0

def test_errors_and_cors():
    assert c.post("/api/analyze", json={"text": ""}).status_code == 400
    assert c.post("/api/analyze", json={"text": "x", "mode": "bad"}).status_code == 400
    assert c.post("/api/analyze", json={"text": "no link here", "mode": "url"}).status_code == 400
    assert c.get("/api/scan/99999").status_code == 404
    assert c.options("/api/analyze").status_code in (200, 204)
    assert c.get("/api/health").headers["Access-Control-Allow-Origin"]

def test_any_input_never_crashes():
    for t in ["a", "🙂🙂", "नमस्ते आपका खाता बंद हो जाएगा OTP भेजें", "x" * 9000, "<script>alert(1)</script>", "http://", "www.", "\n\n  hi  \n"]:
        for m in ("general", "job"):
            assert c.post("/api/analyze", json={"text": t, "mode": m}).status_code == 200
