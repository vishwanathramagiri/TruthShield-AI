"""Automated API tests for TruthShield AI backend."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402


def test_health_endpoint() -> None:
    with TestClient(app) as client:
        res = client.get("/api/health")
        assert res.status_code == 200
        data = res.json()
        assert data["model_loaded"] is True
        assert data["status"] == "ok"


def test_predict_phishing_email_and_history() -> None:
    with TestClient(app) as client:
        payload = {
            "text": (
                "Subject: URGENT: Your account will be suspended in 24 hours. "
                "Verify your login credentials immediately at http://paypa1-secure-login.tk/verify"
            ),
            "content_type": "auto",
            "save_to_history": True,
        }
        res = client.post("/api/predict", json=payload)
        assert res.status_code == 200
        data = res.json()
        assert data["content_type"] == "email"
        assert data["risk_level"] == "high"
        assert data["predicted_label"] == 1
        assert len(data["url_checks"]) == 1
        assert data["url_checks"][0]["risk_level"] == "high"
        assert len(data["token_contributions"]) > 0
        assert data["id"] is not None

        scan_id = data["id"]

        # Feedback update
        fb = client.patch(f"/api/history/{scan_id}/feedback", json={"feedback": "accurate"})
        assert fb.status_code == 200
        assert fb.json()["user_feedback"] == "accurate"

        # Verify in history list
        hist = client.get("/api/history?limit=5")
        assert hist.status_code == 200
        assert any(item["id"] == scan_id for item in hist.json()["items"])

        # Cleanup test record
        deleted = client.delete(f"/api/history/{scan_id}")
        assert deleted.status_code == 204


def test_predict_safe_news() -> None:
    with TestClient(app) as client:
        payload = {
            "text": (
                "The national meteorological agency published a quarterly report detailing "
                "coastal rainfall projections for the upcoming monsoon. Officials stated "
                "the full dataset is available on the agency portal for public review."
            ),
            "content_type": "news",
            "save_to_history": False,
        }
        res = client.post("/api/agent/analyze", json=payload)
        assert res.status_code == 200
        data = res.json()
        assert data["risk_level"] == "low"
        assert data["predicted_label"] == 0
        assert data["id"] is None


def test_predict_suspicious_url() -> None:
    with TestClient(app) as client:
        res = client.post(
            "/api/predict",
            json={"text": "http://192.168.45.12/account/suspended/update-password", "save_to_history": False},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["content_type"] == "url"
        assert data["risk_level"] == "high"
        assert any(s["code"] == "url_raw_ip" for s in data["signals"])


def test_model_report_endpoints() -> None:
    with TestClient(app) as client:
        assert client.get("/api/model/metrics").status_code == 200
        assert client.get("/api/model/eda").status_code == 200
        assert client.get("/api/model/errors").status_code == 200


def test_empty_input_rejected() -> None:
    with TestClient(app) as client:
        res = client.post("/api/predict", json={"text": "   "})
        assert res.status_code == 422


def test_url_check_fake_impersonation_and_trusted() -> None:
    with TestClient(app) as client:
        fake_res = client.post(
            "/api/url/check",
            json={
                "url": "http://paypa1-secure-login.tk/verify/update-password",
                "live_check": False,
                "save_to_history": False,
            },
        )
        assert fake_res.status_code == 200
        fake_data = fake_res.json()
        assert fake_data["authenticity_verdict"] == "fake"
        assert fake_data["harmfulness_verdict"] == "harmful"
        assert fake_data["is_harmful"] is True
        assert "FAKE / HARMFUL" in fake_data["intimation_message"]
        assert fake_data["url_checks"][0]["impersonated_brand"] == "Paypal"

        safe_res = client.post(
            "/api/url/check",
            json={
                "url": "https://www.reuters.com/world/",
                "live_check": False,
                "save_to_history": False,
            },
        )
        assert safe_res.status_code == 200
        safe_data = safe_res.json()
        assert safe_data["authenticity_verdict"] == "real"
        assert safe_data["harmfulness_verdict"] == "safe"
        assert safe_data["is_harmful"] is False
        assert safe_data["url_checks"][0]["is_trusted_domain"] is True


def test_screenshot_analyze_endpoint() -> None:
    import io
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (900, 260), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("arial.ttf", 28)
    except OSError:
        font = ImageFont.load_default()

    draw.text((24, 30), "URGENT: Your account will be suspended in 24 hours!", fill=(0, 0, 0), font=font)
    draw.text((24, 90), "Verify your password and SSN immediately at:", fill=(0, 0, 0), font=font)
    draw.text((24, 150), "http://paypa1-secure-login.tk/verify", fill=(0, 0, 200), font=font)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)

    with TestClient(app) as client:
        res = client.post(
            "/api/screenshot/analyze",
            files={"file": ("phish_test.png", buf.getvalue(), "image/png")},
            data={"content_type": "auto", "live_url_check": "false", "save_to_history": "false"},
        )
        assert res.status_code == 200
        data = res.json()
        assert len(data["ocr"]["extracted_text"]) > 20
        assert data["analysis"] is not None
        assert data["analysis"]["is_harmful"] is True
        assert data["analysis"]["authenticity_verdict"] == "fake"
        assert "Screenshot Analysis Alert" in data["message"]
