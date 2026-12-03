import os
import re
import time
import base64
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

load_dotenv()
app = Flask(__name__)

VT_BASE = "https://www.virustotal.com/api/v3"
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
VT_TIMEOUT = 20


def valid_url(value):
    """Accept only absolute HTTP(S) URLs; never fetch the submitted URL ourselves."""
    if not isinstance(value, str) or len(value) > 2048:
        return False
    value = value.strip()
    try:
        parsed = urlparse(value)
        return (
            parsed.scheme.lower() in ("http", "https")
            and bool(parsed.hostname)
            and not any(ch.isspace() for ch in value)
        )
    except ValueError:
        return False


def vt_headers():
    return {"x-apikey": VT_API_KEY, "accept": "application/json"}


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "api_configured": bool(VT_API_KEY)})


@app.post("/api/scan")
def scan_url():
    if not VT_API_KEY:
        return jsonify({
            "error": "VirusTotal API key is not configured. Add it to the .env file and restart LinkSentry."
        }), 503

    payload = request.get_json(silent=True) or {}
    target = (payload.get("url") or "").strip()

    if not valid_url(target):
        return jsonify({"error": "Enter a valid URL beginning with http:// or https://."}), 400

    try:
        # Submit the URL to VirusTotal for analysis.
        submit = requests.post(
            f"{VT_BASE}/urls",
            headers=vt_headers(),
            data={"url": target},
            timeout=VT_TIMEOUT,
        )
        if submit.status_code == 429:
            return jsonify({"error": "VirusTotal rate limit reached. Please wait and try again."}), 429
        if submit.status_code == 401:
            return jsonify({"error": "VirusTotal rejected the API key. Check your .env configuration."}), 401
        submit.raise_for_status()

        analysis_id = submit.json().get("data", {}).get("id")
        if not analysis_id:
            return jsonify({"error": "VirusTotal did not return an analysis ID. Please try again."}), 502

        # Poll briefly for a completed report. If it is still queued, return a pending response.
        analysis = {}
        for _ in range(5):
            response = requests.get(
                f"{VT_BASE}/analyses/{analysis_id}",
                headers=vt_headers(),
                timeout=VT_TIMEOUT,
            )
            if response.status_code == 429:
                return jsonify({"error": "VirusTotal rate limit reached while retrieving the report."}), 429
            response.raise_for_status()
            analysis = response.json().get("data", {}).get("attributes", {})
            if analysis.get("status") == "completed":
                break
            time.sleep(2)

        stats = analysis.get("stats") or {}
        return jsonify({
            "status": analysis.get("status", "queued"),
            "url": target,
            "analysis_id": analysis_id,
            "stats": {
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0)),
                "timeout": int(stats.get("timeout", 0)),
            },
            "report_url": f"https://www.virustotal.com/gui/url/{base64.urlsafe_b64encode(target.encode()).decode().rstrip('=')}",
        })
    except requests.Timeout:
        return jsonify({"error": "VirusTotal took too long to respond. Please try again."}), 504
    except requests.RequestException:
        return jsonify({"error": "Could not communicate with VirusTotal. Check your internet connection and try again."}), 502
    except (ValueError, TypeError):
        return jsonify({"error": "VirusTotal returned an unexpected response."}), 502


if __name__ == "__main__":
    # Debug is disabled by default for safer local use.
    app.run(host="127.0.0.1", port=5000, debug=False)
