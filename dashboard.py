import os
import sys
import sqlite3
from urllib.parse import quote
from flask import Flask, render_template_string, request, redirect, url_for, send_from_directory

from config import (
    SCREENSHOT_DIR,
    DB_PATH,
    SIMULATOR_PORT,
    DASHBOARD_PORT,
    get_lan_ip,
)

sys.path.append(os.path.join(os.path.dirname(__file__), "scanner"))
from pipeline import init_db, register_baseline, run_drift_scan

app = Flask(__name__)

CUSTOMER_BLOCK_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DANGER — QuishDrift Security Warning</title>
    <style>
        body { font-family: Arial, sans-serif; background: #7f1d1d; color: #ffffff; margin: 0; padding: 24px; display: flex; align-items: center; justify-content: center; min-height: 100vh; text-align: center; }
        .box { background: #991b1b; border: 3px solid #fca5a5; border-radius: 14px; padding: 28px 22px; max-width: 440px; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
        .icon { font-size: 56px; margin-bottom: 10px; }
        h1 { margin: 0 0 10px; font-size: 24px; color: #fef2f2; }
        p { font-size: 15px; line-height: 1.5; color: #fee2e2; }
        .details { background: #450a0a; padding: 12px; border-radius: 8px; font-size: 13px; margin-top: 16px; text-align: left; color: #fecaca; }
        .badge { display: inline-block; background: #ef4444; color: white; padding: 4px 10px; border-radius: 20px; font-weight: bold; font-size: 12px; margin-bottom: 12px; }
    </style>
</head>
<body>
<div class="box">
    <div class="icon">🛑</div>
    <div class="badge">QUISHDRIFT REAL-TIME PROTECTION</div>
    <h1>DANGER! DO NOT PROCEED</h1>
    <p>This QR code destination was <strong>recently altered</strong> from its verified safe baseline into a suspicious credential-harvesting page.</p>
    <p><strong>Do NOT enter your email, password, or banking details.</strong></p>
    <div class="details">
        <strong>Blocked Target:</strong> {{ url }}<br>
        <strong>Phishing Risk Score:</strong> {{ risk_score }}%<br>
        <strong>Visual Drift (pHash Δ):</strong> {{ phash_delta }}<br>
        <strong>New Password Fields Added:</strong> +{{ pass_delta }}
    </div>
</div>
</body>
</html>
"""

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>QuishDrift — Temporal QR Phishing Detector</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
        .container { max-width: 1150px; margin: auto; }
        h1 { color: #38bdf8; margin-bottom: 4px; }
        .subtitle { color: #94a3b8; margin-top: 0; margin-bottom: 24px; font-size: 14px; }
        .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 20px; margin-bottom: 20px; }
        .controls { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
        input[type="text"] { padding: 10px 14px; width: 320px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px; }
        button { padding: 10px 18px; border: none; border-radius: 6px; font-weight: 600; cursor: pointer; font-size: 14px; }
        .btn-base { background: #0284c7; color: white; }
        .btn-base:hover { background: #0369a1; }
        .btn-scan { background: #10b981; color: #064e3b; }
        .btn-scan:hover { background: #059669; color: white; }
        .gateway-box { background: #0f172a; border: 1px dashed #38bdf8; padding: 12px 16px; border-radius: 8px; margin-top: 14px; font-size: 13px; color: #bae6fd; }
        .alert-safe { background: #064e3b; border: 1px solid #10b981; color: #a7f3d0; padding: 14px; border-radius: 8px; font-weight: bold; }
        .alert-phish { background: #7f1d1d; border: 1px solid #ef4444; color: #fecaca; padding: 14px; border-radius: 8px; font-weight: bold; }
        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-top: 16px; }
        .shot-box { background: #0f172a; padding: 12px; border-radius: 8px; border: 1px solid #334155; text-align: center; }
        .shot-box img { max-width: 100%; border-radius: 6px; border: 1px solid #475569; margin-top: 8px; }
        .metrics { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 14px; }
        .metric-pill { background: #0f172a; border: 1px solid #334155; padding: 10px 14px; border-radius: 8px; font-size: 13px; }
        .metric-pill span { display: block; font-size: 18px; font-weight: bold; color: #38bdf8; margin-top: 2px; }
        table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
        th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #334155; }
        th { color: #94a3b8; background: #0f172a; }
        .badge-safe { background: #065f46; color: #6ee7b7; padding: 3px 8px; border-radius: 4px; font-weight: 600; }
        .badge-phish { background: #991b1b; color: #fca5a5; padding: 3px 8px; border-radius: 4px; font-weight: 600; }
    </style>
</head>
<body>
<div class="container">
    <h1>🛡️ QuishDrift Analyst & Protective Gateway Console</h1>
    <p class="subtitle">Real-Time QR Scan Interception + Post-Deployment Temporal Drift Detection (pHash + DOM + Random Forest)</p>

    <div class="card">
        <form method="POST" class="controls">
            <input type="text" name="target_url" value="{{ target_url }}" required>
            <button type="submit" formaction="/baseline" class="btn-base">1. Capture T0 Baseline</button>
            <button type="submit" formaction="/scan" class="btn-scan">2. Run Manual Drift Scan (Tn)</button>
            <a href="{{ target_url }}" target="_blank" style="color: #94a3b8; font-size: 13px; margin-left: auto;">Open Target Simulator ↗</a>
        </form>
        <div class="gateway-box">
            <strong>📱 Active Customer Protective QR Gateway URL:</strong>
            <a href="{{ gateway_url }}" target="_blank" style="color: #38bdf8;"><code>{{ gateway_url }}</code></a>
            <span style="color: #94a3b8;"> — 1st scan registers T0 safely; subsequent scans block swapped phishing pages.</span>
        </div>
        {% if message %}
            <p style="margin-top: 12px; color: #38bdf8; font-size: 14px;">{{ message }}</p>
        {% endif %}
    </div>

    {% if latest_scan %}
    <div class="card">
        {% if latest_scan.verdict == 'PHISHING_SWAP_DETECTED' %}
            <div class="alert-phish">🚨 ALERT: TARGET-SWAP PHISHING DETECTED & BLOCKED — Risk Score: {{ latest_scan.risk_score }}%</div>
        {% else %}
            <div class="alert-safe">✅ VERIFIED SAFE: NO MALICIOUS DRIFT — Risk Score: {{ latest_scan.risk_score }}%</div>
        {% endif %}

        <div class="metrics">
            <div class="metric-pill">pHash Distance<span>{{ latest_scan.phash_distance }}</span></div>
            <div class="metric-pill">Password Field Δ<span>{{ latest_scan.password_delta }}</span></div>
            <div class="metric-pill">Form Count Δ<span>{{ latest_scan.form_delta }}</span></div>
            <div class="metric-pill">Input Count Δ<span>{{ latest_scan.input_delta }}</span></div>
            <div class="metric-pill">Domain Changed<span>{{ latest_scan.domain_changed }}</span></div>
        </div>

        <div class="grid">
            <div class="shot-box">
                <strong>Baseline Snapshot (T0)</strong>
                {% if baseline_img %}
                    <img src="/screenshots/{{ baseline_img }}" alt="T0 Baseline">
                {% endif %}
            </div>
            <div class="shot-box">
                <strong>Latest Re-Scan Snapshot (Tn)</strong>
                {% if latest_img %}
                    <img src="/screenshots/{{ latest_img }}" alt="Tn Rescan">
                {% endif %}
            </div>
        </div>
    </div>
    {% endif %}

    <div class="card">
        <h3 style="margin-top: 0;">SQLite Audit History</h3>
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Timestamp</th>
                    <th>Target URL</th>
                    <th>pHash Δ</th>
                    <th>Pass Δ</th>
                    <th>Form Δ</th>
                    <th>Input Δ</th>
                    <th>Risk Score</th>
                    <th>Verdict</th>
                </tr>
            </thead>
            <tbody>
                {% for row in logs %}
                <tr>
                    <td>#{{ row.id }}</td>
                    <td>{{ row.scanned_at }}</td>
                    <td>{{ row.url }}</td>
                    <td>{{ row.phash_distance }}</td>
                    <td>{{ row.password_delta }}</td>
                    <td>{{ row.form_delta }}</td>
                    <td>{{ row.input_delta }}</td>
                    <td><strong>{{ row.risk_score }}%</strong></td>
                    <td>
                        {% if row.verdict == 'PHISHING_SWAP_DETECTED' %}
                            <span class="badge-phish">{{ row.verdict }}</span>
                        {% else %}
                            <span class="badge-safe">{{ row.verdict }}</span>
                        {% endif %}
                    </td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
</div>
</body>
</html>
"""


def get_default_target() -> str:
    return f"http://{get_lan_ip()}:{SIMULATOR_PORT}/"


@app.route("/")
def index():
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute("SELECT * FROM scan_logs ORDER BY id DESC LIMIT 15")
    logs = [dict(r) for r in cur.fetchall()]

    cur.execute("SELECT * FROM baselines LIMIT 1")
    base = cur.fetchone()
    conn.close()

    lan_ip = get_lan_ip()
    default_target = get_default_target()
    gateway_url = f"http://{lan_ip}:{DASHBOARD_PORT}/protect?url={quote(default_target, safe='')}"

    latest_scan = logs[0] if logs else None
    baseline_img = os.path.basename(base["screenshot_path"]) if base else None
    latest_img = os.path.basename(latest_scan["tn_screenshot"]) if latest_scan else None

    return render_template_string(
        DASHBOARD_HTML,
        target_url=default_target,
        gateway_url=gateway_url,
        message=request.args.get("msg", ""),
        latest_scan=latest_scan,
        baseline_img=baseline_img,
        latest_img=latest_img,
        logs=logs,
    )


@app.route("/protect")
def protect_customer_scan():
    """
    Real-Time Customer QR Gateway:
    - 1st scan: registers T0 baseline and redirects safely to target URL.
    - Subsequent scans: compares Tn against T0 and blocks if phishing drift is detected.
    """
    target_url = request.args.get("url", get_default_target()).strip()

    try:
        res = run_drift_scan(target_url)
    except ValueError:
        register_baseline(target_url)
        return redirect(target_url)

    if res["verdict"] == "PHISHING_SWAP_DETECTED":
        return (
            render_template_string(
                CUSTOMER_BLOCK_HTML,
                url=target_url,
                risk_score=res["risk_score"],
                phash_delta=res["drift"]["pHash_Distance"],
                pass_delta=res["drift"]["Password_Field_Delta"],
            ),
            403,
        )

    return redirect(target_url)


@app.route("/baseline", methods=["POST"])
def capture_baseline():
    url = request.form.get("target_url", get_default_target()).strip()
    t0 = register_baseline(url)
    return redirect(url_for("index", msg=f"T0 Baseline captured for {url} (pHash: {t0['phash']})"))


@app.route("/scan", methods=["POST"])
def trigger_scan():
    url = request.form.get("target_url", get_default_target()).strip()
    res = run_drift_scan(url)
    return redirect(url_for("index", msg=f"Scan complete: {res['verdict']} ({res['risk_score']}%)"))


@app.route("/screenshots/<path:filename>")
def serve_screenshot(filename):
    return send_from_directory(SCREENSHOT_DIR, filename)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=DASHBOARD_PORT, debug=True)