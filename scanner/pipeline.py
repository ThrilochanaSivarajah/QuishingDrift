import os
import sys
import sqlite3
from datetime import datetime, timezone
import joblib
import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from config import DB_PATH, MODEL_PATH, ensure_directories
from crawler import scan_url, compute_drift_features

FEATURE_COLS = [
    "pHash_Distance",
    "Password_Field_Delta",
    "Form_Delta",
    "Input_Delta",
    "Domain_Changed",
]


def init_db():
    """Creates SQLite tables for T0 baselines and Tn drift scan logs."""
    ensure_directories()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS baselines (
            url TEXT PRIMARY KEY,
            resolved_url TEXT,
            phash TEXT,
            form_count INTEGER,
            input_count INTEGER,
            password_count INTEGER,
            screenshot_path TEXT,
            captured_at TEXT
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            resolved_url TEXT,
            phash_distance INTEGER,
            password_delta INTEGER,
            form_delta INTEGER,
            input_delta INTEGER,
            domain_changed INTEGER,
            risk_score REAL,
            verdict TEXT,
            tn_screenshot TEXT,
            scanned_at TEXT
        )
        """
    )

    conn.commit()
    conn.close()


def register_baseline(url: str) -> dict:
    """Captures and stores the initial safe T0 baseline for a QR target URL."""
    init_db()
    snapshot = scan_url(url, snapshot_tag="T0_baseline")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT OR REPLACE INTO baselines
        (url, resolved_url, phash, form_count, input_count, password_count, screenshot_path, captured_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            url,
            snapshot["resolved_url"],
            snapshot["phash"],
            snapshot["form_count"],
            snapshot["input_count"],
            snapshot["password_count"],
            snapshot["screenshot_path"],
            now,
        ),
    )
    conn.commit()
    conn.close()
    return snapshot


def run_drift_scan(url: str) -> dict:
    """
    Compares current Tn scan against stored T0 baseline.
    Raises ValueError if no T0 baseline exists yet (triggering 1st-scan registration).
    """
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM baselines WHERE url = ?", (url,))
    base_row = cur.fetchone()
    conn.close()

    if not base_row:
        raise ValueError(f"No T0 baseline registered for {url}")

    t0_data = dict(base_row)
    tag = f"Tn_{datetime.now(timezone.utc).strftime('%H%M%S')}"
    tn_data = scan_url(url, snapshot_tag=tag)

    drift = compute_drift_features(t0_data, tn_data)

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            f"Trained model not found at {MODEL_PATH}. Run 'python models/train_model.py' first."
        )

    clf = joblib.load(MODEL_PATH)
    X_sample = pd.DataFrame([drift])[FEATURE_COLS]
    phish_prob = float(clf.predict_proba(X_sample)[0][1])
    risk_score = round(phish_prob * 100, 2)
    verdict = "PHISHING_SWAP_DETECTED" if phish_prob >= 0.5 else "SAFE_NO_DRIFT"

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO scan_logs
        (url, resolved_url, phash_distance, password_delta, form_delta, input_delta,
         domain_changed, risk_score, verdict, tn_screenshot, scanned_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            url,
            tn_data["resolved_url"],
            drift["pHash_Distance"],
            drift["Password_Field_Delta"],
            drift["Form_Delta"],
            drift["Input_Delta"],
            drift["Domain_Changed"],
            risk_score,
            verdict,
            tn_data["screenshot_path"],
            now,
        ),
    )
    conn.commit()
    conn.close()

    return {
        "url": url,
        "verdict": verdict,
        "risk_score": risk_score,
        "drift": drift,
        "t0": t0_data,
        "tn": tn_data,
    }