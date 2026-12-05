import os
import sys
import time
import argparse
import urllib.request
import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scanner")))

from config import (
    SAFE_URLS_CSV,
    PHISHING_URLS_CSV,
    MERGED_DATASET_CSV,
    DEFAULT_SAFE_FEED,
    DEFAULT_PHISHING_FEED,
    ensure_directories,
)
from crawler import scan_url, compute_drift_features


def download_datasets(safe_feed: str, phishing_feed: str, safe_limit: int, phish_limit: int):
    """Downloads real benign and phishing feeds into two separate raw CSV files."""
    ensure_directories()
    headers = {"User-Agent": "Mozilla/5.0 (QuishDrift-Research-Crawler)"}

    # 1. Download Safe URLs CSV
    print(f"[1/2] Downloading safe domain feed from: {safe_feed}")
    req_safe = urllib.request.Request(safe_feed, headers=headers)
    with urllib.request.urlopen(req_safe, timeout=20) as resp:
        raw_lines = resp.read().decode("utf-8", errors="ignore").splitlines()

    safe_urls = []
    for line in raw_lines:
        domain = line.strip()
        if domain and not domain.startswith("#"):
            url = domain if domain.startswith("http") else f"https://www.{domain}"
            safe_urls.append(url)
        if len(safe_urls) >= safe_limit:
            break

    df_safe = pd.DataFrame({"url": safe_urls, "source": safe_feed, "category": "benign"})
    df_safe.to_csv(SAFE_URLS_CSV, index=False)
    print(f"      Saved {len(df_safe)} safe URLs -> {SAFE_URLS_CSV}")

    # 2. Download Phishing URLs CSV
    print(f"[2/2] Downloading live phishing feed from: {phishing_feed}")
    req_phish = urllib.request.Request(phishing_feed, headers=headers)
    with urllib.request.urlopen(req_phish, timeout=20) as resp:
        phish_lines = resp.read().decode("utf-8", errors="ignore").splitlines()

    phish_urls = [u.strip() for u in phish_lines if u.strip().startswith("http")][:phish_limit]
    df_phish = pd.DataFrame({"url": phish_urls, "source": phishing_feed, "category": "phishing"})
    df_phish.to_csv(PHISHING_URLS_CSV, index=False)
    print(f"      Saved {len(df_phish)} phishing URLs -> {PHISHING_URLS_CSV}")


def merge_and_extract_features(pairs_per_phish: int = 3):
    """
    Reads safe_urls.csv and phishing_urls.csv, crawls live T0/Tn snapshots,
    and merges them into one unified temporal drift dataset (merged_drift_dataset.csv).
    """
    if not os.path.exists(SAFE_URLS_CSV) or not os.path.exists(PHISHING_URLS_CSV):
        raise FileNotFoundError("Raw CSVs missing. Run with '--step download' first.")

    df_safe = pd.read_csv(SAFE_URLS_CSV)
    df_phish = pd.read_csv(PHISHING_URLS_CSV)
    records = []
    benign_snapshots = []

    print("\n--- STEP A: Extracting Benign Temporal Drift (T0 -> Tn on Safe CSV) ---")
    for idx, row in df_safe.iterrows():
        url = row["url"]
        try:
            print(f"[{idx + 1}/{len(df_safe)}] Crawling safe URL: {url}")
            t0 = scan_url(url, snapshot_tag=f"safe_t0_{idx}")
            benign_snapshots.append(t0)

            time.sleep(1.5)
            tn = scan_url(url, snapshot_tag=f"safe_tn_{idx}")

            drift = compute_drift_features(t0, tn)
            drift.update({"Source_T0": url, "Source_Tn": url, "Label": 0})
            records.append(drift)
        except Exception as e:
            print(f"   [Skipped {url}] {e}")

    if len(benign_snapshots) < 2:
        raise RuntimeError("Insufficient benign snapshots captured. Check network connectivity.")

    print("\n--- STEP B: Merging Phishing CSV (Safe T0 -> Phishing Tn Swap) ---")
    for idx, row in df_phish.iterrows():
        phish_url = row["url"]
        try:
            print(f"[{idx + 1}/{len(df_phish)}] Crawling phishing URL: {phish_url}")
            tn_phish = scan_url(phish_url, snapshot_tag=f"phish_tn_{idx}")

            for offset in range(min(pairs_per_phish, len(benign_snapshots))):
                t0_clean = benign_snapshots[(idx + offset) % len(benign_snapshots)]
                drift = compute_drift_features(t0_clean, tn_phish)
                drift.update({
                    "Source_T0": t0_clean["url"],
                    "Source_Tn": phish_url,
                    "Label": 1,
                })
                records.append(drift)
        except Exception as e:
            print(f"   [Skipped unreachable phishing URL] {e}")

    merged_df = pd.DataFrame(records)
    merged_df.to_csv(MERGED_DATASET_CSV, index=False)
    print(f"\nMerged dataset saved -> {MERGED_DATASET_CSV} ({len(merged_df)} total samples)")
    print(merged_df["Label"].value_counts().rename({0: "Benign Drift (0)", 1: "Phishing Swap (1)"}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="QuishDrift Dataset Downloader & Merger")
    parser.add_argument("--step", choices=["download", "merge", "all"], default="all")
    parser.add_argument("--safe-feed", default=DEFAULT_SAFE_FEED)
    parser.add_argument("--phishing-feed", default=DEFAULT_PHISHING_FEED)
    parser.add_argument("--safe-limit", type=int, default=25)
    parser.add_argument("--phish-limit", type=int, default=40)
    args = parser.parse_args()

    if args.step in ("download", "all"):
        download_datasets(args.safe_feed, args.phishing_feed, args.safe_limit, args.phish_limit)
    if args.step in ("merge", "all"):
        merge_and_extract_features()