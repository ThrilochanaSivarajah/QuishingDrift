import os
import time
import imagehash
from PIL import Image
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright

# Directory to store temporary screenshots for pHash & dashboard display
SCREENSHOT_DIR = os.path.join("data", "screenshots")
os.makedirs(SCREENSHOT_DIR, exist_ok=True)


def scan_url(url: str, snapshot_tag: str = "T0") -> dict:
    """
    Visits a target URL using headless Chromium, captures a screenshot,
    computes its perceptual hash (pHash), and extracts DOM security features.
    """
    start_time = time.time()
    screenshot_path = os.path.join(SCREENSHOT_DIR, f"{snapshot_tag}.png")

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, channel="msedge")
        context = browser.new_context(viewport={"width": 1280, "height": 800})
        page = context.new_page()

        # Navigate and wait for network activity to settle
        response = page.goto(url, wait_until="networkidle", timeout=15000)
        final_url = page.url
        status_code = response.status if response else 0

        # Capture full visual snapshot for pHash calculation
        page.screenshot(path=screenshot_path)
        html_content = page.content()
        browser.close()

    # 1. Visual Feature: Perceptual Hash (pHash)
    img = Image.open(screenshot_path)
    phash_val = str(imagehash.phash(img))

    # 2. Structural DOM Features via BeautifulSoup
    soup = BeautifulSoup(html_content, "html.parser")
    password_inputs = len(soup.find_all("input", {"type": "password"}))
    total_forms = len(soup.find_all("form"))
    total_inputs = len(soup.find_all("input"))
    title = soup.title.string.strip() if soup.title and soup.title.string else "No Title"

    latency_ms = round((time.time() - start_time) * 1000, 2)

    return {
        "url": url,
        "final_url": final_url,
        "status_code": status_code,
        "title": title,
        "phash": phash_val,
        "password_fields": password_inputs,
        "total_forms": total_forms,
        "total_inputs": total_inputs,
        "screenshot_path": screenshot_path,
        "latency_ms": latency_ms,
    }


def compute_drift_features(t0_data: dict, tn_data: dict) -> dict:
    """
    Compares baseline (T0) and re-scan (Tn) snapshots to calculate
    the temporal delta vector for the Random Forest classifier.
    """
    hash_t0 = imagehash.hex_to_hash(t0_data["phash"])
    hash_tn = imagehash.hex_to_hash(tn_data["phash"])

    phash_distance = int(hash_t0 - hash_tn)
    password_delta = tn_data["password_fields"] - t0_data["password_fields"]
    form_delta = tn_data["total_forms"] - t0_data["total_forms"]
    input_delta = tn_data["total_inputs"] - t0_data["total_inputs"]
    domain_changed = int(t0_data["final_url"] != tn_data["final_url"])

    return {
        "pHash_Distance": phash_distance,
        "Password_Field_Delta": password_delta,
        "Form_Delta": form_delta,
        "Input_Delta": input_delta,
        "Domain_Changed": domain_changed,
    }


if __name__ == "__main__":
    TARGET = "http://127.0.0.1:5000"

    print("1. Scanning baseline T0 state (make sure simulator is in SAFE state)...")
    t0 = scan_url(TARGET, snapshot_tag="T0_test")
    print(f"   T0 -> Title: '{t0['title']}' | pHash: {t0['phash']} | Passwords: {t0['password_fields']}")

    input("\n>>> Now go to http://127.0.0.1:5000 in your browser, click 'Simulate Target Swap', and press ENTER here...")

    print("\n2. Scanning post-swap Tn state...")
    tn = scan_url(TARGET, snapshot_tag="Tn_test")
    print(f"   Tn -> Title: '{tn['title']}' | pHash: {tn['phash']} | Passwords: {tn['password_fields']}")

    print("\n3. Computed Temporal Drift Vector (Delta T):")
    drift = compute_drift_features(t0, tn)
    for k, v in drift.items():
        print(f"   {k}: {v}")