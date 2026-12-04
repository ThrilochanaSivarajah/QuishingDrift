import os
import socket

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.getenv("QUISHDRIFT_DATA_DIR", os.path.join(BASE_DIR, "data"))
MODELS_DIR = os.getenv("QUISHDRIFT_MODELS_DIR", os.path.join(BASE_DIR, "models"))
SCREENSHOT_DIR = os.path.join(DATA_DIR, "screenshots")

# Dataset & Model Artifacts
SAFE_URLS_CSV = os.path.join(DATA_DIR, "safe_urls.csv")
PHISHING_URLS_CSV = os.path.join(DATA_DIR, "phishing_urls.csv")
MERGED_DATASET_CSV = os.path.join(DATA_DIR, "merged_drift_dataset.csv")
MODEL_PATH = os.path.join(MODELS_DIR, "quishdrift_rf.pkl")
METRICS_PATH = os.path.join(DATA_DIR, "evaluation_metrics.json")
DB_PATH = os.path.join(DATA_DIR, "quishdrift.db")

# External Threat & Benign Feed Sources (Configurable via CLI or Env)
DEFAULT_PHISHING_FEED = os.getenv("PHISHING_FEED_URL", "https://openphish.com/feed.txt")
DEFAULT_SAFE_FEED = os.getenv(
    "SAFE_FEED_URL",
    "https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt",
)

# Server Configuration
SIMULATOR_PORT = int(os.getenv("SIMULATOR_PORT", "5000"))
DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", "5001"))


def get_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def ensure_directories():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(MODELS_DIR, exist_ok=True)
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)