import os
import sys
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from config import MERGED_DATASET_CSV, MODEL_PATH, ensure_directories

FEATURE_COLS = [
    "pHash_Distance",
    "Password_Field_Delta",
    "Form_Delta",
    "Input_Delta",
    "Domain_Changed",
]


def train_and_save():
    ensure_directories()
    if not os.path.exists(MERGED_DATASET_CSV):
        raise FileNotFoundError(f"Missing {MERGED_DATASET_CSV}. Run 'python models/dataset_manager.py' first.")

    df = pd.read_csv(MERGED_DATASET_CSV)
    X = df[FEATURE_COLS]
    y = df["Label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(n_estimators=150, max_depth=6, random_state=42, class_weight="balanced")
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    print(f"Validation Accuracy: {accuracy_score(y_test, y_pred) * 100:.2f}%\n")
    print(classification_report(y_test, y_pred, target_names=["Benign (0)", "Phishing Swap (1)"]))

    joblib.dump(clf, MODEL_PATH)
    print(f"Model saved -> {MODEL_PATH}")


if __name__ == "__main__":
    train_and_save()