"""
SHIELD — ML Classifier
Second layer: RandomForest classifier for attack type + confidence score.
"""

import os
import pickle
import numpy as np

SQLI_KEYWORDS  = ["select", "union", "insert", "drop", "delete", "update",
                   "sleep", "benchmark", "or 1=1", "' or", "xp_", "exec",
                   "--", "/*", "*/", "char(", "0x"]
XSS_KEYWORDS   = ["<script", "javascript:", "onerror=", "onload=", "alert(",
                   "document.cookie", "<img", "svg/onload", "eval(", "src="]
TRAVERSAL      = ["../", "..\\", "%2e%2e", "%2f", "/etc/passwd",
                   "boot.ini", "win.ini", "/proc/"]
CSRF_PATTERNS  = ["csrf", "xsrf", "token=", "referer"]
CMDINJ         = [";ls", "|ls", "&ls", ";cat", "|cat", "&&", "||",
                   ";id", "whoami", "ping -c"]

_model_cache = None

def _load_model():
    global _model_cache
    if _model_cache is None:
        model_path = os.path.join(
            os.path.dirname(__file__), "..", "models", "shield_model.pkl")
        if not os.path.exists(model_path):
            raise FileNotFoundError(
                "Model not found. Run: python backend/data/train.py")
        with open(model_path, "rb") as f:
            _model_cache = pickle.load(f)
    return _model_cache


def extract_features(method: str, url: str, body: str, headers: str) -> np.ndarray:
    combined = (url + " " + body + " " + headers).lower()
    return np.array([[
        len(url),
        len(body),
        sum(combined.count(c) for c in ["'", '"', "<", ">", ";", "(", ")", "=", "%", "&"]),
        sum(1 for k in SQLI_KEYWORDS  if k in combined),
        sum(1 for k in XSS_KEYWORDS   if k in combined),
        sum(1 for k in TRAVERSAL       if k in combined),
        sum(1 for k in CSRF_PATTERNS   if k in combined),
        sum(1 for k in CMDINJ          if k in combined),
        combined.count("%"),
        combined.count("0x"),
        1 if method.upper() == "POST" else 0,
        url.count("="),
        1 if any(len(p) > 50 for p in url.split("&")) else 0,
    ]])


def classify(method: str, url: str, body: str, headers: str) -> dict:
    """
    Returns predicted attack type and confidence score.
    """
    model_data = _load_model()
    clf = model_data["clf"]
    le  = model_data["le"]

    features = extract_features(method, url, body, headers)
    pred_enc  = clf.predict(features)[0]
    proba     = clf.predict_proba(features)[0]
    confidence = float(np.max(proba))
    attack_type = le.inverse_transform([pred_enc])[0]

    return {
        "attack_type":      attack_type,
        "confidence":       round(confidence * 100, 1),
        "detection_method": "ml",
    }
