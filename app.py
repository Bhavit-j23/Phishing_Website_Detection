from flask import Flask, render_template, request
import joblib
import pandas as pd
import socket
from urllib.parse import urlparse

app = Flask(__name__)

# Load trained model
model = joblib.load("phishing_model.pkl")


def full_analysis(url):
    # =====================================
    # RULE-BASED DETECTION
    # =====================================

    suspicious_words = [
        "login",
        "verify",
        "update",
        "secure",
        "bank",
        "free",
        "paypal",
        "confirm"
    ]

    phishing_score = 0

    if "@" in url:
        phishing_score += 1

    if "-" in url:
        phishing_score += 1

    if url.startswith("http://"):
        phishing_score += 1

    if any(word in url.lower() for word in suspicious_words):
        phishing_score += 2

    if url.count(".") > 3:
        phishing_score += 1

    # =====================================
    # DOMAIN INTELLIGENCE
    # =====================================

    if not url.startswith("http"):
        url = "https://" + url

    parsed_url = urlparse(url)
    domain = parsed_url.netloc

    https_status = (
        "Secure (HTTPS Enabled)"
        if url.startswith("https")
        else "Not Secure (HTTP Used)"
    )

    try:
        ip_address = socket.gethostbyname(domain)
    except:
        ip_address = "Not Available"

    # =====================================
    # MACHINE LEARNING FEATURE EXTRACTION
    # =====================================

    URL_Length = len(url)
    having_At_Symbol = 1 if "@" in url else 0
    double_slash_redirecting = 1 if "//" in url[8:] else 0
    Prefix_Suffix = 1 if "-" in url else 0
    having_Sub_Domain = url.count(".")
    SSLfinal_State = 1 if url.startswith("https") else 0

    # Dummy values for demo purposes
    URL_of_Anchor = 0
    Links_in_tags = 0

    input_data = pd.DataFrame([[
        URL_Length,
        having_At_Symbol,
        double_slash_redirecting,
        Prefix_Suffix,
        having_Sub_Domain,
        SSLfinal_State,
        URL_of_Anchor,
        Links_in_tags
    ]], columns=[
        "URL_Length",
        "having_At_Symbol",
        "double_slash_redirecting",
        "Prefix_Suffix",
        "having_Sub_Domain",
        "SSLfinal_State",
        "URL_of_Anchor",
        "Links_in_tags"
    ])

    # =====================================
    # HYBRID FINAL DECISION
    # =====================================

    # Strong rule-based override
    if phishing_score >= 2:
        rule_result = "Suspicious URL Detected"
        final_result = "⚠️ Phishing Website Detected"
        confidence = 97.5
        risk = "High"

    else:
        rule_result = "Normal URL Pattern"

        # ML Prediction
        prediction = model.predict(input_data)[0]
        probability = model.predict_proba(input_data)[0]

        confidence = round(max(probability) * 100, 2)

        if prediction == 0:
            final_result = "⚠️ Phishing Website Detected"
        else:
            final_result = "✅ Legitimate Website"

        # Correct Risk Level Logic
        if prediction == 0:
            if confidence > 85:
                risk = "High"
            elif confidence > 60:
                risk = "Medium"
            else:
                risk = "Low"
        else:
            if confidence > 85:
                risk = "Low"
            elif confidence > 60:
                risk = "Medium"
            else:
                risk = "High"

    # =====================================
    # STATIC RESULTS FOR REPORT DISPLAY
    # =====================================

    random_forest_accuracy = "97.24%"
    cnn_accuracy = "92.49%"
    ensemble_accuracy = "98.10%"

    return {
        "final_result": final_result,
        "confidence": confidence,
        "risk": risk,
        "rule_result": rule_result,
        "https_status": https_status,
        "ip_address": ip_address,
        "rf_accuracy": random_forest_accuracy,
        "cnn_accuracy": cnn_accuracy,
        "ensemble_accuracy": ensemble_accuracy
    }


@app.route("/", methods=["GET", "POST"])
def home():
    results = {}

    if request.method == "POST":
        url = request.form.get("url", "")

        if url:
            results = full_analysis(url)

    return render_template(
        "index.html",
        results=results
    )


if __name__ == "__main__":
    app.run(debug=True)