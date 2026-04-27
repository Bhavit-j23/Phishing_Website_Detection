import joblib
import pandas as pd

model = joblib.load("phishing_model.pkl")

print("====== PHISHING WEBSITE DETCTION ======")

url = input("Enter Website URL: ")

# Rule-based phishing detection first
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

# If clearly suspicious → direct phishing result
if phishing_score >= 2:
    print("\n⚠️ Phishing Website Detected")

else:
    # ML model prediction

    URL_Length = len(url)
    having_At_Symbol = 1 if "@" in url else 0
    double_slash_redirecting = 1 if "//" in url[8:] else 0
    Prefix_Suffix = 1 if "-" in url else 0
    having_Sub_Domain = url.count(".")
    SSLfinal_State = 1 if url.startswith("https") else 0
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

    prediction = model.predict(input_data)[0]

    if prediction == 0:
        print("\n⚠️ Phishing Website Detected")
    else:
        print("\n✅ Legitimate Website")