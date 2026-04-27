from urllib.parse import urlparse


def extract_features(url):
    features = []

    # 1. URL Length
    features.append(len(url))

    # 2. Number of dots
    features.append(url.count('.'))

    # 3. Presence of @
    features.append(1 if '@' in url else 0)

    # 4. Presence of hyphen
    features.append(1 if '-' in url else 0)

    # 5. HTTPS used
    features.append(1 if url.startswith("https") else 0)

    # 6. Number of slashes
    features.append(url.count('/'))

    # 7. Number of digits
    features.append(sum(c.isdigit() for c in url))

    # 8. Number of suspicious words
    suspicious_words = ["login", "verify", "bank", "secure", "update", "free"]
    count = sum(word in url.lower() for word in suspicious_words)
    features.append(count)

    return features