import whois
from urllib.parse import urlparse
import socket
import datetime


def check_domain_security(url):
    print("\n===== DOMAIN SECURITY CHECK =====")

    # Add https if missing
    if not url.startswith("http"):
        url = "https://" + url

    parsed_url = urlparse(url)
    domain = parsed_url.netloc

    print("Domain:", domain)

    # --------------------------------
    # HTTPS Check
    # --------------------------------

    if url.startswith("https"):
        print("HTTPS Status: Secure (HTTPS Enabled)")
    else:
        print("HTTPS Status: Not Secure (HTTP Used)")

    # --------------------------------
    # IP Address Check
    # --------------------------------

    try:
        ip = socket.gethostbyname(domain)
        print("IP Address:", ip)
    except:
        print("Could not fetch IP address")

    # --------------------------------
    # WHOIS + Domain Age
    # --------------------------------

    try:
        domain_info = whois.whois(domain)

        creation_date = domain_info.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date:
            age = (datetime.datetime.now() - creation_date).days

            print("Domain Creation Date:", creation_date.date())
            print("Domain Age:", age, "days")

            if age < 180:
                print("⚠️ Warning: Newly created domain (Suspicious)")
            else:
                print("Domain Age looks safe")

        else:
            print("Creation date not available")

    except:
        print("WHOIS information not available")

    print("\nSecurity check completed.")


# ------------------------------
# MAIN
# ------------------------------

url = input("Enter Website URL: ")

check_domain_security(url)