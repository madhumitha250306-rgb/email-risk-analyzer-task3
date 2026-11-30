import re


def analyze_email(sender, subject, body):
    risk_score = 0
    flags = []

    full_text = f"{subject} {body}".lower()

    # 1. Check for urgent or threatening language
    urgent_keywords = [
        "urgent",
        "immediately",
        "action required",
        "account suspended",
        "verify your account",
        "within 24 hours",
        "unauthorized login",
        "security alert",
        "final notice",
        "act now",
    ]
    found_urgent = [word for word in urgent_keywords if word in full_text]
    if found_urgent:
        risk_score += 2
        flags.append(
            f"Urgent/threatening language detected: {', '.join(found_urgent)}"
        )

    # 2. Check for sensitive data prompts
    sensitive_keywords = [
        "password",
        "credit card",
        "ssn",
        "social security",
        "bank account",
        "pin",
        "otp",
        "one-time password",
        "login credentials",
        "billing information",
        "confirm your identity",
    ]
    found_sensitive = [
        word for word in sensitive_keywords if word in full_text
    ]
    if found_sensitive:
        risk_score += 3
        flags.append(
            "Requests for sensitive information detected:"
            f" {', '.join(found_sensitive)}"
        )

    # 3. Check for suspicious or unknown links
    urls = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", body.lower())
    if urls:
        risk_score += 1
        flags.append(f"Contains {len(urls)} link(s): {', '.join(urls)}")

        # Flag IP-based links, URL shorteners, or non-HTTPS links
        shorteners = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly"]
        for url in urls:
            if url.startswith("http://"):
                risk_score += 2
                flags.append(f"Insecure HTTP link detected: {url}")
            if re.search(r"https?://\d+\.\d+\.\d+\.\d+", url):
                risk_score += 3
                flags.append(f"Suspicious IP-address URL detected: {url}")
            if any(short in url for short in shorteners):
                risk_score += 2
                flags.append(f"Shortened URL hiding destination: {url}")

    # 4. Check for generic greetings or suspicious sender patterns
    generic_greetings = [
        "dear customer",
        "dear user",
        "dear valued member",
        "dear account holder",
    ]
    if any(greeting in body.lower() for greeting in generic_greetings):
        risk_score += 1
        flags.append("Uses generic greeting instead of your actual name.")

    if sender and any(
        char.isdigit() for char in sender.split("@")[0] if "@" in sender
    ):
        risk_score += 1
        flags.append(
            f"Sender address contains numbers ({sender}), common in spoofed"
            " accounts."
        )

    # Classify overall risk level
    if risk_score == 0:
        risk_level = "Low Risk (Likely Safe)"
    elif risk_score <= 3:
        risk_level = "Medium Risk (Proceed with Caution)"
    else:
        risk_level = "High Risk (Potential Phishing / Unsafe)"

    return risk_level, risk_score, flags


def main():
    print("=== Email Risk Analyzer ===")
    sender = input("Enter Sender Email (optional): ").strip()
    subject = input("Enter Email Subject: ").strip()

    print(
        "\nPaste or type the Email Body below (type 'END' on a new line when"
        " finished):"
    )
    lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        lines.append(line)
    body = "\n".join(lines)

    if not subject and not body:
        print("Error: Email content cannot be empty.")
        return

    risk_level, risk_score, flags = analyze_email(sender, subject, body)

    print("\n--- Analysis Report ---")
    print(f"Risk Classification : {risk_level}")
    print(f"Risk Score          : {risk_score}")

    if flags:
        print("\nDetected Red Flags:")
        for flag in flags:
            print(f"- {flag}")
    else:
        print("\nNo obvious phishing indicators were detected.")


if __name__ == "__main__":
    main()
