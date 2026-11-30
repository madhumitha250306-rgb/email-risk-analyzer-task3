# Email Risk Analyzer

A Python security tool created for the **VirtualWorks Cyber Security Internship** (`task3`). It scans email headers and body content to detect phishing indicators and classify potential security risks.

## Features
- **Urgency & Threat Detection:** Flags high-pressure phrases designed to rush victims (e.g., *account suspended*, *act now*, *within 24 hours*).
- **Sensitive Data Prompt Detection:** Identifies requests for passwords, OTPs, banking details, or personal identification.
- **Link & URL Inspection:** Extracts links and checks for unencrypted `http://` URLs, raw IP addresses, and URL shorteners.
- **Sender & Greeting Analysis:** Detects generic greetings (*Dear Customer*) and suspicious sender formats.
- **Risk Classification:** Assigns a risk score and categorizes the email as **Low**, **Medium**, or **High Risk**.

## How to Run
1. Clone the repository:
   ```bash
   git clone [https://github.com/madhumitha250306-rgb/email-risk-analyzer-task3.git](https://github.com/madhumitha250306-rgb/email-risk-analyzer-task3.git)
   cd email-risk-analyzer-task3
