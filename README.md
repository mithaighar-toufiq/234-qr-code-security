# 234 QR Code Security

Project 234 · Cybersecurity · Built by MITHAIGHAR TOUFIQ

Paste the decoded text of a QR code (what your scanner preview shows) and get
an offline risk score with plain-English reasons — before you open, pay, or
join anything. No camera and no network: the pasted text never leaves the page.

## What it checks

- Payload type: web link, WiFi join code (`WIFI:`), payment code (`upi://`),
  mailto/tel/sms/geo/vCard actions, plain text, dangerous schemes
  (`javascript:`, `data:`, `file:`).
- Scheme: HTTPS vs plain HTTP vs unusual app schemes.
- The `@` trick (real host hidden after `@`), embedded credentials.
- Raw IP hosts, punycode (`xn--`) and non-ASCII homograph domains.
- Known link shorteners (bit.ly, tinyurl.com, rb.gy, …) hiding destinations.
- Abuse-prone TLDs (.zip, .xyz, .click, .top, …).
- Brand impersonation: domain mentions PayPal/Google/Paytm/SBI/etc. but is
  not an official domain of that brand.
- Phishing keywords (login, verify, claim, kyc, otp, …), excess subdomains,
  hyphen/digit lookalike signs, very long URLs, percent-encoding,
  non-standard ports, direct executable/APK downloads.
- WiFi codes: open/WEP networks flagged; payment codes: payee address and
  pre-filled amount surfaced for verification.

Score is 0–100 with a verdict from "Looks low risk" to "High risk — do not
open", and every signal is listed. Sample buttons demonstrate safe,
shortened, lookalike-bank, WiFi and payment codes. Output is XSS-escaped.

## Honest limits

- Text analysis only: it cannot follow redirects, so a shortener's final
  destination is unknown, and a clean-looking domain can still host a scam.
- A low score is not a safety guarantee. Always verify the domain and, for
  payments, the payee name on the confirmation screen.

## Safety

For learning and checking codes presented to you / your own systems only.
Never use this to craft or test deceptive codes against other people or
systems without explicit permission.

Built by MITHAIGHAR TOUFIQ
