# Testing Document

## Test cases
1. Password analyzer
- Input: "Password123!"
- Expected: score high, classification Strong

2. Phishing URL
- Input: "http://192.168.0.1/login"
- Expected: flagged for IP + 'login' keyword

3. Malware upload
- Upload: file.exe
- Expected: classification Malicious

4. Network scan
- Target: example.com
- Expected: returns dummy ports/wifi

## Negative tests
- Empty password submission -> show validation
- Malformed URL -> handled gracefully
