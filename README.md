# 🔒 Security Header Scanner
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)
![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

# ⚠️ SECURITY HEADER SCANNER - EDUCATIONAL USE ONLY

## 🚨 **LEGAL WARNING: UNAUTHORIZED USE = CRIMINAL CHARGES**

**This tool is for EDUCATIONAL PURPOSES and AUTHORIZED SECURITY TESTING ONLY.**
**BY USING THIS TOOL, YOU ACCEPT FULL LEGAL RESPONSIBILITY.**

A professional command-line security scanner that checks websites for critical security headers and SSL certificate health. Built for security professionals, developers, and system administrators.

## 🚀 Features

### **Security Header Detection**
- **9 OWASP-relevant security headers** with weighted scoring:
  - ✅ **Content-Security-Policy (CSP)** - XSS prevention (Critical: Weight 10)
  - ✅ **Strict-Transport-Security (HSTS)** - MITM protection (Critical: Weight 9)
  - ✅ **X-Content-Type-Options** - MIME sniffing prevention (Weight 7)
  - ✅ **X-Frame-Options** - Clickjacking prevention (Weight 6)
  - ✅ **Referrer-Policy** - Privacy protection (Weight 5)
  - ✅ **Permissions-Policy** - Feature control (Weight 4)
  - ✅ **Cross-Origin-Opener-Policy (COOP)** - Isolation (Weight 4)
  - ✅ **Cross-Origin-Embedder-Policy (COEP)** - Resource isolation (Weight 3)
  - ✅ **Cross-Origin-Resource-Policy (CORP)** - Resource protection (Weight 3)

### **Professional Features**
- **🎯 Weighted Security Scoring** - Not all headers are equally important
- **🔒 SSL Certificate Checking** - Expiry, issuer, validity status
- **📊 Multiple Output Formats** - JSON, CSV, and console reports
- **⚡ Auto URL Normalization** - Works with or without `http://`/`https://`
- **⏱️ Rate Limiting** - Configurable delays between requests
- **🔄 Error Recovery** - Graceful handling of connection failures
- **🎨 Color-coded Output** - Instant visual risk assessment

### **Author**
  GitHub: https://github.com/ts-satti
  LinkedIn: https://www.linkedin.com/in/tashmam-shafique-82788731b/

### **📄 License**
  This project is licensed under the MIT License - see the [License](LICENSE) file for details.


### **Command-Line Interface**
```bash
# Basic usage
python scanner.py google.com github.com

# File input with exports
python scanner.py --file urls.txt --json --csv

# SSL certificate checking
python scanner.py example.com --check-ssl

# Custom rate limiting
python scanner.py --file large_list.txt --delay 2


Quick Start
# Clone the repository
git clone https://github.com/ts-satti/security-header-scanner.git
cd security-header-scanner

# Install dependencies
pip install -r requirements.txt

# Run your first scan
python header_scanner example.com

Basic Scanning
# Scan single website
python scanner.py https://example.com

# Scan multiple websites
python scanner.py example1.com example2.com example3.com

# Auto-detect scheme (no https:// needed)
python scanner.py example.com www.example2.com 



**Advance Feature**

# Scan from file with JSON export
python scanner.py --file urls.txt --json

# Check SSL certificates
python scanner.py --file production_sites.txt --check-ssl

# Custom delay between requests (rate limiting)
python scanner.py --file large_list.txt --delay 1.5

# Combined features
python scanner.py --file urls.txt --json --check-ssl --delay 2 ###

