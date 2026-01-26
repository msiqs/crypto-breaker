# 🔓 Crypto-Breaker v1.0 (Public Release)

![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-stable-green)

**Crypto-Breaker** is a modular, high-performance cryptographic offensive tool designed for Red Teamers, CTF players, and Malware Analysts. Unlike standard brute-force tools (like Hashcat), Crypto-Breaker focuses on **logic-based attacks**, **recursive unpacking**, and **custom key derivation strategies**.

It is built to handle complex scenarios where raw GPU power is not enough, such as multi-layered payloads (Matryoshka), custom KDFs found in malware, and batch processing of diverse targets.

---

## ⚡ Key Features

* **🕵️ Recursive Analysis (Matryoshka):** Automatically detects if a decrypted payload is compressed (Gzip, Zlib, Zip) or encoded (Base64) and unpacks it recursively until plain text is found.
* **🔌 Plugin System:** Extend the tool's logic with custom Python scripts to handle exotic Key Derivation Functions (KDFs) without modifying the core code.
* **🚀 Multi-Algorithm Support:**
    * **AES:** CBC, GCM (Auth), CTR, ECB.
    * **ChaCha20:** Stream cipher support (Poly1305 ready).
    * **Hashing:** MD5, SHA1, SHA256, etc.
* **📦 Batch Mode:** Process massive JSON/CSV lists containing mixed targets (different salts, IVs, and algorithms) in a single run.
* **🔔 Webhook Integration:** Built-in support for Discord/Slack webhooks for long-running engagements. Get notified on your phone when a password is cracked.
* **💾 Fail-Safe I/O:** Automatically saves cracked payloads to disk to prevent evidence loss.
* **🧵 Smart Concurrency:** Uses Python's `multiprocessing` to utilize all CPU cores effectively.

---

## 🛠️ Installation

### Prerequisites
* Python 3.8 or higher.
* `pycryptodome` library.

### Setup
1.  **Clone the repository:**
    ```bash
    git clone [https://github.com/msiqs/crypto-breaker.git](https://github.com/msiqs/crypto-breaker.git)
    cd crypto-breaker
    ```

2.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

---

## 📖 Usage Guide

Crypto-Breaker uses a sub-command structure (similar to `git`). The main commands are `aes` (for symmetric ciphers) and `hash` (for hashes).

### 1. Basic AES Decryption (Single File)
Crack a single Base64 encoded file encrypted with AES-CBC.

```bash
python3 crypto_breaker.py aes -f target.b64 -w wordlist.txt -m CBC
```
