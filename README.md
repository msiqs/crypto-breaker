# 🔓 Crypto-Breaker v1.1 (Modular Edition)

![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-stable-success)
![Version](https://img.shields.io/badge/version-1.1.0-orange)

**Crypto-Breaker** is a modular, high-performance cryptographic offensive tool designed for Red Teamers, CTF players, and Malware Analysts. Unlike standard brute-force tools (like Hashcat), Crypto-Breaker focuses on **logic-based attacks**, **recursive unpacking**, and **custom key derivation strategies**.

It is built to handle complex scenarios where raw GPU power is not enough, such as multi-layered payloads (Matryoshka), custom KDFs found in malware, and batch processing of diverse targets.

---

## ⚡ Key Features

* **🕵️ Recursive Analysis (Matryoshka):** Automatically detects if a decrypted payload is compressed (Gzip, Zlib, Zip) or encoded (Base64) and unpacks it recursively until plain text is found.
* **🏗️ Modular Architecture (v1.1):** Completely refactored codebase using a professional package structure (`src/core`, `src/attacks`), making it stable and easy to extend.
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

## 📂 Project Structure

The project has been refactored in **v1.1** for scalability:

```text
crypto-breaker/
├── main.py             # CLI Entry Point
├── requirements.txt    # Dependencies
├── src/                # Core Logic Modules
│   ├── attacks/        # AES, ChaCha & Hash logic
│   ├── core/           # Engine & Worker orchestration
│   ├── utils/          # Heuristics, I/O, Webhooks
│   └── config.py       # Global configurations
```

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

### 2. ChaCha20 Decryption
Crack a ChaCha20 stream cipher. You must provide the Nonce (IV).

```bash
python3 crypto_breaker.py aes --chacha -f target.b64 --iv "YOUR_NONCE_BASE64" -w wordlist.txt
```

### 3. Batch Mode (Massive Cracking)
Process a JSON file containing multiple targets. Perfect for "loot" obtained from compromised servers.

```targets.json``` **format:**
```bash
[
  {
    "id": "target_01",
    "ciphertext": "BASE64_STRING...",
    "iv": "BASE64_IV...",
    "salt": "OPTIONAL_SALT"
  },
  { "id": "target_02", ... }
]
```

**Command:**
```bash
python3 crypto_breaker.py aes --batch targets.json -w wordlist.txt --webhook "[https://discord.com/api/](https://discord.com/api/)..."
```

### 4. Custom Strategy (Plugin System)
If the target uses a weird password logic (e.g., ```MD5(Reverse(Password)))```, write a plugin!

```my_plugin.py```:

```bash
import hashlib
def derive(password, salt):
    # Custom Logic: Reverse password then MD5
    return hashlib.md5(password[::-1].encode()).hexdigest().encode()
```

### Command:

```bash
python3 crypto_breaker.py aes -f target.b64 -w wordlist.txt -s custom --plugin my_plugin.py
```

### 5. Hash Cracking
Crack a standard hash (e.g., MD5).

```bash
python3 crypto_breaker.py hash "5d41402abc4b2a76b9719d911017c592" -a md5 -w wordlist.txt
```
## ⚙️ Advanced Options

| Flag | Description |
| :--- | :--- |
| `-p [N]` | Number of CPU processes (workers). Default: All cores. |
| `--webhook [URL]` | Discord/Slack Webhook URL for real-time alerts. |
| `--throttle [SEC]` | Sleep time between attempts (Anti-Spam/Stealth). |
| `--no-slice` | Disable auto-slicing of IVs (use if IV is not prepended to ciphertext). |
| `--ignore-heuristics` | Save result even if it looks like binary garbage (disable entropy check). |
| `-s [STRATEGY]` | KDF Strategy: `plain`, `md5`, `sha1`, `pbkdf2_sha1`, `legacy` (SHA1->MD5). |

## 🛡️ Recursive Unpacking (Matryoshka)

Crypto-Breaker automatically detects nested payloads.

* **Scenario:** You crack an AES password.
* **Result:** The output is a GZIP file.
* **Action:** The tool automatically decompresses the GZIP.
* **Result 2:** Inside the GZIP is a JSON text.
* **Final Output:** The tool saves the JSON text to `filename.extracted`.

No manual intervention required.

## 🚨 Disclaimer

This tool is created for **Educational Purposes** and **Authorized Security Testing** only.
The author is not responsible for any misuse or damage caused by this program. Always obtain proper authorization before testing systems you do not own.
