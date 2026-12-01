ممتاز جداً! تهانينا على رفع المشروع بنجاح. 🎉

إليك ملف `README.md` احترافي، منظم، ومكتوب باللغة الإنجليزية، مصمم خصيصاً ليبرز قوة أداة **Clicker** وميزاتها الفريدة (مثل المنهجية المرتبة، والإصلاح الذاتي، وفحص السحابة المتقدم).

انسخ الكود التالي وضعه في ملف باسم `README.md` في المجلد الرئيسي للمشروع، ثم ارفعه إلى GitHub.

```markdown
# 🎯 Clicker

**Advanced Automated Reconnaissance & Attack Surface Mapping Tool**

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Status](https://img.shields.io/badge/Status-Active-brightgreen.svg)

Clicker is a modular, self-healing, and highly structured reconnaissance engine designed for bug bounty hunters, penetration testers, and security researchers. It automates the entire reconnaissance lifecycle while maintaining strict adherence to a low-noise, methodical approach.

---

## 🌟 Key Features

- 🏗️ **Structured Methodology:** Executes scans in a strict, logical order (Passive → Infrastructure → Content → Targeted → Active) to minimize noise and maximize efficiency.
- 🛡️ **Self-Healing & Resumable:** Automatically saves scan state after every phase. If interrupted, it seamlessly resumes from the exact point of failure.
- 🚀 **Smart Dependency Management:** Automatically detects missing tools and installs them using optimized methods (`git clone` + `go build` for Go tools, `apt`/`pip` for others).
- ☁️ **Advanced Cloud Recon:** Comprehensive scanning for misconfigured AWS S3, Google Cloud Storage (GCS), Azure Blobs, and Firebase databases, including SAS token leakage detection.
- 🔍 **Deep JS & Secret Analysis:** Integrates `TruffleHog`, `LinkFinder`, and `SecretFinder` to extract hidden endpoints, API keys, and credentials from JavaScript files.
- 🌐 **Origin IP Discovery:** Multi-layered techniques to bypass CDNs (like Cloudflare), including historical DNS, favicon hashing, and automated Host header probing.
- ⚡ **Rate-Limiting & Safety:** Built-in delays and thread management to prevent overwhelming target servers or triggering aggressive WAF blocks.

---

## 🗺️ Execution Methodology

Clicker follows a strict 5-phase execution model to ensure comprehensive coverage:

| Phase | Category | Actions |
| :--- | :--- | :--- |
| **A** | **Passive Recon** | Subdomain Enumeration, ASN Mapping, GitHub Secret Hunting |
| **B** | **Infrastructure** | WAF Detection, Alive Probing, Technology Detection, Origin IP Discovery & Verification |
| **C** | **Content & Analysis** | Passive/Active URL Collection, Deep Crawling, Unified JS Analysis, Secret Verification |
| **D** | **Targeted Scans** | Subdomain Takeover Detection, Advanced Cloud Storage & Bucket Scanning |
| **E** | **Active Fuzzing** | Sensitive Files & Directory Discovery (Executed last to minimize early blocking) |

---

## 🛠️ Installation

### 1. Clone the Repository
```bash
git clone https://github.com/clicker-project/clicker.git
cd clicker
```

### 2. Install Python Dependencies
```bash
pip3 install -r requirements.txt
```

### 3. Configure API Keys (Optional but Recommended)
Create your API keys file to unlock passive data sources (Chaos, SecurityTrails, Shodan, etc.):
```bash
cp config/api_keys_template.json config/api_keys.json
# Edit config/api_keys.json with your actual API keys
```
> ⚠️ **Security Note:** The `config/api_keys.json` file is included in `.gitignore`. Never commit your real API keys to the repository.

### 4. Auto-Install Missing Tools
Clicker will automatically check for required tools (like `subfinder`, `httpx`, `nuclei`, `ffuf`) during the first run and offer to install them safely.

---

## 🚀 Usage

### Basic Scan
Start a comprehensive reconnaissance scan on a target:
```bash
python3 clicker.py scan target.com
```

### Resume an Interrupted Scan
Clicker automatically saves progress. Simply run the same command again, and it will resume from the last completed phase:
```bash
python3 clicker.py scan target.com
```

---

## 📂 Project Structure

```text
clicker/
├── clicker.py               # Main entry point
├── requirements.txt         # Python dependencies
├── config/                  # Configuration & API keys (Ignored by Git)
├── core/                    # Core engine modules (State, Tools, WAF, APIs)
├── modules/                 # Reconnaissance phase modules (recon.py, recon_urls.py)
├── storage/                 # Scan outputs and state files (Ignored by Git)
└── tools/                   # Auxiliary scripts and utilities
```

---

## ⚠️ Disclaimer

**Clicker is intended for educational purposes and authorized security testing only.** 
The developers assume no liability and are not responsible for any misuse or damage caused by this program. Always ensure you have explicit permission before scanning any target.

---

## 🤝 Contributing

Contributions are what make the open-source community such an amazing place to learn, inspire, and create. Any contributions you make are **greatly appreciated**.

1. Fork the Project
2. Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3. Commit your Changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the Branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## 📜 License

Distributed under the MIT License. See `LICENSE` for more information.

---

<div align="center">
  <sub>Built with ❤️ by the Clicker Project Team</sub>
</div>
```

