# Privacy-Preserving Provenance, Watermarking & Consent Infrastructure

A dual-layer **Privacy-by-Design** proof-of-concept and interactive web application built to mitigate unauthorized deepfake impersonation and AI model scraping without exposing creator identity.

This repository accompanies our final technical report:

> **"Privacy Risks of Deepfake Impersonation on Social Media: A Case-Based Privacy Risk Assessment and Hybrid Provenance Prototype"**  
> *Authors: Samuel Ghebremeskel & Luther Marni (University of Guelph)*

---

## Overview

Social media platforms routinely strip container metadata (EXIF, XMP, and C2PA manifests) upon upload, while traditional provenance frameworks often bind media to real-world identities or hardware serial numbers—threatening creator anonymity.

This prototype resolves that trade-off using three decoupled layers:

1. **Pseudonymous Identity Binding (`did:key`):** Generates a cryptographically random 64-bit (8-character hexadecimal) per-asset identifier and hashed Decentralized Identifier (`did:key:z6Mk...`), ensuring **zero personally identifiable information (PII)** is stored in the media file.
2. **Soft-Binding Layer (Invisible Perceptual Watermark):** Embeds the 64-bit consent pointer into image frequency bands using **DWT-DCT-SVD** (`invisible-watermark`) *before* manifest signing so the consent signal survives metadata stripping and moderate JPEG compression.
3. **Hard-Binding Layer (C2PA Content Credential):** Signs a **C2PA v2.1** JUMBF manifest (`c2pa-python` with ES256) asserting machine-readable `c2pa.training-mining` (`notAllowed`) and `org.privacy.biometric-consent` preferences.

---

## Repository Structure

```text
deepfake-consent-prototype/
├── app.py                  # 4-tab interactive Streamlit web application
├── core_engine.py          # C2PA signing, DWT-DCT-SVD watermarking, attack & registry logic
├── benchmark.py            # Automated batch experiment harness (generates benchmark_results.csv)
├── requirements.txt        # Pinned Python dependencies
├── benchmark_results.csv   # Raw experimental results across 60 runs (10 images × 6 conditions)
├── sample_images/          # Directory for input test images (.jpg / .png)
└── README.md               # Setup, usage, and reproduction guide
```

> **Note:** Auto-generated directories and files such as `certs/`, `protected_outputs/`, `attack_outputs/`, and `consent_registry.json` are created locally at runtime and should remain excluded from public version control via `.gitignore`.

---

## Prerequisites

* **Python:** Version 3.10 or higher (`python --version`)
* **Git:** Installed and accessible via terminal
* **Operating System:** Windows, macOS, or Linux (CPU-only; no GPU required)

---

## Installation & Setup

### 1. Clone the Repository

Open your terminal (or VS Code integrated terminal) and run:

```bash
git clone https://github.com/<your-username>/<your-repo-name>.git
cd <your-repo-name>
```

*(Replace `<your-username>/<your-repo-name>` with your actual GitHub repository URL.)*

### 2. Create and Activate a Virtual Environment

**On Windows (PowerShell):**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

*(If PowerShell blocks script execution, run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` once, then re-run the activation command.)*

**On macOS / Linux:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

With `(venv)` active in your terminal, install all required packages:

```bash
pip install -r requirements.txt
```

---

## How to Use the Web Application

Launch the interactive Streamlit interface:

```bash
streamlit run app.py
```

Your browser will automatically open to `http://localhost:8501`. The interface provides four tabs:

1. **Protect & Sign Photo:**
   * Upload any `.jpg` or `.png` portrait.
   * Select consent preferences (`Block AI Model Training` and `Block Synthetic Likeness / Deepfake Cloning`).
   * Click **Embed Watermark & Sign C2PA Credential** to embed the DWT-DCT-SVD watermark, attach the signed C2PA manifest, register the anonymous ID, view visual quality metrics (**PSNR** and **SSIM**), and download the protected PNG.
2. **Verify & Recover Consent:**
   * Upload any protected or transformed image to inspect its provenance status.
   * The verifier first checks Layer 1 (**C2PA Manifest**); if metadata was stripped, it automatically falls back to Layer 2 (**Invisible Pixel Watermark**) and queries `consent_registry.json`.
3. **Social Media Attack Simulator:**
   * Upload a protected image from Tab 1 and simulate platform transformations (**Metadata Stripping**, **JPEG Q=70**, **JPEG Q=50**, **50% Downscale Resize**, or **15% Border Crop**) to test signal survival in real time.
4. **Pseudonymous Consent Registry:**
   * Inspect the live JSON consent ledger (`consent_registry.json`), verifying that only randomized IDs, DIDs, and consent flags are retained.

---

## Reproducing the Benchmark Experiments

To reproduce the 60-run empirical evaluation reported in Section 3.5 of the technical report:

1. Place your test images (`.jpg` or `.png`) inside the `sample_images/` folder.
2. Run the batch benchmark script:

```bash
python benchmark.py
```

3. The script will apply all six conditions (`unattacked_baseline`, `metadata_strip`, `jpeg_70`, `jpeg_50`, `resize_50`, and `crop_15`) to each image, print a recovery rate summary table to the terminal, and save per-run metrics to `benchmark_results.csv`.

---

## Ethical & Privacy Notice

* **No Unauthorized Deepfakes:** This tool is strictly a defensive privacy and provenance prototype. Do not upload, process, or redistribute non-consensual synthetic media or third-party photographs without explicit consent.
* **Prototype Signing Keys:** The local ECDSA P-256 (`ES256`) certificate generated in `certs/` is self-signed for local testing and is not anchored to a commercial C2PA Certificate Authority trust list.