<div align="center">

# Satark

**100% Offline, On-Device Indian Scam Message Detector for Laptop & Mobile PWA**

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)
![ONNX Runtime](https://img.shields.io/badge/ONNX_Runtime-INT8_CPU-005CED?style=flat-square&logo=onnx&logoColor=white)
![React 19](https://img.shields.io/badge/React_19_%C2%B7_Vite_6-111111?style=flat-square&logo=react&logoColor=61DAFB)
![Offline](https://img.shields.io/badge/Network-0_Sockets_%C2%B7_0_Bytes-047857?style=flat-square)
![TinyVerse](https://img.shields.io/badge/TinyVerse_Finals-TV004-B45309?style=flat-square)

[Overview](#overview) · [Screenshots](#screenshots) · [Architecture](#architecture) · [Benchmarks](#verified-benchmarks-gates-g1g15) · [Quickstart](#quickstart) · [Layout](#repository-layout)

<br />

<img src="./docs/screenshots/hero-scam-verdict.png" alt="Satark — Hinglish KYC Scam Verdict and SMS Bubble Inspector" width="100%" />

</div>

---

## Overview

**Satark** detects Indian SMS and WhatsApp scams **100% offline on CPU** across both **Laptop** (`FastAPI` + `ONNX Runtime`) and **Mobile** (`Offline PWA` via `Service Worker`), built for **TinyVerse Finals — Problem Statement 1 (`TV004`)**.

Instead of a black-box spam score, every scan returns a calibrated `SCAM` / `SAFE` verdict with certainty percentage, 5-class scam categorisation (`KYC/Bank`, `Lottery/Prize`, `Loan/Credit`, `Job/Investment`, `Other`), a **4-Pillar Social-Engineering X-Ray**, `upi://pay` payload decoding, and a PII-redacted **1930 / Chakshu** report draft.

- **Adversarial & Indic Phonetic Normalisation:** Strips zero-width/bidi characters, folds Cyrillic/Greek homoglyphs, collapses spaced tokens (`K.Y.C` → `kyc`), decodes token-level leetspeak (`l04n` → `loan`) while protecting URLs, emails, UPI VPAs, and Indian vehicle plates, and canonicalises Hinglish tokens.
- **35 Indian Forensic Signals:** Extracts TRAI DLT header checks, `.bank.in` / official Indian domain verification (excluding abusable user-hosted forms), brand-domain mismatch, `upi://pay` collect-request traps, `.apk` sideloading lures, AnyDesk/TeamViewer remote-access traps, Punycode (`xn--`), and anti-fraud OTP counter-signals.
- **Dual-Mode + 1:1 Offline PWA Parity:** Ships with a `0.25 MB` Lite Fallback engine ready immediately after `git clone`, an optional `118 MB` INT8 MiniLM + LightGBM Full ONNX Hybrid stack, and an exact `0.57 MB` pure-JS Offline PWA port (`max Δ = 0.0000` across 100 parity samples) with Android `share_target` support.
- **Windows Clipboard Guardian & CLI:** Optional local SSE clipboard watcher (`src/satark/clipboard.py`) for real-time desktop alerts and a scriptable JSON/text CLI (`cli.py`).

---

## Screenshots

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/forensic-xray-upi.png" alt="Satark — Highlighted Scam Signals and Decoded upi://pay Payload" width="100%" />
      <p align="center"><b>Signal Inspector &amp; UPI Payload Decoder</b><br />Highlights trigger spans inline, decodes <code>upi://pay</code> payee VPAs and amounts, and flags collect-request traps alongside a ready-to-copy 1930/Chakshu draft.</p>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/safe-dlt-verdict.png" alt="Satark — Genuine TRAI DLT Bank Alert SAFE Verdict" width="100%" />
      <p align="center"><b>TRAI DLT Safe Counter-Signals</b><br />Recognises registered Indian banking headers (e.g. <code>VM-HDFCBK-S</code>) and official domains to maintain 0.0%–0.33% hard-negative false positives.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/benchmarks-view.png" alt="Satark — Lab Mode Gates G1 to G15 Telemetry" width="100%" />
      <p align="center"><b>Lab Mode &amp; Gate Telemetry</b><br />Built-in evaluator view surfacing held-out F1, hard-negative FPR, ECE/Brier calibration, CPU latency, and blind generalisation gates G1–G15.</p>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="./docs/screenshots/mobile-pwa.png" alt="Satark — Offline Mobile PWA Scanner and Verdict" width="260" />
      <p align="center"><b>Offline Mobile PWA</b><br />Installable Service Worker web app with Android <code>share_target</code> integration and identical 1:1 JS inference.</p>
    </td>
  </tr>
</table>

---

## Architecture

```mermaid
flowchart TD
    IN["Raw SMS / WhatsApp Text + Optional Sender ID"] --> L1["Layer 1: Normaliser & 35 Indian Forensics (normalizer.py, forensics.py)"]
    L1 -->|"Full ONNX Hybrid"| M1["INT8 MiniLM-L12-v2 + Char/Word TF-IDF + 35 Forensics -> Platt LR + LightGBM"]
    L1 -->|"Lite Fallback (0.25 MB)"| M2["Char/Word TF-IDF + 35 Forensics -> Platt-Calibrated LR"]
    L1 -->|"Offline Mobile PWA (0.57 MB)"| M3["1:1 JS Engine Port + Service Worker + share_target (localEngine.js)"]
    M1 --> OUT["Calibrated Verdict, 5-Class Category, 4-Pillar X-Ray, UPI Decoder & 1930 Draft"]
    M2 --> OUT
    M3 --> OUT
    OUT --> UI["Layer 3: Swiss Editorial UI (React 19) · Clipboard Guardian · CLI"]
```

1. **Layer 1 — Adversarial & Indic Phonetic Normaliser (`src/satark/normalizer.py`) + 35 Indian Forensics (`src/satark/forensics.py`)**: Unicode `NFKC`, zero-width/bidi stripping, homoglyph folding, spaced-token collapsing, protected-span leetspeak decoding, Hinglish canonicalisation, and deterministic 35-feature vector `f[0..34]`.
2. **Layer 2 — Dual-Mode Calibrated ML Engine (`src/satark/backbone.py`, `src/satark/engine.py`)**:
   - **Full ONNX Hybrid (`full_onnx_hybrid`)**: Frozen `paraphrase-multilingual-MiniLM-L12-v2` INT8 ONNX (`max_length=128`, 384-d mean-pooled) + Char(3–5)/Word(1–2) TF-IDF + 35 scaled forensics → sample-weight-balanced, Platt-calibrated Logistic Regression + LightGBM stacking (`n_jobs=1`) + Shannon-entropy OOD routing to `Other`.
   - **Lite Fallback (`lite_fallback`, `0.25 MB` in `models/lite/`)**: Platt-calibrated Logistic Regression on TF-IDF + 35 forensics; runs immediately after `git clone` with zero downloads.
   - **Offline Mobile PWA (`pwa_js`, `0.57 MB` `frontend/public/model_bundle.js`)**: Exact 1:1 JS port (`frontend/src/engine/localEngine.js`) cached via Service Worker.
3. **Layer 3 — Swiss Editorial UI (`frontend/`) + Windows Clipboard Guardian (`src/satark/clipboard.py`) + CLI (`cli.py`)**.

---

## Verified Benchmarks (Gates G1–G15)

Trained with template-skeleton `GroupShuffleSplit` (zero template leakage across `train` / `val` / `test_unseen`), sample-weight-aware class balancing, regularised Platt calibration, and zero hardcoded post-hoc probability overrides. Values below are synced with [`models/lite/benchmarks_summary.json`](models/lite/benchmarks_summary.json):

> [!NOTE]
> **Headline Full ONNX Hybrid Results:** `0.9755` Unseen F1 · `0.0%` TRAI DLT Hard-Negative FPR (`0/300`) · `1.0000` Adversarial Recall · `0.0080` ECE · `23.73 ms` median CPU latency · `0 sockets, 0 bytes` network egress.

| Gate | Metric | Full ONNX Hybrid | Lite Fallback / PWA | Target |
| :--- | :--- | :---: | :---: | :---: |
| **G1** | Unseen Binary F1 (`test_unseen.csv`, 2,564 msgs) | **0.9755** (P=0.9887, R=0.9626) | **0.9538** (P=0.9792, R=0.9297) | ≥ 0.94 |
| **G2** | Hard-Negative TRAI DLT Safe FPR (`test_hard_negatives.csv`) | **0.0%** (0/300) | **0.33%** (1/300) | ≤ 2.0% |
| **G3** | 5-Class Category Macro-F1 (`test_unseen.csv`) | **0.9669** | **0.9622** | ≥ 0.88 |
| **G4** | Adversarial & Obfuscated Recall (`test_adversarial.csv`) | **1.0000** | **1.0000** | ≥ 0.90 |
| **G5** | Calibration (`ECE` / `Brier Score`) | **0.0080** / **0.0080** | **0.0090** / **0.0132** | ≤ 0.06 / ≤ 0.08 |
| **G6** | Median CPU Latency | **23.73 ms** | **6.68 ms** | < 80 ms / < 10 ms |
| **G7** | Python Lite vs PWA JS Parity (100 samples) | — | **max Δ = 0.0000**, 0 mismatches | < 0.005 |
| **G8** | Subprocess Zero-Network Audit (`tests/verify_offline.py`) | **0 sockets, 0 bytes** | **0 sockets, 0 bytes** | 0 sockets / 0 bytes |
| **G9** | GitHub Packaging (`< 100 MB` files, zero CDN in `frontend/dist/`) | **Pass** | **Pass** | Pass |
| **G10** | Held-Out Real-World Indian Stress (`test_realworld_stress.csv`, 50 msgs) | **100.0%** (50/50) | **100.0%** (50/50) | ≥ 92.0% |
| **G11** | Blind OOD Safe FPR (`test_ood_safe.csv`, 31 msgs) | **0.0%** (0/31) | **0.0%** (0/31) | ≤ 5.0% |
| **G12** | Headerless Transactional & Promo FPR (`test_transactional_safe.csv`, 25 msgs) | **0.0%** (0/25) | **0.0%** (0/25) | ≤ 4.0% |
| **G13** | Blind Multilingual + Novel Scam + Tricky Safe (`test_blind_multilingual.csv`, 24 msgs) | **100.0%** (24/24) | **100.0%** (24/24) | ≥ 92.0% |
| **G14** | Blind Commercial Ads Safe FPR (`test_ads_safe.csv`, 20 msgs) | **0.0%** (0/20) | **0.0%** (0/20) | ≤ 5.0% |
| **G15** | Strictly Blind Real-World Generalisation (`test_blind_generalization.csv`, 50 msgs) | **0.9804 F1** (98% Acc, 96.15% P, 100% R, 4.0% FPR) | **0.9167 F1** (92% Acc, 95.65% P, 88% R, 4.0% FPR) | ≥ 0.85 F1 |

---

## Quickstart

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. (Optional) Fetch the 118 MB INT8 ONNX Backbone
> Without this step, Satark runs immediately in `lite_fallback` mode using the committed `0.25 MB` weights in [`models/lite/`](models/lite).
```bash
python scripts/fetch_backbone.py
```

### 3. Run Laptop UI & API (`http://127.0.0.1:8000`)
```bash
run.bat
# or:
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

### 4. CLI Usage
```bash
python cli.py "VM-SBIKYC: Aapka SBI khata band hoga! Update at bit.ly/sbi-kyc"
python cli.py "VM-SBIKYC: Aapka SBI khata band hoga! Update at bit.ly/sbi-kyc" --json
```

### 5. Airplane-Mode & Verification Suite
```bash
python tests/verify_offline.py --json
node tests/test_pwa_parity.mjs
pytest tests/test_edge_cases.py -v
```

---

<details>
<summary><b>Repository Layout</b></summary>

```text
Satark/
├── app.py                  # FastAPI server + static frontend host + SSE clipboard stream
├── cli.py                  # Command-line scam scanner (--json supported)
├── run.bat                 # Windows one-click launcher
├── requirements.txt        # Python dependencies
├── src/satark/
│   ├── normalizer.py       # Adversarial, homoglyph, leetspeak & Hinglish normaliser
│   ├── forensics.py        # 35 Indian forensic signals & upi://pay decoder
│   ├── backbone.py         # INT8 MiniLM ONNX feature extractor
│   ├── engine.py           # Dual-mode calibrated inference & 1930 draft generator
│   ├── mutator.py          # Red-team adversarial mutator
│   ├── redact.py           # PII redaction for 1930/Chakshu drafts
│   └── clipboard.py        # Windows Clipboard Guardian watcher
├── scripts/
│   ├── fetch_backbone.py   # Downloads 118 MB INT8 ONNX backbone
│   ├── build_dataset.py    # Leak-free dataset builder
│   ├── train.py            # Calibration & model training pipeline
│   ├── export_pwa.py       # Exports 1:1 JS model bundle for PWA
│   └── evaluate.py         # Gate G1–G15 benchmark suite
├── models/
│   ├── lite/               # Committed < 4 MB Lite weights + benchmarks_summary.json
│   └── onnx/               # Gitignored 118 MB INT8 MiniLM ONNX backbone + full heads
├── frontend/               # React 19 + Vite 6 + Tailwind CSS v4 + Offline PWA
├── tests/                  # verify_offline.py, test_pwa_parity.mjs, test_edge_cases.py
└── docs/screenshots/       # README UI & benchmark screenshots
```

</details>

<details>
<summary><b>Attribution &amp; Credits</b></summary>

- **Datasets**:
  - UCI SMS Spam Collection (Almeida & Gómez Hidalgo, 2012) — weighted `0.35` for Stage A binary only.
  - Hugging Face SMS datasets: `Deysi/spam-detection-dataset`, `anmolshrivastav/scam-ham-india`.
  - Curated 2025–26 Indian 5-class scam, modern social-engineering, and TRAI DLT hard-negative evaluation suites.
- **Pretrained Model**:
  - `onnx-community/paraphrase-multilingual-MiniLM-L12-v2-ONNX` (`model_quantized.onnx`, Apache-2.0 / Sentence-Transformers).
- **Libraries**:
  - `onnxruntime`, `tokenizers`, `scikit-learn`, `lightgbm`, `fastapi`, `uvicorn`, `huggingface_hub`, `numpy`, `scipy`, `joblib`, `pandas`, `pydantic`, `pytest`, `httpx`, `react`, `vite`, `tailwindcss`, `lucide-react`.

</details>
