# AegisOS Documented Datasets

All three detection engines in AegisOS are trained offline using **real, peer-reviewed, publicly available datasets** from the UCI Machine Learning Repository (zero synthetic accuracy claims):

1. **Component A — Phishing URL Detection**
   - **Dataset:** UCI PhiUSIIL Phishing URL Dataset (UCI ID `967`)
   - **URL:** `https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset`
   - **How used:** We extract **only lexical/structural features directly from the raw `URL` string** (length, digit/symbol ratios, subdomain depth, IP-in-host, suspicious tokens, Shannon entropy, HTTPS scheme, etc.). We intentionally **exclude** HTML/DOM/network-fetched columns so there is zero train-serve mismatch when `AegisSecurityService` inspects a URL offline via Binder IPC.

2. **Component B — SMS Phishing / Spam Detection**
   - **Dataset:** UCI SMS Spam Collection (UCI ID `228`)
   - **URL:** `https://archive.ics.uci.edu/dataset/228/sms+spam+collection`
   - **How used:** 5,574 real labeled SMS messages (`ham` vs `spam`) tokenized into unigram/bigram TF-IDF features + structural phishing indicators (embedded URLs, phone/short-code patterns, urgency/financial keyword signals) trained with Logistic Regression and evaluated on a held-out stratified test split.

3. **Component C — Android Application Risk Analysis**
   - **Dataset:** UCI NATICUSdroid (Android Permissions) Dataset (UCI ID `722`)
   - **URL:** `https://archive.ics.uci.edu/dataset/722/naticusdroid+android+permissions`
   - **How used:** ~29,000+ Android apps labeled benign vs. malware across Android permission features (`android.permission.*`), directly matching what `AegisSecurityService` inspects via Android's `PackageManager` API.

## Reproducing Locally

```powershell
ml\.venv\Scripts\python.exe ml\datasets\download_datasets.py
```

Raw datasets are stored in `ml/datasets/raw/` (gitignored to keep the repository lightweight).
