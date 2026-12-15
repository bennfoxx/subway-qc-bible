# Subway QC Bible & Post-Production Hub

Password-gated static web hub for Subway post-production QC standards, ratio placement guides, finishing & slating specs, interactive pre-ship checklists, built-in Markdown SOP viewer, and searchable asset/spot/Premiere databases.

- **Security:** All project data, Frame.io deep-links, deliverables URLs, passwords, Markdown documents, and visual placement boards are encrypted at rest inside `assets/vault-core.enc.json` and `assets/vault-guides.enc.json` using **AES-256-GCM** (`PBKDF2-HMAC-SHA256`, 210,000 iterations) and decrypted strictly in-browser via Web Crypto API.
- **Rebuild encrypted bundles:**
  ```bash
  SUBWAY_QC_PASSWORD='<password>' python3 scripts/build_bible.py
  ```
