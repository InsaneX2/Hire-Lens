# Fake Internship & Job Verifier — Team Innovexa

A fast, deterministic, zero-login web application that audits internship and job offers (text, email/message links, and PDF offer letters) using verifiable rules and live network lookups—with zero LLM guesswork.

Built for the **S.I.T. Sitamarhi Tech Fest Ideathon** (Sitamarhi, Bihar, India).

---

## Features

- **4-Layer Deterministic Forensic Engine** (`forensics.js`):
  1. **Domain & Link Forensics**: Queries `rdap.org` for domain registration age, checks live DNS `MX` + `A` records (`dns/promises`), performs an SSRF-safe live HTTP/TLS probe (`redirect: "manual"`, cross-domain redirect & certificate error detection), and evaluates word-agnostic link heuristics (Shannon entropy, multi-hyphenated hostnames, deep subdomains, punycode/IDN homographs, raw IPs, URL shorteners, non-standard ports, and reserved test TLDs).
  2. **Company Identity (CIN / GSTIN)**: Extracts and validates Indian Corporate Identification Numbers (`CIN`) and 15-digit `GSTIN` structure and state codes (`01–38`).
  3. **Fee & UPI Trap Scanner**: Detects upfront fee demands (with zero-fee/negation guards), personal UPI handles (`@ybl`, `@okaxis`, `@okicici`, `@okhdfcbank`, `@paytm`, `@ibl`, `@axl`), and urgency coercion tactics.
  4. **Plain Trust Score Verdict (`0–100`)**:
     - `80–100`: **VERIFIED**
     - `45–79`: **SUSPICIOUS — VERIFY MANUALLY**
     - `0–44`: **HIGH-RISK SCAM**
- **Three Input Modes**: Paste Offer/Email/WhatsApp Text, **Link / URL Verification**, and in-memory **PDF Upload** (`pdf-parse`, max `4 MB`).
- **Home Overview & Scanner Flow**: Opens with an editorial overview of the 4-layer engine, official verification/reporting portals (`cybercrime.gov.in`, `mca.gov.in`, `services.gst.gov.in`, `sancharsaathi.gov.in`), and FAQs, with a clear **Get Started** transition to the Scanner.
- **Offline-Safe Stage Demo Mode**: 3 built-in demo presets (`Legit`, `Early Startup`, `Fake Scam Offer`) with cached RDAP/DNS snapshots and a client-side fallback.
- **Security & Privacy Hardened**:
  - Zero cookies, zero analytics trackers, zero database storage (in-memory only).
  - Explicit DPDPA 2023 form consent checkbox before custom audits.
  - Security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`).
  - SSRF protection blocking private, loopback, and cloud metadata IPs.
  - Tiered per-IP rate limiting (`60/min` general API, `20/min` audits, `5/min` PDF uploads, max `2` concurrent PDF uploads per IP).
- **Legal & Policy Pages**: Dedicated `privacy.html`, `terms.html`, `cookies.html`, and `refund.html` pages.
- **Light / Dark Theme**: Saffron, White, and India Green editorial theme with an icon-only top-right Light/Dark toggle.

---

## Tech Stack

- **Backend**: Node.js + Express (`express`, `multer`, `pdf-parse`, built-in `fetch()` & `dns/promises`)
- **Frontend**: Semantic HTML5, locally compiled Tailwind CSS (`input.css` → `public/output.css`), Vanilla JavaScript (`public/app.js`)
- **Deployment**: Ready for **Vercel** (`vercel.json` & `.vercelignore` included)

---

## Project Structure

```text
├── server.js            # Express app, security headers, rate limiting, API routes
├── forensics.js         # 4-layer deterministic forensic & real-time link engine
├── demoData.js          # 3 illustrative demo presets + offline cached RDAP/DNS intel
├── input.css            # Tailwind CSS source + dark mode overrides
├── tailwind.config.js   # Theme palette & typography config
├── vercel.json          # Vercel serverless routing config
├── .vercelignore        # Excludes docs/, PDFs, node_modules from deployment
├── package.json
└── public/
    ├── index.html       # Home overview + 3-mode Forensic Scanner UI
    ├── app.js           # Client-side logic, animations, offline fallback
    ├── output.css       # Locally compiled Tailwind CSS
    ├── theme.js         # Shared light/dark toggle for legal pages
    ├── privacy.html     # Privacy Policy (DPDPA 2023)
    ├── terms.html       # Terms & Conditions
    ├── cookies.html     # Cookie & Zero-Tracking Policy
    └── refund.html      # Refund Policy
```

---

## Run Locally

```bash
npm install
npm run build:css
node server.js
```

Open `http://localhost:3000` in your browser.

---

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health check (`{ status: "ok", mode: "deterministic" }`) |
| `GET` | `/api/demos` | Returns the 3 built-in demo presets |
| `POST` | `/api/audit` | Accepts `{ text, offer_url?, sender_email?, company_url? }` |
| `POST` | `/api/audit-pdf` | Multipart upload (`file`, max `4 MB`, `.pdf`) |

---

## Deploy to Vercel

1. Push this repository to GitHub.
2. Import the repository in **Vercel** and click **Deploy**.
3. To connect a custom domain (e.g., `ola.cv`), go to **Settings → Domains** in Vercel and add the `A` / `CNAME` DNS records provided in your domain registrar's DNS panel.

---

## Disclaimer

This tool is an independent **educational student prototype** by **Team Innovexa** and provides deterministic, informational risk indicators only. It is not legal advice, not affiliated with any government agency, and a high score does not guarantee an offer is genuine. Always verify offers independently before sharing personal documents or paying fees.
