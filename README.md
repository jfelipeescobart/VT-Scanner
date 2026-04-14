# VirusTotal Scanner — Setup & Usage Guide

## What the script does

`vt_scanner.py` takes any file (PDF, DOCX, XLSX, PPTX, HTML, TXT, and more),
extracts every hyperlink embedded in it, and sends both the file itself and all
the links to VirusTotal's API. It then prints a colour-coded report showing
which items are **clean**, **suspicious**, or **malicious**.

---

## Prerequisites

- Python 3.10 or newer
- A free VirusTotal account (for your API key)
- An internet connection

---

## Step 1 — Get your VirusTotal API key

1. Go to <https://www.virustotal.com/gui/join-us> and create a free account.
2. After signing in, click your **profile avatar** (top-right corner).
3. Select **API Key** from the menu.
4. Copy the key — it looks like a long string of letters and numbers.

> The free tier allows **4 requests per minute** and **500 requests per day**.
> The script automatically adds a 16-second pause between URL scans to stay within this limit.

---

## Step 2 — Set up the folder

Create a dedicated folder for the scanner, for example:

```
~/vt-scanner/
```

Place these two files inside it:

```
~/vt-scanner/
├── vt_scanner.py      ← the script
└── .env               ← your API key (you'll create this next)
```

> **Note:** On macOS and Linux, files that start with a `.` are hidden by
> default. You can still create and edit them normally from the terminal.
> On Windows, Windows Explorer may warn you when naming a file starting with `.` —
> just confirm and proceed.

---

## Step 3 — Create your `.env` file

In the `~/vt-scanner/` folder, create a plain text file named exactly **`.env`**
(no other extension) with this content:

```
VT_API_KEY=paste_your_key_here
```

Replace `paste_your_key_here` with the key you copied in Step 1.
No quotes, no spaces around the `=`.

A `.env.template` file is provided as a starting point — you can copy and
rename it:

```bash
# macOS / Linux
cp .env.template .env

# Windows (Command Prompt)
copy .env.template .env
```

Then open `.env` in any text editor and replace the placeholder with your real key.

---

## Step 4 — Install Python dependencies

Open a terminal, navigate to the folder, and run:

```bash
pip install requests python-dotenv pypdf python-docx openpyxl python-pptx beautifulsoup4 lxml
```

> If you use Python virtual environments (recommended), activate yours first:
>
> ```bash
> python -m venv venv
> source venv/bin/activate      # macOS / Linux
> venv\Scripts\activate         # Windows
> pip install requests python-dotenv pypdf python-docx openpyxl python-pptx beautifulsoup4 lxml
> ```

All packages except `python-dotenv` are optional — the script gracefully skips
any file type whose library is missing and tells you exactly what to install.
`python-dotenv` is also optional: the script has a built-in `.env` parser that
works without it.

---

## Step 5 — Run the scanner

Navigate to the folder in your terminal:

```bash
cd ~/vt-scanner
```

### Basic scan

```bash
python vt_scanner.py /path/to/your/file.pdf
```

### Save a JSON report as well

```bash
python vt_scanner.py /path/to/your/file.pdf --json-out report.json
```

### Scan more than 20 URLs (default cap)

```bash
python vt_scanner.py /path/to/your/file.pdf --url-limit 50
```

### Skip scanning the file itself (URLs only)

```bash
python vt_scanner.py /path/to/your/file.pdf --skip-file-scan
```

### All options at once

```bash
python vt_scanner.py /path/to/your/file.pdf \
    --json-out report.json \
    --url-limit 30 \
    --skip-file-scan
```

---

## Reading the report

```
════════════════════════════════════════════════════════════════════════
  VIRUSTOTAL SCAN REPORT
  File: suspicious_invoice.pdf
  Date: 2025-04-14 10:22:01 UTC
════════════════════════════════════════════════════════════════════════

🟢  FILE  →  CLEAN
   malicious=0  suspicious=0  harmless/undetected=72  total=72

────────────────────────────────────────────────────────────────────────
  HYPERLINKS FOUND: 3
────────────────────────────────────────────────────────────────────────

🟢  https://www.example.com
   CLEAN  |  malicious=0  suspicious=0  harmless/undetected=85  total=85

🔴  http://malware-example.xyz/payload
   MALICIOUS  (14 engines)  |  malicious=14  suspicious=2  ...

🟡  https://slightly-odd-domain.net
   SUSPICIOUS (3 engines)  |  malicious=0  suspicious=3  ...

────────────────────────────────────────────────────────────────────────
  URL SUMMARY
────────────────────────────────────────────────────────────────────────
  🟢  Clean      : 1
  🟡  Suspicious : 1
  🔴  Malicious  : 1
  ⚪  Errors     : 0
```

| Icon | Meaning |
|------|---------|
| 🟢   | No engines flagged it |
| 🟡   | 1 or more engines marked it suspicious |
| 🔴   | 1 or more engines marked it malicious |
| ⚪   | API error or network issue for that item |

---

## Supported file types

| Extension | How links are extracted |
|-----------|------------------------|
| `.pdf` | Text content + embedded link annotations |
| `.docx` / `.doc` | Paragraph text + hyperlink relationships |
| `.xlsx` / `.xls` | Cell values + cell hyperlinks |
| `.pptx` / `.ppt` | Shape text + run hyperlinks |
| `.html` / `.htm` | `href`/`src` attributes + regex scan |
| `.txt`, `.md`, `.csv`, source code | Regex scan of raw text |

---

## Troubleshooting

**"VT_API_KEY not found"**
Your `.env` file is missing or in the wrong folder. It must be in the **same
folder as `vt_scanner.py`**, not the folder where you're running the command from.

**"File not found"**
Pass the full path to the file, or `cd` into the folder containing it.

**HTTP 429 errors**
You've exceeded the free-tier rate limit. The script already waits 16 seconds
between URL requests. If you're hitting 429 on the file upload, wait a minute and retry.

**"⚠️ PDF parsing requires 'pypdf'"**
Run `pip install pypdf` and try again.

**Scan takes a long time**
Each URL requires at least one API round-trip plus a 16-second cooldown.
20 URLs ≈ 6–8 minutes. Reduce `--url-limit` for faster results.
