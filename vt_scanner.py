#!/usr/bin/env python3
"""
VirusTotal Scanner
==================
Scans a file and all hyperlinks extracted from it using the VirusTotal API.

Supported file types: PDF, DOCX, HTML, TXT, XLSX, PPTX, and more.

Usage:
    python vt_scanner.py <file_path>
    python vt_scanner.py <file_path> --json-out report.json

API key is loaded automatically from a .env file in the same directory
as this script. The .env file must contain:
    VT_API_KEY=your_actual_key_here

Requirements:
    pip install requests python-dotenv pypdf python-docx openpyxl python-pptx beautifulsoup4 lxml
"""

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlparse
import base64

# ── Load .env from the script's own directory ──────────────────────────────────
def _load_dotenv() -> None:
    """
    Parse a simple KEY=VALUE .env file without any third-party dependency.
    Falls back to python-dotenv if present.
    Variables are injected into os.environ only if not already set there,
    so a real environment variable always takes precedence.
    """
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.is_file():
        return  # no .env — that's fine, we'll error later if the key is missing

    try:
        from dotenv import load_dotenv as _ld
        _ld(dotenv_path=env_path, override=False)
        return
    except ImportError:
        pass  # python-dotenv not installed — use the built-in parser below

    with open(env_path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            # Skip blanks and comments
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key   = key.strip()
            value = value.strip().strip('"').strip("'")   # strip optional quotes
            if key and key not in os.environ:              # don't override real env vars
                os.environ[key] = value

_load_dotenv()

# ── Third-party imports ────────────────────────────────────────────────────────
try:
    import requests
except ImportError:
    sys.exit("❌  Missing 'requests'. Run: pip install requests")

# ── Optional parsers (imported lazily with helpful error messages) ─────────────
def _try_import(module, package=None):
    try:
        return __import__(module)
    except ImportError:
        return None


# ══════════════════════════════════════════════════════════════════════════════
# LINK EXTRACTION
# ══════════════════════════════════════════════════════════════════════════════

URL_REGEX = re.compile(
    r'https?://'                    # scheme
    r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|'
    r'localhost|\d{1,3}(?:\.\d{1,3}){3})'
    r'(?::\d+)?'
    r'(?:/?|[/?]\S+)',
    re.IGNORECASE,
)


def extract_links_from_text(text: str) -> set[str]:
    return set(URL_REGEX.findall(text))


def extract_links_pdf(path: str) -> set[str]:
    links: set[str] = set()
    try:
        import pypdf  # preferred
        reader = pypdf.PdfReader(path)
        for page in reader.pages:
            text = page.extract_text() or ""
            links |= extract_links_from_text(text)
            # Also grab annotated hyperlinks
            if "/Annots" in page:
                for annot in page["/Annots"]:
                    obj = annot.get_object()
                    if obj.get("/Subtype") == "/Link":
                        uri = obj.get("/A", {}).get("/URI", "")
                        if uri:
                            links.add(uri)
    except ImportError:
        try:
            import PyPDF2  # fallback
            reader = PyPDF2.PdfReader(path)
            for page in reader.pages:
                text = page.extract_text() or ""
                links |= extract_links_from_text(text)
        except ImportError:
            print("⚠️  PDF parsing requires 'pypdf' or 'PyPDF2'. Run: pip install pypdf")
    return links


def extract_links_docx(path: str) -> set[str]:
    links: set[str] = set()
    try:
        from docx import Document
        doc = Document(path)
        # Paragraph text
        for para in doc.paragraphs:
            links |= extract_links_from_text(para.text)
        # Hyperlink relationships
        for rel in doc.part.rels.values():
            if "hyperlink" in rel.reltype:
                links.add(rel.target_ref)
        # Tables
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    links |= extract_links_from_text(cell.text)
    except ImportError:
        print("⚠️  DOCX parsing requires 'python-docx'. Run: pip install python-docx")
    return links


def extract_links_xlsx(path: str) -> set[str]:
    links: set[str] = set()
    try:
        from openpyxl import load_workbook
        wb = load_workbook(path, read_only=True, data_only=True)
        for ws in wb.worksheets:
            for row in ws.iter_rows():
                for cell in row:
                    if cell.value and isinstance(cell.value, str):
                        links |= extract_links_from_text(cell.value)
                    if hasattr(cell, "hyperlink") and cell.hyperlink:
                        href = cell.hyperlink.target or ""
                        if href.startswith("http"):
                            links.add(href)
    except ImportError:
        print("⚠️  XLSX parsing requires 'openpyxl'. Run: pip install openpyxl")
    return links


def extract_links_pptx(path: str) -> set[str]:
    links: set[str] = set()
    try:
        from pptx import Presentation
        from pptx.util import Pt
        prs = Presentation(path)
        for slide in prs.slides:
            for shape in slide.shapes:
                if shape.has_text_frame:
                    for para in shape.text_frame.paragraphs:
                        for run in para.runs:
                            links |= extract_links_from_text(run.text)
                            if run.hyperlink and run.hyperlink.address:
                                links.add(run.hyperlink.address)
    except ImportError:
        print("⚠️  PPTX parsing requires 'python-pptx'. Run: pip install python-pptx")
    return links


def extract_links_html(path: str) -> set[str]:
    links: set[str] = set()
    try:
        from bs4 import BeautifulSoup
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            soup = BeautifulSoup(f, "lxml")
        for tag in soup.find_all(href=True):
            href = tag["href"]
            if href.startswith("http"):
                links.add(href)
        for tag in soup.find_all(src=True):
            src = tag["src"]
            if src.startswith("http"):
                links.add(src)
        links |= extract_links_from_text(soup.get_text())
    except ImportError:
        # Fallback: regex on raw HTML
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            links |= extract_links_from_text(f.read())
    return links


def extract_links(file_path: str) -> set[str]:
    """Dispatch to the right extractor based on file extension."""
    ext = Path(file_path).suffix.lower()
    dispatch = {
        ".pdf":  extract_links_pdf,
        ".docx": extract_links_docx,
        ".doc":  extract_links_docx,
        ".xlsx": extract_links_xlsx,
        ".xls":  extract_links_xlsx,
        ".pptx": extract_links_pptx,
        ".ppt":  extract_links_pptx,
        ".html": extract_links_html,
        ".htm":  extract_links_html,
    }
    if ext in dispatch:
        return dispatch[ext](file_path)
    # Plain text / markdown / CSV / source code — regex scan
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            return extract_links_from_text(f.read())
    except Exception as e:
        print(f"⚠️  Could not read file as text: {e}")
        return set()


# ══════════════════════════════════════════════════════════════════════════════
# VIRUSTOTAL API
# ══════════════════════════════════════════════════════════════════════════════

VT_BASE = "https://www.virustotal.com/api/v3"
POLL_INTERVAL = 15   # seconds between analysis-status polls
POLL_MAX      = 12   # maximum poll attempts (~3 min)


def _vt_headers(api_key: str) -> dict:
    return {"x-apikey": api_key, "Accept": "application/json"}


def _sha256(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def vt_get_file_report(api_key: str, sha256: str) -> dict | None:
    """Fetch an existing report by hash (avoids re-uploading known files)."""
    r = requests.get(f"{VT_BASE}/files/{sha256}", headers=_vt_headers(api_key), timeout=30)
    if r.status_code == 200:
        return r.json()
    return None


def vt_upload_file(api_key: str, file_path: str) -> str:
    """Upload a file and return the analysis ID."""
    size = os.path.getsize(file_path)
    if size > 32 * 1024 * 1024:
        # Files > 32 MB need an upload URL
        r = requests.get(f"{VT_BASE}/files/upload_url", headers=_vt_headers(api_key), timeout=30)
        r.raise_for_status()
        upload_url = r.json()["data"]
    else:
        upload_url = f"{VT_BASE}/files"

    with open(file_path, "rb") as fh:
        r = requests.post(
            upload_url,
            headers=_vt_headers(api_key),
            files={"file": (Path(file_path).name, fh)},
            timeout=120,
        )
    r.raise_for_status()
    return r.json()["data"]["id"]


def vt_poll_analysis(api_key: str, analysis_id: str) -> dict:
    """Poll until analysis is complete; return the attributes dict."""
    for attempt in range(1, POLL_MAX + 1):
        r = requests.get(
            f"{VT_BASE}/analyses/{analysis_id}",
            headers=_vt_headers(api_key),
            timeout=30,
        )
        r.raise_for_status()
        data = r.json()["data"]
        status = data["attributes"]["status"]
        if status == "completed":
            return data["attributes"]
        print(f"   ⏳  Analysis in progress ({attempt}/{POLL_MAX}) …")
        time.sleep(POLL_INTERVAL)
    raise TimeoutError("Analysis did not complete in time. Try again later.")


def vt_scan_file(api_key: str, file_path: str) -> dict:
    """Return the stats dict for a file scan."""
    print(f"\n📂  Scanning file: {Path(file_path).name}")
    sha = _sha256(file_path)
    print(f"   SHA-256: {sha}")

    report = vt_get_file_report(api_key, sha)
    if report:
        print("   ✅  Found existing report (no re-upload needed).")
        return report["data"]["attributes"]["last_analysis_stats"]

    print("   ⬆️   Uploading file to VirusTotal …")
    analysis_id = vt_upload_file(api_key, file_path)
    attrs = vt_poll_analysis(api_key, analysis_id)
    return attrs["stats"]


def vt_scan_url(api_key: str, url: str) -> dict:
    """Submit a URL and return its stats dict."""
    # Encode URL in base64url (no padding) per VT v3 spec
    url_id = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()

    # Check if we already have a report
    r = requests.get(f"{VT_BASE}/urls/{url_id}", headers=_vt_headers(api_key), timeout=30)
    if r.status_code == 200:
        data = r.json()["data"]["attributes"]
        return data.get("last_analysis_stats", {})

    # Submit for analysis
    r = requests.post(
        f"{VT_BASE}/urls",
        headers=_vt_headers(api_key),
        data={"url": url},
        timeout=30,
    )
    r.raise_for_status()
    analysis_id = r.json()["data"]["id"]
    attrs = vt_poll_analysis(api_key, analysis_id)
    return attrs.get("stats", {})


# ══════════════════════════════════════════════════════════════════════════════
# REPORTING
# ══════════════════════════════════════════════════════════════════════════════

def _verdict(stats: dict) -> tuple[str, str]:
    """Return (emoji, label) for a stats dict."""
    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    if malicious > 0:
        return "🔴", f"MALICIOUS  ({malicious} engines)"
    if suspicious > 0:
        return "🟡", f"SUSPICIOUS ({suspicious} engines)"
    return "🟢", "CLEAN"


def _bar(stats: dict) -> str:
    total      = sum(stats.values())
    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0) + stats.get("undetected", 0)
    if total == 0:
        return "No data"
    return (
        f"malicious={malicious}  suspicious={suspicious}  "
        f"harmless/undetected={harmless}  total={total}"
    )


def print_report(
    file_path: str,
    file_stats: dict,
    url_results: list[tuple[str, dict | str]],
) -> None:
    sep = "═" * 72

    print(f"\n{sep}")
    print("  VIRUSTOTAL SCAN REPORT")
    print(f"  File: {Path(file_path).name}")
    print(f"  Date: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}")
    print(sep)

    # ── File ──────────────────────────────────────────────────────────────────
    emoji, label = _verdict(file_stats)
    print(f"\n{emoji}  FILE  →  {label}")
    print(f"   {_bar(file_stats)}")

    # ── URLs ──────────────────────────────────────────────────────────────────
    if url_results:
        print(f"\n{'─'*72}")
        print(f"  HYPERLINKS FOUND: {len(url_results)}")
        print(f"{'─'*72}")

        clean_count     = 0
        suspicious_count = 0
        malicious_count  = 0

        for url, result in url_results:
            short = url if len(url) <= 70 else url[:67] + "…"
            if isinstance(result, str):
                # result is an error message
                print(f"\n⚪  {short}")
                print(f"   ERROR: {result}")
            else:
                emoji, label = _verdict(result)
                print(f"\n{emoji}  {short}")
                print(f"   {label}  |  {_bar(result)}")
                if result.get("malicious", 0):
                    malicious_count += 1
                elif result.get("suspicious", 0):
                    suspicious_count += 1
                else:
                    clean_count += 1

        # Summary table
        print(f"\n{'─'*72}")
        print("  URL SUMMARY")
        print(f"{'─'*72}")
        print(f"  🟢  Clean      : {clean_count}")
        print(f"  🟡  Suspicious : {suspicious_count}")
        print(f"  🔴  Malicious  : {malicious_count}")
        print(f"  ⚪  Errors     : {len(url_results) - clean_count - suspicious_count - malicious_count}")
    else:
        print("\n  No hyperlinks found in the file.")

    print(f"\n{sep}\n")


def save_json_report(
    file_path: str,
    file_stats: dict,
    url_results: list[tuple[str, dict | str]],
    out_path: str,
) -> None:
    report = {
        "scanned_file": str(Path(file_path).resolve()),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "file_scan": file_stats,
        "url_scans": [
            {"url": u, "result": r if isinstance(r, dict) else {"error": r}}
            for u, r in url_results
        ],
    }
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"💾  JSON report saved → {out_path}")


# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scan a file and its hyperlinks with VirusTotal."
    )
    parser.add_argument("file", help="Path to the file to scan")
    parser.add_argument(
        "--json-out", "-o",
        default="",
        help="Optional path to save a JSON report (e.g. report.json)",
    )
    parser.add_argument(
        "--url-limit", "-l",
        type=int,
        default=20,
        help="Max number of URLs to scan (default: 20, to stay within free API limits)",
    )
    parser.add_argument(
        "--skip-file-scan",
        action="store_true",
        help="Skip scanning the file itself and only scan URLs",
    )
    args = parser.parse_args()

    # ── Load API key (injected from .env at module startup) ───────────────────
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        env_path = Path(__file__).resolve().parent / ".env"
        sys.exit(
            "❌  VT_API_KEY not found.\n"
            f"    Create a file called  .env  in the same folder as this script:\n"
            f"      {env_path}\n\n"
            "    Add this single line to it (no quotes needed):\n"
            "      VT_API_KEY=your_actual_key_here\n\n"
            "    Get a free key at https://www.virustotal.com/gui/join-us"
        )

    # ── Validate file path ────────────────────────────────────────────────────
    if not os.path.isfile(args.file):
        sys.exit(f"❌  File not found: {args.file}")

    # ── Extract links ─────────────────────────────────────────────────────────
    print(f"\n🔍  Extracting hyperlinks from: {args.file}")
    links = extract_links(args.file)
    print(f"   Found {len(links)} unique URL(s).")

    if len(links) > args.url_limit:
        print(f"   ⚠️   Limiting to {args.url_limit} URLs (use --url-limit to change).")
        links = set(list(links)[: args.url_limit])

    # ── Scan file ─────────────────────────────────────────────────────────────
    file_stats: dict = {}
    if not args.skip_file_scan:
        try:
            file_stats = vt_scan_file(api_key, args.file)
        except requests.HTTPError as e:
            print(f"   ❌  File scan failed: {e}")
            file_stats = {}
    else:
        print("\n⏭️   Skipping file scan (--skip-file-scan).")

    # ── Scan URLs ──────────────────────────────────────────────────────────────
    url_results: list[tuple[str, dict | str]] = []
    if links:
        print(f"\n🌐  Scanning {len(links)} URL(s) …")
        for i, url in enumerate(sorted(links), 1):
            short = url if len(url) <= 60 else url[:57] + "…"
            print(f"   [{i}/{len(links)}] {short}")
            try:
                stats = vt_scan_url(api_key, url)
                url_results.append((url, stats))
                # Free tier: 4 requests/min — add a small delay
                time.sleep(16)
            except requests.HTTPError as e:
                url_results.append((url, f"HTTP {e.response.status_code}: {e.response.text[:120]}"))
            except Exception as e:
                url_results.append((url, str(e)))

    # ── Report ─────────────────────────────────────────────────────────────────
    print_report(args.file, file_stats, url_results)

    if args.json_out:
        save_json_report(args.file, file_stats, url_results, args.json_out)


if __name__ == "__main__":
    main()
