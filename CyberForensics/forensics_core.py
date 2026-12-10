"""
forensics_core.py
=================
The "engine" of the Cybercrime Digital Forensics Toolkit.

Every forensic feature lives here as a simple function, so that BOTH the
command-line program (main.py) and the web app (app.py) can reuse them.

Features in this file:
    1. Hash calculation (MD5, SHA-1, SHA-256)  -> proves evidence is untouched
    2. Metadata extraction (size, dates, type) -> describes the evidence
    3. File signature check (magic bytes)       -> catches disguised files
    4. Suspicious keyword search                -> finds incriminating text
    5. Log analysis (brute-force detection)     -> finds attackers in logs
    6. Chain of custody                         -> records who handled what
    7. Integrity verification                   -> detects tampering
    8. Report generation                        -> writes a case report

Only Python's built-in (standard) library is used here, so no installs are
needed for this file.
"""

# ---------------------------------------------------------------------------
# SECTION 0: Imports
# ---------------------------------------------------------------------------
import hashlib        # creates MD5 / SHA hashes
import os             # file sizes, paths, timestamps
import re             # regular expressions (pattern matching in logs)
import json           # saving the chain-of-custody records
import datetime       # dates and times
from collections import Counter   # easy counting (e.g. failed logins per IP)

# Folder where reports and the custody log are saved
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
CUSTODY_FILE = os.path.join(REPORTS_DIR, "chain_of_custody.json")

os.makedirs(REPORTS_DIR, exist_ok=True)   # create the folder if missing


# ---------------------------------------------------------------------------
# SECTION 1: Hash calculation
# ---------------------------------------------------------------------------
def calculate_hashes(file_path):
    """
    Read a file in small chunks and return its MD5, SHA-1 and SHA-256 hashes.

    Why? A hash is like a fingerprint of a file. If even ONE byte changes,
    the hash changes completely. Investigators record the hash when evidence
    is collected, and check it again later to prove nobody altered it.
    """
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    # Reading in 4 KB chunks means even very large files won't fill memory.
    with open(file_path, "rb") as f:            # "rb" = read binary
        for chunk in iter(lambda: f.read(4096), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


# ---------------------------------------------------------------------------
# SECTION 2: File signature (magic bytes) table
# ---------------------------------------------------------------------------
# Every file type starts with special bytes called a "signature".
# Criminals sometimes rename files (e.g. secret.pdf -> holiday.jpg) to hide
# them. By reading the first bytes we learn the REAL type.
FILE_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": ("PNG image", [".png"]),
    b"\xff\xd8\xff": ("JPEG image", [".jpg", ".jpeg"]),
    b"GIF87a": ("GIF image", [".gif"]),
    b"GIF89a": ("GIF image", [".gif"]),
    b"%PDF": ("PDF document", [".pdf"]),
    b"PK\x03\x04": ("ZIP archive / Office file", [".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"]),
    b"MZ": ("Windows executable", [".exe", ".dll"]),
    b"\x7fELF": ("Linux executable", ["", ".elf", ".so", ".bin"]),
    b"Rar!": ("RAR archive", [".rar"]),
}

TEXT_EXTENSIONS = [".txt", ".log", ".csv", ".md", ".json", ".html", ".xml", ".py"]


def detect_file_type(file_path):
    """
    Look at the first bytes of the file and compare them with FILE_SIGNATURES.
    Returns (real_type, extension_matches, warning_message).
    """
    extension = os.path.splitext(file_path)[1].lower()

    with open(file_path, "rb") as f:
        header = f.read(16)       # 16 bytes is enough for all our signatures

    for signature, (type_name, valid_exts) in FILE_SIGNATURES.items():
        if header.startswith(signature):
            if extension in valid_exts:
                return type_name, True, ""
            return (type_name, False,
                    f"WARNING: File claims to be '{extension}' but is really a {type_name}!")

    # No binary signature matched. Is it plain text?
    try:
        header.decode("utf-8")
        is_text = True
    except UnicodeDecodeError:
        is_text = False

    if is_text:
        if extension in TEXT_EXTENSIONS or extension == "":
            return "Plain text", True, ""
        # Text pretending to be an image/pdf/etc.
        image_like = [".jpg", ".jpeg", ".png", ".gif", ".pdf", ".exe"]
        if extension in image_like:
            return ("Plain text", False,
                    f"WARNING: File claims to be '{extension}' but contains plain text!")
        return "Plain text", True, ""

    return "Unknown binary", True, ""


# ---------------------------------------------------------------------------
# SECTION 3: Metadata extraction
# ---------------------------------------------------------------------------
def format_time(timestamp):
    """Convert a computer timestamp (seconds) into a readable date string."""
    return datetime.datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")


def format_size(num_bytes):
    """Turn a number of bytes into a friendly string like '2.4 KB'."""
    for unit in ["bytes", "KB", "MB", "GB"]:
        if num_bytes < 1024:
            return f"{num_bytes:.1f} {unit}" if unit != "bytes" else f"{num_bytes} bytes"
        num_bytes /= 1024
    return f"{num_bytes:.1f} TB"


def extract_metadata(file_path):
    """
    Collect basic information about a file: name, size, timestamps and type.
    Timestamps help investigators build a timeline of events.
    """
    info = os.stat(file_path)
    real_type, ext_ok, warning = detect_file_type(file_path)

    return {
        "file_name": os.path.basename(file_path),
        "file_path": os.path.abspath(file_path),
        "size": format_size(info.st_size),
        "size_bytes": info.st_size,
        "created": format_time(info.st_ctime),
        "modified": format_time(info.st_mtime),
        "accessed": format_time(info.st_atime),
        "extension": os.path.splitext(file_path)[1].lower() or "(none)",
        "real_type": real_type,
        "extension_matches": ext_ok,
        "warning": warning,
    }


# ---------------------------------------------------------------------------
# SECTION 4: Suspicious keyword search
# ---------------------------------------------------------------------------
# Words that often appear in cybercrime evidence. You can add your own.
DEFAULT_KEYWORDS = [
    "password", "passwd", "bitcoin", "btc wallet", "hack", "exploit",
    "malware", "ransom", "phishing", "credit card", "cvv", "dark web",
    "keylogger", "ddos", "bank account", "otp", "delete logs",
]


def search_keywords(file_path, keywords=None):
    """
    Search a text file line by line for suspicious keywords.
    Returns a list of matches: {"line_no", "keyword", "text"}.
    Binary files are read with errors ignored so the search never crashes.
    """
    if keywords is None:
        keywords = DEFAULT_KEYWORDS

    matches = []
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line_no, line in enumerate(f, start=1):
            lower_line = line.lower()
            for word in keywords:
                if word.lower() in lower_line:
                    matches.append({
                        "line_no": line_no,
                        "keyword": word,
                        "text": line.strip()[:200],   # keep it short
                    })
    return matches


# ---------------------------------------------------------------------------
# SECTION 5: Log analysis (brute-force attack detection)
# ---------------------------------------------------------------------------
# Patterns for common log lines (Linux auth.log style + a simple generic style)
FAILED_PATTERN = re.compile(
    r"(Failed password|authentication failure|Invalid user|LOGIN FAILED)"
    r".*?(?:from|rhost=|ip=)\s*(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)
SUCCESS_PATTERN = re.compile(
    r"(Accepted password|Accepted publickey|LOGIN SUCCESS)"
    r".*?(?:from|ip=)\s*(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)


def analyze_log(file_path, threshold=5):
    """
    Read a log file and count failed / successful logins per IP address.
    An IP with `threshold` or more failures is flagged as a possible
    brute-force attacker. If that same IP later logs in successfully,
    it is flagged as a likely COMPROMISE.
    """
    failed = Counter()
    success = Counter()
    total_lines = 0

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_lines += 1
            fail_match = FAILED_PATTERN.search(line)
            if fail_match:
                failed[fail_match.group(2)] += 1
                continue
            ok_match = SUCCESS_PATTERN.search(line)
            if ok_match:
                success[ok_match.group(2)] += 1

    suspicious = []
    for ip, count in failed.most_common():
        if count >= threshold:
            suspicious.append({
                "ip": ip,
                "failed_attempts": count,
                "later_success": success.get(ip, 0) > 0,
                "risk": "CRITICAL - possible compromise" if success.get(ip, 0) else "HIGH - brute force",
            })

    return {
        "total_lines": total_lines,
        "total_failed": sum(failed.values()),
        "total_success": sum(success.values()),
        "failed_by_ip": dict(failed.most_common()),
        "success_by_ip": dict(success),
        "suspicious_ips": suspicious,
        "threshold": threshold,
    }


# ---------------------------------------------------------------------------
# SECTION 6: Chain of custody
# ---------------------------------------------------------------------------
def load_custody():
    """Load all chain-of-custody records from the JSON file (or [] if none)."""
    if not os.path.exists(CUSTODY_FILE):
        return []
    try:
        with open(CUSTODY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError:
        # File got corrupted -> start fresh rather than crash
        return []


def add_custody_record(case_id, investigator, file_name, sha256, action):
    """
    Add one entry to the chain of custody.
    In real investigations, every person who touches evidence must be
    recorded - otherwise the evidence can be rejected in court.
    """
    records = load_custody()
    record = {
        "case_id": case_id,
        "investigator": investigator,
        "file_name": file_name,
        "sha256": sha256,
        "action": action,
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    records.append(record)
    with open(CUSTODY_FILE, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=4)
    return record


# ---------------------------------------------------------------------------
# SECTION 7: Integrity verification
# ---------------------------------------------------------------------------
def verify_integrity(file_path, expected_sha256):
    """
    Re-calculate the SHA-256 of a file and compare it with the hash recorded
    earlier. Returns (is_intact, current_hash).
    """
    current = calculate_hashes(file_path)["sha256"]
    return current.lower() == expected_sha256.strip().lower(), current


# ---------------------------------------------------------------------------
# SECTION 8: Report generation
# ---------------------------------------------------------------------------
def generate_report(case_id, investigator, results):
    """
    Write a plain-text case report into the reports/ folder.
    `results` is a list of dictionaries, one per analysed file, each holding:
        metadata, hashes, keywords, log (optional)
    Returns the path of the report file.
    """
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_case = re.sub(r"[^A-Za-z0-9_-]", "_", case_id) or "CASE"
    report_path = os.path.join(REPORTS_DIR, f"report_{safe_case}_{stamp}.txt")

    lines = []
    lines.append("=" * 70)
    lines.append("        CYBERCRIME DIGITAL FORENSICS - INVESTIGATION REPORT")
    lines.append("=" * 70)
    lines.append(f"Case ID       : {case_id}")
    lines.append(f"Investigator  : {investigator}")
    lines.append(f"Generated     : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"Files analysed: {len(results)}")
    lines.append("")

    for i, r in enumerate(results, start=1):
        m, h = r["metadata"], r["hashes"]
        lines.append("-" * 70)
        lines.append(f"[{i}] EVIDENCE: {m['file_name']}")
        lines.append("-" * 70)
        lines.append(f"  Size        : {m['size']}")
        lines.append(f"  Modified    : {m['modified']}")
        lines.append(f"  Accessed    : {m['accessed']}")
        lines.append(f"  Real type   : {m['real_type']}")
        lines.append(f"  Extension OK: {'Yes' if m['extension_matches'] else 'NO'}")
        if m["warning"]:
            lines.append(f"  !! {m['warning']}")
        lines.append(f"  MD5         : {h['md5']}")
        lines.append(f"  SHA-1       : {h['sha1']}")
        lines.append(f"  SHA-256     : {h['sha256']}")

        kw = r.get("keywords", [])
        lines.append(f"  Suspicious keywords found: {len(kw)}")
        for k in kw[:15]:
            lines.append(f"     line {k['line_no']:>4} [{k['keyword']}] {k['text'][:80]}")
        if len(kw) > 15:
            lines.append(f"     ... and {len(kw) - 15} more")

        log = r.get("log")
        if log and (log["total_failed"] or log["total_success"]):
            lines.append(f"  Log analysis: {log['total_failed']} failed / "
                         f"{log['total_success']} successful logins")
            for s in log["suspicious_ips"]:
                lines.append(f"     {s['ip']:<16} {s['failed_attempts']:>3} failures -> {s['risk']}")
        lines.append("")

    lines.append("=" * 70)
    lines.append("END OF REPORT")
    lines.append("=" * 70)

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return report_path


# ---------------------------------------------------------------------------
# SECTION 9: One-call helper used by both the CLI and the web app
# ---------------------------------------------------------------------------
def analyze_file(file_path, keywords=None, threshold=5):
    """Run every analysis on one file and return all results together."""
    metadata = extract_metadata(file_path)
    hashes = calculate_hashes(file_path)
    keywords_found = search_keywords(file_path, keywords)
    log_result = None
    if metadata["real_type"] == "Plain text":
        log_result = analyze_log(file_path, threshold)
    return {
        "metadata": metadata,
        "hashes": hashes,
        "keywords": keywords_found,
        "log": log_result,
    }
