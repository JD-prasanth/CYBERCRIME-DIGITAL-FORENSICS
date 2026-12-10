# Cybercrime Digital Forensics Toolkit (Python)

A simple, beginner-friendly digital forensics project. It works two ways:
a **terminal menu program** (`main.py`) and a **web page** (`app.py` + `templates/index.html`).

---

## 1. Problem Statement

Cybercrimes like hacking, phishing, online fraud, data theft and unauthorised
server access leave **digital evidence** behind: log files, chat records,
documents and images. Investigators face several problems with this evidence:

1. **Proving the evidence is unchanged.** Courts reject evidence that might have been altered after it was collected.
2. **Disguised files.** Criminals rename files (for example `passwords.txt` → `holiday_photo.jpg`) to hide them.
3. **Huge log files.** Finding an attacker's IP address among thousands of login lines by hand is slow and error-prone.
4. **Hidden clues in text.** Incriminating words ("bitcoin wallet", "phishing", "cvv") are buried in chats and documents.
5. **No record of who handled the evidence.** Without a *chain of custody*, evidence loses legal value.
6. **Writing reports takes time.** Findings must be documented clearly.

**Goal:** Build a tool that automatically hashes evidence, extracts metadata,
detects disguised files, searches for suspicious keywords, finds brute-force
attacks in logs, keeps a chain of custody, verifies integrity and generates a
report.

---

## 2. Features

| # | Feature | What it does | Why it matters |
|---|---------|--------------|----------------|
| 1 | **Hashing** | MD5, SHA-1 and SHA-256 of each file | Digital fingerprint that proves the file is untouched |
| 2 | **Metadata extraction** | Size, created/modified/accessed times | Builds a timeline of events |
| 3 | **File signature check** | Reads the "magic bytes" to find the real file type | Catches renamed or disguised files |
| 4 | **Keyword search** | Finds suspicious words line by line | Finds incriminating content quickly |
| 5 | **Log analysis** | Counts failed and successful logins per IP | Finds brute-force attackers and compromised accounts |
| 6 | **Chain of custody** | Saves who handled which file and when (JSON) | Keeps evidence valid in court |
| 7 | **Integrity verification** | Re-hashes a file and compares it with the original hash | Detects tampering |
| 8 | **Report generation** | Writes a `.txt` case report | Ready-made documentation |
| 9 | **Web interface** | `index.html` page with upload, results, verify and custody table | Easy to demonstrate |

---

## 3. Project Structure

```
CyberForensics/
├── forensics_core.py      # The engine: all forensic functions
├── main.py                # Terminal (menu) version
├── app.py                 # Web version (Flask)
├── templates/
│   └── index.html         # The web page
├── sample_evidence/       # Test files to try the tool with
│   ├── auth.log           # Server log containing a brute-force attack
│   ├── suspect_chat.txt   # Chat with suspicious keywords
│   ├── holiday_photo.jpg  # A TEXT file disguised as a JPG
│   └── logo.png           # A real PNG image (for hashing/verification)
├── reports/               # Reports + chain_of_custody.json are saved here
├── uploads/               # Files uploaded through the web page
├── requirements.txt
└── README.md
```

---

## 4. Explanation of Each Section

### `forensics_core.py` (the engine)

| Section | Function(s) | Explanation |
|---|---|---|
| 0. Imports | – | Uses only built-in modules: `hashlib` (hashes), `os` (files), `re` (pattern matching), `json` (saving records), `datetime`, `Counter` (counting). |
| 1. Hashing | `calculate_hashes()` | Opens the file in **binary mode** and reads it in 4 KB chunks, so large files don't fill memory. Each chunk is fed to MD5, SHA-1 and SHA-256. Changing even one byte gives a completely different hash. |
| 2. File signatures | `FILE_SIGNATURES`, `detect_file_type()` | Every file type begins with special bytes (a PNG starts with `\x89PNG`, a PDF with `%PDF`, a Windows program with `MZ`). The function reads the first 16 bytes, works out the **real** type and compares it with the extension. A mismatch produces a WARNING. |
| 3. Metadata | `extract_metadata()`, `format_time()`, `format_size()` | `os.stat()` gives the size and timestamps. These are turned into readable text and combined with the signature check. |
| 4. Keyword search | `DEFAULT_KEYWORDS`, `search_keywords()` | Reads the file line by line, lower-cases it, and records every line containing a suspicious word. `errors="ignore"` means binary files can't crash it. |
| 5. Log analysis | `FAILED_PATTERN`, `SUCCESS_PATTERN`, `analyze_log()` | Regular expressions pick out lines like `Failed password ... from 203.0.113.45`. A `Counter` counts failures per IP. IPs at or above the threshold are flagged **HIGH – brute force**. If the same IP later logs in successfully, it is flagged **CRITICAL – possible compromise**. |
| 6. Chain of custody | `load_custody()`, `add_custody_record()` | Each time a file is analysed, a record (case, investigator, file, SHA-256, action, time) is added to `reports/chain_of_custody.json`. |
| 7. Integrity | `verify_integrity()` | Recalculates the SHA-256 and compares it with the hash you recorded earlier. |
| 8. Report | `generate_report()` | Builds a neat text report of all results and saves it as `reports/report_<case>_<date>.txt`. |
| 9. Helper | `analyze_file()` | Runs every analysis on one file in a single call. Both `main.py` and `app.py` use it. |

### `main.py` (terminal version)
- `main()` asks for the **Case ID** and **Investigator name**, then shows a menu inside a `while True` loop.
- Each menu choice calls a small function (`option_full_analysis`, `option_hash`, `option_log`, and so on).
- A `session` dictionary remembers the analysed files so that option 7 can put them all in one report.
- A `try/except` around the menu stops one error from crashing the whole program.

### `app.py` (web version)
- **Section 1:** Creates the Flask app, sets a 20 MB upload limit and makes the `uploads/` folder.
- **Section 2 (`/`):** Shows the page. When the form is submitted, it saves each file (made safe with `secure_filename`), analyses it, adds a custody record and generates a report.
- **Section 3 (`/verify`):** Takes a file plus an original hash and shows VERIFIED or MISMATCH.
- **Section 4 (`/report`):** Downloads the latest report.
- **Section 5:** Shows a friendly message if a file is too big.

### `templates/index.html` (web page)
- **CSS block:** A dark, investigator-style theme that also works on phones.
- **Flash messages:** Shows errors such as "Please choose at least one evidence file".
- **Section 1 – Analyse Evidence:** Form for case ID, investigator, threshold, files and extra keywords.
- **Section 2 – Results:** For each file, shows metadata, hashes, any disguise warning, a keyword table and a suspicious-IP table.
- **Section 3 – Verify Integrity:** Upload a file and paste its original SHA-256.
- **Section 4 – Chain of Custody:** The latest 20 custody records.
- The `{{ }}` and `{% %}` parts are **Jinja** template code. Flask replaces them with real data.

---

## 5. How to Run

### Step 1: Install Python
Download Python 3.8 or newer from https://www.python.org. On Windows, tick **"Add Python to PATH"** during installation.

Check it worked:
```bash
python --version
```

### Step 2: Unzip and open the folder
```bash
cd CyberForensics
```

### Step 3: Install Flask (needed only for the web version)
```bash
pip install -r requirements.txt
```
(On Mac/Linux you may need `pip3` and `python3` instead of `pip` and `python`.)

### Step 4a: Run the terminal version
```bash
python main.py
```
Enter a case ID and your name, then pick menu options. Try these paths:
`sample_evidence/auth.log`, `sample_evidence/suspect_chat.txt`, `sample_evidence/holiday_photo.jpg`

### Step 4b: Run the web version
```bash
python app.py
```
Open **http://127.0.0.1:5000** in your browser. Upload the files from `sample_evidence/`, then click **Analyse**.
Press `Ctrl + C` in the terminal to stop the server.

---

## 6. Sample Output (terminal version)

```
=======================================================
   CYBERCRIME DIGITAL FORENSICS TOOLKIT (Python)
=======================================================
Case ID (e.g. CASE-001): CASE-2026-01
Investigator name: JD

Choose an option: 1
Enter the evidence file path: sample_evidence/auth.log

--- METADATA ---
file_name   : auth.log
size        : 2.6 KB
modified    : 2026-12-10 17:24:02
extension   : .log
real_type   : Plain text

--- HASHES ---
MD5    : e86f5c226b5d9552cbd7e93602639aaf
SHA-1  : 1b7704f67b4915bfc6b0024c68a3c427bf330106
SHA-256: 61f2f3645a9a2dddac7d2a88e81ef91c0850ae35be9ba19cff4aa4b83487a265

--- SUSPICIOUS KEYWORDS (27) ---
line    1 [password] Dec 10 02:00:00 server sshd[1201]: Accepted password for admin ...
...

--- LOG ANALYSIS ---
Failed logins: 21  |  Successful logins: 5
203.0.113.45      12 failures -> CRITICAL - possible compromise
198.51.100.23      7 failures -> HIGH - brute force

[OK] Added to chain of custody.

Choose an option: 1
Enter the evidence file path: sample_evidence/holiday_photo.jpg
--- METADATA ---
file_name   : holiday_photo.jpg
extension   : .jpg
real_type   : Plain text
!! WARNING: File claims to be '.jpg' but contains plain text!

--- SUSPICIOUS KEYWORDS (2) ---
line    1 [bank account] CONFIDENTIAL - bank account dump
line    2 [password] username: victim01  password: Summer@123

Choose an option: 1
Enter the evidence file path: sample_evidence/suspect_chat.txt
--- SUSPICIOUS KEYWORDS (7) ---
line    2 [credit card] [01:13] user_y: yes, 300 credit card numbers with cvv
line    2 [cvv] [01:13] user_y: yes, 300 credit card numbers with cvv
line    3 [bitcoin] [01:14] user_x: send payment to my bitcoin wallet, same as before
line    4 [phishing] [01:15] user_y: ok. the phishing page is live, it copies the bank login
line    5 [keylogger] [01:16] user_x: good. use the keylogger on the second machine too
line    6 [delete logs] [01:18] user_y: remember to delete logs after
line    7 [dark web] [01:19] user_x: see you on the dark web forum

Choose an option: 5
Enter the evidence file path: sample_evidence/logo.png
Enter the original SHA-256 hash: 0000
Current SHA-256: 57cda64cead0869cd5f90dfebb024f4bd9a922aaea91d513de6fa3e949d88921
[ALERT] HASH MISMATCH - file may have been TAMPERED with!

Choose an option: 6
Time                 Case         Investigator   Action     File
2026-12-10 17:24:02  CASE-2026-01 JD             Analysed   auth.log
2026-12-10 17:24:02  CASE-2026-01 JD             Analysed   holiday_photo.jpg
2026-12-10 17:24:02  CASE-2026-01 JD             Analysed   suspect_chat.txt

Choose an option: 7
[OK] Report saved to: reports/report_CASE-2026-01_20261210_172402.txt
```

### What the results mean
- **203.0.113.45** failed 12 times and then logged in as root. The attacker guessed the password, so the server is likely **compromised**.
- **198.51.100.23** failed 7 times but never got in. This is a **brute-force attempt**.
- **192.168.1.15** failed only twice (below the threshold of 5). This is probably a user mistyping their password, so it is not flagged.
- **holiday_photo.jpg** is not a photo. It is a hidden text file containing stolen credentials.
- **suspect_chat.txt** contains clear evidence of card fraud, phishing and money movement through bitcoin.

### Sample report (`reports/report_*.txt`)
```
======================================================================
        CYBERCRIME DIGITAL FORENSICS - INVESTIGATION REPORT
======================================================================
Case ID       : CASE-2026-01
Investigator  : JD
Files analysed: 3
----------------------------------------------------------------------
[1] EVIDENCE: auth.log
----------------------------------------------------------------------
  Real type   : Plain text
  Extension OK: Yes
  SHA-256     : 61f2f3645a9a2dddac7d2a88e81ef91c0850ae35be9ba19cff4aa4b83487a265
  Log analysis: 21 failed / 5 successful logins
     203.0.113.45      12 failures -> CRITICAL - possible compromise
     198.51.100.23      7 failures -> HIGH - brute force
...
```

> Note: your hashes for `auth.log` and the other files will match the ones above if you don't change them. Timestamps will show the date you ran the program.

---

## 7. Possible Errors and Fixes

| Error message | Cause | Fix |
|---|---|---|
| `'python' is not recognized as an internal or external command` | Python is not installed, or not on PATH | Reinstall Python and tick "Add Python to PATH", or use `py` (Windows) / `python3` (Mac/Linux) |
| `ModuleNotFoundError: No module named 'flask'` | Flask is not installed | `pip install flask` (or `pip3 install flask`) |
| `ModuleNotFoundError: No module named 'forensics_core'` | You ran the script from a different folder | `cd` into the `CyberForensics` folder first |
| `[ERROR] File not found: ...` | Wrong path or a typo | Use the correct path, for example `sample_evidence/auth.log`. On Windows you can drag the file into the terminal to paste its path. |
| `[ERROR] Permission denied` | The file is locked or protected | Close the file in other programs, or run with the right permissions |
| `OSError: [Errno 98] Address already in use` / port 5000 busy | Another program is using port 5000 (on macOS, AirPlay Receiver often does) | Change the last line of `app.py` to `app.run(debug=True, port=5001)` and open http://127.0.0.1:5001 |
| `jinja2.exceptions.TemplateNotFound: index.html` | `index.html` is not inside the `templates/` folder | Keep the folder structure exactly as shown above |
| "File too large – the limit is 20 MB" | The upload is bigger than the limit | Increase `MAX_CONTENT_LENGTH` in `app.py` |
| Log analysis shows 0 failed logins | Your log uses a different format | Add your log's wording to `FAILED_PATTERN` / `SUCCESS_PATTERN` in `forensics_core.py` |
| Many "password" keyword hits in `auth.log` | SSH logs contain the word "password" on every login line | This is expected. Remove "password" from `DEFAULT_KEYWORDS` if it is too noisy for logs |
| `[WARN] Not a number - using 5.` | You typed letters for the threshold | Enter a whole number |
| Chain of custody resets to empty | `chain_of_custody.json` was damaged | The program starts a fresh file automatically, so restore a backup if you need the old records |

---

## 8. Future Enhancements
- Read EXIF data from photos (camera model, GPS) using the `Pillow` library
- Recover deleted files from disk images
- Export reports as PDF
- Add a login system for investigators
- Show a timeline chart of login attempts

---

**Disclaimer:** This is an educational project. Use it only on evidence you are legally authorised to examine.
