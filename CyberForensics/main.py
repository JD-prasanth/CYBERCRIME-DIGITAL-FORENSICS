"""
main.py
=======
Command-line (terminal) version of the Cybercrime Digital Forensics Toolkit.

Run it with:
    python main.py

You will see a numbered menu. Type a number and press Enter.
"""

import os
import forensics_core as fc   # our forensic engine


# ---------------------------------------------------------------------------
# Helper: ask for a file path and make sure it exists
# ---------------------------------------------------------------------------
def ask_for_file():
    path = input("Enter the evidence file path: ").strip().strip('"')
    if not os.path.isfile(path):
        print(f"[ERROR] File not found: {path}")
        return None
    return path


# ---------------------------------------------------------------------------
# Menu option 1: Full analysis of one file
# ---------------------------------------------------------------------------
def option_full_analysis(session):
    path = ask_for_file()
    if not path:
        return
    result = fc.analyze_file(path)
    session["results"].append(result)       # keep it for the final report

    m, h = result["metadata"], result["hashes"]
    print("\n--- METADATA ---")
    for key in ["file_name", "size", "created", "modified", "accessed", "extension", "real_type"]:
        print(f"{key:<12}: {m[key]}")
    if m["warning"]:
        print(f"!! {m['warning']}")

    print("\n--- HASHES ---")
    print(f"MD5    : {h['md5']}")
    print(f"SHA-1  : {h['sha1']}")
    print(f"SHA-256: {h['sha256']}")

    print(f"\n--- SUSPICIOUS KEYWORDS ({len(result['keywords'])}) ---")
    for k in result["keywords"][:10]:
        print(f"line {k['line_no']:>4} [{k['keyword']}] {k['text'][:70]}")

    log = result["log"]
    if log and (log["total_failed"] or log["total_success"]):
        print("\n--- LOG ANALYSIS ---")
        print(f"Failed logins: {log['total_failed']}  |  Successful logins: {log['total_success']}")
        for s in log["suspicious_ips"]:
            print(f"{s['ip']:<16} {s['failed_attempts']:>3} failures -> {s['risk']}")

    # Automatically record this in the chain of custody
    fc.add_custody_record(session["case_id"], session["investigator"],
                          m["file_name"], h["sha256"], "Analysed")
    print("\n[OK] Added to chain of custody.")


# ---------------------------------------------------------------------------
# Menu option 2: Hashes only
# ---------------------------------------------------------------------------
def option_hash():
    path = ask_for_file()
    if path:
        for name, value in fc.calculate_hashes(path).items():
            print(f"{name.upper():<7}: {value}")


# ---------------------------------------------------------------------------
# Menu option 3: Log analysis only
# ---------------------------------------------------------------------------
def option_log():
    path = ask_for_file()
    if not path:
        return
    try:
        threshold = int(input("Failed-attempt threshold (default 5): ") or 5)
    except ValueError:
        print("[WARN] Not a number - using 5.")
        threshold = 5
    log = fc.analyze_log(path, threshold)
    print(f"\nLines read: {log['total_lines']}")
    print(f"Failed logins: {log['total_failed']} | Successful: {log['total_success']}")
    print("\nFailed attempts per IP:")
    for ip, count in log["failed_by_ip"].items():
        print(f"  {ip:<16} {count}")
    print("\nSuspicious IPs:")
    if not log["suspicious_ips"]:
        print("  None found.")
    for s in log["suspicious_ips"]:
        print(f"  {s['ip']:<16} {s['failed_attempts']:>3} failures -> {s['risk']}")


# ---------------------------------------------------------------------------
# Menu option 4: Keyword search with custom words
# ---------------------------------------------------------------------------
def option_keywords():
    path = ask_for_file()
    if not path:
        return
    custom = input("Extra keywords, comma separated (Enter to skip): ").strip()
    words = fc.DEFAULT_KEYWORDS + [w.strip() for w in custom.split(",") if w.strip()]
    matches = fc.search_keywords(path, words)
    print(f"\n{len(matches)} match(es) found:")
    for k in matches:
        print(f"line {k['line_no']:>4} [{k['keyword']}] {k['text'][:70]}")


# ---------------------------------------------------------------------------
# Menu option 5: Verify integrity
# ---------------------------------------------------------------------------
def option_verify():
    path = ask_for_file()
    if not path:
        return
    expected = input("Enter the original SHA-256 hash: ").strip()
    intact, current = fc.verify_integrity(path, expected)
    print(f"Current SHA-256: {current}")
    if intact:
        print("[OK] INTEGRITY VERIFIED - file has NOT been modified.")
    else:
        print("[ALERT] HASH MISMATCH - file may have been TAMPERED with!")


# ---------------------------------------------------------------------------
# Menu option 6: Show chain of custody
# ---------------------------------------------------------------------------
def option_custody():
    records = fc.load_custody()
    if not records:
        print("No custody records yet.")
        return
    print(f"\n{'Time':<20} {'Case':<10} {'Investigator':<14} {'Action':<10} File")
    for r in records:
        print(f"{r['timestamp']:<20} {r['case_id']:<10} {r['investigator']:<14} "
              f"{r['action']:<10} {r['file_name']}")


# ---------------------------------------------------------------------------
# Menu option 7: Generate report
# ---------------------------------------------------------------------------
def option_report(session):
    if not session["results"]:
        print("[WARN] Analyse at least one file first (option 1).")
        return
    path = fc.generate_report(session["case_id"], session["investigator"], session["results"])
    print(f"[OK] Report saved to: {path}")


# ---------------------------------------------------------------------------
# Main program loop
# ---------------------------------------------------------------------------
def main():
    print("=" * 55)
    print("   CYBERCRIME DIGITAL FORENSICS TOOLKIT (Python)")
    print("=" * 55)
    case_id = input("Case ID (e.g. CASE-001): ").strip() or "CASE-001"
    investigator = input("Investigator name: ").strip() or "Unknown"

    # The "session" remembers the case details and analysed files
    session = {"case_id": case_id, "investigator": investigator, "results": []}

    menu = """
------------------ MENU ------------------
 1. Full analysis of an evidence file
 2. Calculate hashes only
 3. Analyse a log file (brute-force check)
 4. Search suspicious keywords
 5. Verify file integrity
 6. View chain of custody
 7. Generate investigation report
 0. Exit
------------------------------------------"""

    while True:
        print(menu)
        choice = input("Choose an option: ").strip()
        try:
            if choice == "1":
                option_full_analysis(session)
            elif choice == "2":
                option_hash()
            elif choice == "3":
                option_log()
            elif choice == "4":
                option_keywords()
            elif choice == "5":
                option_verify()
            elif choice == "6":
                option_custody()
            elif choice == "7":
                option_report(session)
            elif choice == "0":
                print("Goodbye. Stay safe!")
                break
            else:
                print("[ERROR] Invalid choice, try again.")
        except PermissionError:
            print("[ERROR] Permission denied - run as a user who can read that file.")
        except Exception as e:      # catch anything unexpected so the menu keeps running
            print(f"[ERROR] Something went wrong: {e}")


# This line means: only run main() when the file is executed directly
if __name__ == "__main__":
    main()
