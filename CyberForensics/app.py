"""
app.py
======
Web version of the Cybercrime Digital Forensics Toolkit, built with Flask.

Run it with:
    python app.py
Then open http://127.0.0.1:5000 in your browser.

The page you see is templates/index.html.
"""

import os
from flask import Flask, render_template, request, send_file, redirect, url_for, flash
from werkzeug.utils import secure_filename
import forensics_core as fc

# ---------------------------------------------------------------------------
# SECTION 1: App setup
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = "change-this-secret-key"          # needed for flash messages
UPLOAD_DIR = os.path.join(fc.BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB upload limit

# Remember the latest report so the user can download it
latest: dict[str, str | None] = {"report": None}


# ---------------------------------------------------------------------------
# SECTION 2: Home page + analysis
# ---------------------------------------------------------------------------
@app.route("/", methods=["GET", "POST"])
def index():
    results, report_name, verify = [], None, None

    if request.method == "POST":
        case_id = request.form.get("case_id", "").strip() or "CASE-001"
        investigator = request.form.get("investigator", "").strip() or "Unknown"
        extra = request.form.get("keywords", "")
        keywords = fc.DEFAULT_KEYWORDS + [w.strip() for w in extra.split(",") if w.strip()]
        try:
            threshold = int(request.form.get("threshold") or 5)
        except ValueError:
            threshold = 5

        files = [f for f in request.files.getlist("evidence") if f and f.filename]
        if not files:
            flash("Please choose at least one evidence file.")
            return redirect(url_for("index"))

        for uploaded in files:
            # secure_filename removes dangerous characters like ../
            name = secure_filename(uploaded.filename or "evidence_file")
            path = os.path.join(UPLOAD_DIR, name)
            uploaded.save(path)

            result = fc.analyze_file(path, keywords, threshold)
            result["metadata"]["file_name"] = uploaded.filename  # show original name
            results.append(result)
            fc.add_custody_record(case_id, investigator, uploaded.filename,
                                  result["hashes"]["sha256"], "Uploaded & analysed")

        report_path = fc.generate_report(case_id, investigator, results)
        latest["report"] = report_path
        report_name = os.path.basename(report_path)

    return render_template("index.html", results=results, report_name=report_name,
                           custody=list(reversed(fc.load_custody()))[:20],
                           keywords=fc.DEFAULT_KEYWORDS, verify=verify)


# ---------------------------------------------------------------------------
# SECTION 3: Integrity verification
# ---------------------------------------------------------------------------
@app.route("/verify", methods=["POST"])
def verify():
    uploaded = request.files.get("verify_file")
    expected = request.form.get("expected_hash", "").strip()
    if not uploaded or not uploaded.filename or not expected:
        flash("Choose a file AND paste the original SHA-256 hash.")
        return redirect(url_for("index"))

    path = os.path.join(UPLOAD_DIR, secure_filename(uploaded.filename) or "verify_file")
    uploaded.save(path)
    intact, current = fc.verify_integrity(path, expected)
    result = {"file": uploaded.filename, "intact": intact,
              "expected": expected, "current": current}
    return render_template("index.html", results=[], report_name=None,
                           custody=list(reversed(fc.load_custody()))[:20],
                           keywords=fc.DEFAULT_KEYWORDS, verify=result)


# ---------------------------------------------------------------------------
# SECTION 4: Download the report
# ---------------------------------------------------------------------------
@app.route("/report")
def download_report():
    if not latest["report"] or not os.path.exists(latest["report"]):
        flash("No report yet - analyse a file first.")
        return redirect(url_for("index"))
    return send_file(latest["report"], as_attachment=True)


# ---------------------------------------------------------------------------
# SECTION 5: Friendly error for files that are too big
# ---------------------------------------------------------------------------
@app.errorhandler(413)
def too_large(_error):
    flash("File too large - the limit is 20 MB.")
    return redirect(url_for("index"))


if __name__ == "__main__":
    # debug=True shows helpful error pages while learning. Turn it off for real use.
    app.run(debug=True)
