import os, json, uuid, tempfile
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, flash, send_file
from werkzeug.utils import secure_filename
from scanner import scan_extension
from database import init_db, save_scan, list_scans, get_scan
from reports import create_pdf

BASE = Path(__file__).resolve().parent
UPLOAD_DIR = BASE / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)
ALLOWED = {".zip", ".crx"}
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-development-key")
app.config.update(MAX_CONTENT_LENGTH=25 * 1024 * 1024)
init_db()

@app.get("/")
def dashboard():
    scans = list_scans()
    counts = {"Safe": 0, "Suspicious": 0, "Malicious": 0}
    for s in scans:
        counts[s["classification"]] = counts.get(s["classification"], 0) + 1
    return render_template("dashboard.html", scans=scans[:8], counts=counts, total=len(scans))

@app.get("/upload")
def upload_page():
    return render_template("upload.html")

@app.post("/scan")
def scan():
    f = request.files.get("extension")
    if not f or not f.filename:
        flash("Choose a ZIP or CRX extension file.")
        return redirect(url_for("upload_page"))
    name = secure_filename(f.filename)
    if Path(name).suffix.lower() not in ALLOWED:
        flash("Only .zip and .crx files are accepted.")
        return redirect(url_for("upload_page"))
    tmp = UPLOAD_DIR / (uuid.uuid4().hex + Path(name).suffix.lower())
    f.save(tmp)
    try:
        result = scan_extension(tmp)
        scan_id = save_scan(name, result)
        return redirect(url_for("report", scan_id=scan_id))
    except Exception as e:
        flash(f"Scan failed safely: {e}")
        return redirect(url_for("upload_page"))
    finally:
        tmp.unlink(missing_ok=True)

@app.get("/scan/<int:scan_id>")
def report(scan_id):
    item = get_scan(scan_id)
    if not item:
        return "Scan not found", 404
    result = json.loads(item["result_json"])
    return render_template("report.html", item=item, r=result)

@app.get("/history")
def history():
    return render_template("history.html", scans=list_scans())

@app.get("/report/<int:scan_id>/pdf")
def pdf(scan_id):
    item = get_scan(scan_id)
    if not item:
        return "Scan not found", 404
    result = json.loads(item["result_json"])
    path = create_pdf(item, result)
    return send_file(path, as_attachment=True, download_name=f"extension-scan-{scan_id}.pdf")

if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
