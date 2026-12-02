import json, re, zipfile, tempfile, shutil
from pathlib import Path
from collections import Counter

MAX_FILES = 1500
MAX_UNCOMPRESSED = 50 * 1024 * 1024
MAX_FILE = 2 * 1024 * 1024
MAX_DEPTH = 12
SUSPICIOUS = {
 "eval": (r"\beval\s*\(", 12, "Dynamic code execution via eval()"),
 "function_constructor": (r"\bnew\s+Function\s*\(", 12, "Dynamic function construction"),
 "cookie_access": (r"document\s*\.\s*cookie", 18, "JavaScript accesses document.cookie"),
 "credential_terms": (r"password|passwd|credit.?card|login", 8, "Credential-related strings found"),
 "remote_script": (r"<script[^>]+src\s*=\s*['\"]https?://", 15, "Remote script loading pattern"),
 "websocket": (r"\bnew\s+WebSocket\s*\(", 8, "WebSocket communication"),
 "exfil_fetch": (r"\bfetch\s*\(", 6, "Network fetch call"),
 "xhr": (r"\bXMLHttpRequest\b", 5, "XMLHttpRequest usage"),
 "obfuscation": (r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}", 8, "Escaped string sequences may indicate obfuscation"),
 "atob": (r"\batob\s*\(", 5, "Base64 decoding usage"),
 "runtime_message": (r"chrome\.runtime\.sendMessage", 4, "Extension message passing"),
}
PERM_RISK = {
 "debugger": 22, "cookies": 18, "history": 14, "webRequest": 12,
 "webRequestBlocking": 15, "downloads": 10, "management": 12,
 "proxy": 18, "clipboardRead": 10, "nativeMessaging": 15,
 "tabs": 7, "scripting": 8, "activeTab": 3, "storage": 1,
}
HOST_RISK = 15

def _safe_extract(archive: Path, dest: Path):
    total = 0
    with zipfile.ZipFile(archive) as z:
        infos = z.infolist()
        if len(infos) > MAX_FILES: raise ValueError("Archive contains too many files.")
        for info in infos:
            p = Path(info.filename)
            if p.is_absolute() or ".." in p.parts or len(p.parts) > MAX_DEPTH:
                raise ValueError("Unsafe archive path rejected.")
            total += info.file_size
            if total > MAX_UNCOMPRESSED: raise ValueError("Archive expands beyond the 50 MB limit.")
            if info.file_size > MAX_FILE: continue
            target = (dest / p).resolve()
            if dest.resolve() not in target.parents and target != dest.resolve():
                raise ValueError("Archive path escapes extraction directory.")
            if info.is_dir(): target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(info) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
    return dest

def _read_text(path):
    try: return path.read_text(encoding="utf-8", errors="ignore")
    except OSError: return ""

def scan_extension(upload):
    suffix = upload.suffix.lower()
    with tempfile.TemporaryDirectory(prefix="extguard_") as td:
        work = Path(td)
        archive = upload
        if suffix == ".crx":
            # CRX is a signed container; safely parse ZIP payload only after CRX header.
            raw = upload.read_bytes()
            if not raw.startswith(b"Cr24") or len(raw) < 12:
                raise ValueError("Invalid CRX header.")
            version = int.from_bytes(raw[4:8], "little")
            if version == 2:
                key_len = int.from_bytes(raw[8:12], "little")
                sig_pos = 12 + key_len
                if len(raw) < sig_pos + 4: raise ValueError("Truncated CRX2 file.")
                sig_len = int.from_bytes(raw[sig_pos:sig_pos+4], "little")
                zip_pos = sig_pos + 4 + sig_len
            elif version == 3:
                header_len = int.from_bytes(raw[8:12], "little")
                zip_pos = 12 + header_len
            else: raise ValueError("Unsupported CRX version.")
            if zip_pos >= len(raw): raise ValueError("CRX ZIP payload missing.")
            extracted_zip = work / "payload.zip"
            extracted_zip.write_bytes(raw[zip_pos:])
            archive = extracted_zip
        extract_dir = work / "extracted"
        extract_dir.mkdir()
        _safe_extract(archive, extract_dir)
        manifest_path = extract_dir / "manifest.json"
        if not manifest_path.exists(): raise ValueError("manifest.json not found.")
        try: manifest = json.loads(_read_text(manifest_path))
        except json.JSONDecodeError: raise ValueError("manifest.json is not valid JSON.")
        perms = sorted(set(manifest.get("permissions", []) + manifest.get("optional_permissions", [])))
        hosts = sorted(set(manifest.get("host_permissions", []) + manifest.get("optional_host_permissions", [])))
        scripts = list(extract_dir.rglob("*.js"))[:300]
        findings, features = [], {}
        for key, (pattern, weight, reason) in SUSPICIOUS.items():
            hits = 0
            for js in scripts:
                if js.stat().st_size <= MAX_FILE:
                    hits += len(re.findall(pattern, _read_text(js), re.I))
            features["js_" + key] = min(hits, 20)
            if hits: findings.append({"type":"code", "name":key, "count":hits, "reason":reason, "weight":weight})
        perm_score = min(100, sum(PERM_RISK.get(p, 2) for p in perms) + (HOST_RISK if any(h in ("<all_urls>", "http://*/*", "https://*/*") for h in hosts) else 0))
        for p in perms:
            features["perm_" + p] = 1
            if PERM_RISK.get(p, 0) >= 10:
                findings.append({"type":"permission", "name":p, "count":1, "reason":f"Sensitive permission: {p}", "weight":PERM_RISK[p]})
        features["host_all_urls"] = int(any(h in ("<all_urls>", "http://*/*", "https://*/*") for h in hosts))
        features["js_file_count"] = len(scripts)
        features["permission_count"] = len(perms)
        features["host_count"] = len(hosts)
        code_score = min(100, sum(x["weight"] * min(x["count"], 3) for x in findings if x["type"] == "code"))
        static_score = min(100, round(perm_score * .4 + code_score * .6))
        ml = predict(features)
        ml_score = ml["malicious_probability"] * 100 if ml else None
        # Transparent ensemble; if no trained model, static evidence remains the score.
        final_score = round(min(100, static_score if ml_score is None else .75*static_score + .25*ml_score))
        label = "Safe" if final_score <= 30 else ("Suspicious" if final_score <= 60 else "Malicious")
        if ml:
            ml["explanation"] = "Model probability is based on the trained tabular classifier; see training metrics in README."
        return {
          "name": manifest.get("name", "Unnamed extension"), "version": manifest.get("version", "unknown"),
          "manifest_version": manifest.get("manifest_version", "unknown"), "permissions": perms,
          "host_permissions": hosts, "js_files": len(scripts), "findings": findings,
          "features": features, "permission_score": perm_score, "code_score": code_score,
          "static_score": static_score, "ml": ml, "risk_score": final_score, "classification": label,
          "recommendations": recommendations(label, findings, hosts)
        }

def predict(features):
    try:
        import joblib
        model_path = Path(__file__).parent / "models" / "extension_model.joblib"
        schema_path = Path(__file__).parent / "models" / "feature_columns.json"
        if not model_path.exists() or not schema_path.exists(): return None
        model = joblib.load(model_path)
        columns = json.loads(schema_path.read_text())
        import pandas as pd
        row = pd.DataFrame([{c: features.get(c, 0) for c in columns}], columns=columns)
        probs = model.predict_proba(row)[0]
        classes = list(model.classes_)
        malicious_idx = classes.index(1) if 1 in classes else classes.index("malicious")
        return {"malicious_probability": float(probs[malicious_idx]), "model": type(model).__name__}
    except Exception:
        return None

def recommendations(label, findings, hosts):
    out = []
    if label != "Safe": out.append("Do not install or keep this extension until its publisher and source are independently verified.")
    if any(x["name"] == "cookies" for x in findings): out.append("Review whether cookie access is essential; remove the extension if not.")
    if any(x["name"] == "history" for x in findings): out.append("Review browsing-history access and revoke unnecessary permission.")
    if hosts: out.append("Review broad host access and restrict it to required domains.")
    if not out: out.append("No high-risk indicator was identified by this static scan; this is not a guarantee of safety.")
    return out
