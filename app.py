# Threat Intelligence Dashboard (v2)
# Created by: Madibana Maria
#
# What it does:
#   - Takes pasted IPs OR an uploaded log file (auth.log, firewall log, etc.)
#   - Pulls every IP address out of the text and counts how often each one appears
#   - Checks each public IP against the AbuseIPDB threat database
#   - Shows the results on a dashboard with a map of South African provinces
#   - Lets you export the report as CSV or PDF

import csv
import io
import ipaddress
import os
import re
import threading
import time
import uuid
from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from xml.sax.saxutils import escape

import requests
from dotenv import load_dotenv
from flask import Flask, Response, abort, redirect, render_template, request, url_for
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

load_dotenv()

# ---------------------------------------------------------------- settings
API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_IPS = int(os.getenv("MAX_IPS", "50"))        # public IPs checked per scan
CACHE_TTL = 60 * 60                               # keep lookups for 1 hour
MAX_SCANS_KEPT = 20                               # old scans are dropped from memory
REQUEST_TIMEOUT = 10                              # seconds

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB upload limit

# South African provinces for the map: name -> (latitude, longitude of the centre)
PROVINCES = {
    "Eastern Cape": (-32.3, 26.4),
    "Free State": (-28.5, 26.8),
    "Gauteng": (-26.2, 28.1),
    "KwaZulu-Natal": (-29.0, 30.9),
    "Limpopo": (-23.4, 29.4),
    "Mpumalanga": (-25.5, 30.0),
    "North West": (-26.7, 25.5),
    "Northern Cape": (-29.5, 21.0),
    "Western Cape": (-33.5, 20.5),
}

# Different spellings the location service might use -> our province name
PROVINCE_ALIASES = {
    "eastern cape": "Eastern Cape", "free state": "Free State",
    "orange free state": "Free State", "gauteng": "Gauteng",
    "kwazulu natal": "KwaZulu-Natal", "kwazulu": "KwaZulu-Natal",
    "natal": "KwaZulu-Natal", "limpopo": "Limpopo", "mpumalanga": "Mpumalanga",
    "north west": "North West", "northwest": "North West",
    "northern cape": "Northern Cape", "western cape": "Western Cape",
}

# Free location lookup (batch). It only supports http on the free plan.
GEO_URL = "http://ip-api.com/batch?fields=status,query,countryCode,regionName"

# Risk levels, from least to most serious
RISK_RANK = {"UNKNOWN": 0, "PRIVATE": 0, "CLEAN": 1, "LOW RISK": 2,
             "MEDIUM RISK": 3, "HIGH RISK": 4}

# ---------------------------------------------------------------- storage
_cache = {}                 # ip -> (time stored, result)
_cache_lock = threading.Lock()
_geo_cache = {}            # ip -> province name ('' if unknown)
SCANS = OrderedDict()       # scan id -> scan dict (kept in memory)
_scans_lock = threading.Lock()


# ---------------------------------------------------------------- IP helpers
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
IPV6_RE = re.compile(r"(?<![\w:.])[0-9a-fA-F:]{2,39}(?![\w:])")


def extract_ips(text):
    """Find every valid IP address in some text. Returns a Counter: ip -> times seen."""
    found = Counter()
    for candidate in IPV4_RE.findall(text):
        try:
            found[str(ipaddress.ip_address(candidate))] += 1
        except ValueError:
            pass  # things like 999.1.1.1 are not IPs
    for candidate in IPV6_RE.findall(text):
        if candidate.count(":") < 2:
            continue  # skips times like 12:30
        try:
            found[str(ipaddress.ip_address(candidate))] += 1
        except ValueError:
            pass
    return found


def is_public(ip):
    """Private, loopback and reserved IPs are never sent to AbuseIPDB."""
    return ipaddress.ip_address(ip).is_global


def assess_risk(score):
    if score == 0:
        return "CLEAN"
    elif score < 25:
        return "LOW RISK"
    elif score < 75:
        return "MEDIUM RISK"
    return "HIGH RISK"


def risk_class(risk):
    """CSS-friendly name: 'HIGH RISK' -> 'high'."""
    return risk.split()[0].lower()


# ---------------------------------------------------------------- AbuseIPDB lookup
def _result(ip, score=0, country="", reports=0, isp="", last_reported="",
            risk="UNKNOWN", note=""):
    return {"ip": ip, "score": score, "country": country, "reports": reports,
            "isp": isp, "last_reported": last_reported, "risk": risk, "note": note}


def check_ip(ip):
    """Look up one public IP. Never raises: problems come back as risk UNKNOWN + a note."""
    with _cache_lock:
        cached = _cache.get(ip)
    if cached and time.time() - cached[0] < CACHE_TTL:
        return dict(cached[1])

    headers = {"Accept": "application/json", "Key": API_KEY}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    try:
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=params,
                                timeout=REQUEST_TIMEOUT)
        if response.status_code == 429:
            return _result(ip, note="Rate limit reached - try again later")
        if response.status_code in (401, 403):
            return _result(ip, note="API key was rejected")
        response.raise_for_status()
        data = response.json()["data"]
        score = data["abuseConfidenceScore"]
        result = _result(
            ip,
            score=score,
            country=data.get("countryCode") or "",
            reports=data.get("totalReports", 0),
            isp=data.get("isp") or "",
            last_reported=(data.get("lastReportedAt") or "")[:10],
            risk=assess_risk(score),
        )
    except requests.Timeout:
        return _result(ip, note="Lookup timed out")
    except requests.RequestException as err:
        return _result(ip, note=f"Network error ({type(err).__name__})")
    except (KeyError, ValueError):
        return _result(ip, note="Unexpected reply from AbuseIPDB")

    with _cache_lock:
        _cache[ip] = (time.time(), result)
    return dict(result)


# ---------------------------------------------------------------- province lookup
def clean_province(name):
    """Turn 'KwaZulu-Natal', 'Kwazulu Natal', 'North-West' etc. into our province name."""
    key = re.sub(r"[^a-z]+", " ", (name or "").lower()).strip()
    return PROVINCE_ALIASES.get(key, "")


def find_provinces(ips):
    """Ask the location service which province each IP is in. Never raises.
    Returns a dict ip -> province name ('' when it could not be found)."""
    found = {}
    with _cache_lock:
        for ip in ips:
            if ip in _geo_cache:
                found[ip] = _geo_cache[ip]
    todo = [ip for ip in ips if ip not in found]
    for i in range(0, len(todo), 100):          # the service takes 100 IPs per request
        chunk = todo[i:i + 100]
        try:
            reply = requests.post(GEO_URL, json=chunk, timeout=REQUEST_TIMEOUT)
            reply.raise_for_status()
            items = reply.json()
        except (requests.RequestException, ValueError):
            continue                              # these IPs just stay without a province
        for item in items:
            if item.get("status") != "success":
                continue
            ip = item.get("query")
            in_za = item.get("countryCode") == "ZA"
            province = clean_province(item.get("regionName")) if in_za else ""
            found[ip] = province
            with _cache_lock:
                _geo_cache[ip] = province
    return found


# ---------------------------------------------------------------- building a scan
def build_map_data(results):
    """Group the South African IPs by province.
    Returns (markers for all 9 provinces, IPs outside South Africa, SA IPs with no province)."""
    groups = {name: {"name": name, "lat": lat, "lng": lng, "count": 0,
                     "worst": None, "ips": []}
              for name, (lat, lng) in PROVINCES.items()}
    outside = 0
    unplaced = 0
    for r in results:
        if r["risk"] in ("PRIVATE", "UNKNOWN"):
            continue
        if r["country"] != "ZA":
            outside += 1
            continue
        g = groups.get(r.get("province"))
        if not g:
            unplaced += 1
            continue
        g["count"] += 1
        g["ips"].append(f'{r["ip"]} ({r["score"]}/100)')
        if g["worst"] is None or RISK_RANK[r["risk"]] > RISK_RANK[g["worst"]]:
            g["worst"] = r["risk"]
    markers = list(groups.values())
    for g in markers:
        g["worst_class"] = risk_class(g["worst"]) if g["worst"] else "none"
    return markers, outside, unplaced


def run_scan(counter, source):
    """Check the IPs in `counter` and return a scan dict."""
    public = [ip for ip in counter if is_public(ip)]
    private = [ip for ip in counter if not is_public(ip)]

    # Most-seen IPs first, so the cap drops the least interesting ones
    public.sort(key=lambda ip: counter[ip], reverse=True)
    to_check = public[:MAX_IPS]
    skipped = len(public) - len(to_check)

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(check_ip, to_check))

    for ip in private:
        results.append(_result(ip, risk="PRIVATE", note="Private or reserved address"))

    # Only IPs that AbuseIPDB places in South Africa are sent for a province lookup
    za_ips = [r["ip"] for r in results if r["country"] == "ZA"]
    provinces = find_provinces(za_ips) if za_ips else {}
    for r in results:
        r["province"] = provinces.get(r["ip"], "")

    for r in results:
        r["count"] = counter[r["ip"]]
        r["risk_class"] = risk_class(r["risk"])

    results.sort(key=lambda r: (RISK_RANK[r["risk"]], r["score"], r["count"]), reverse=True)

    levels = Counter(r["risk"] for r in results)
    stats = {
        "found": len(counter),
        "checked": len(to_check),
        "clean": levels["CLEAN"],
        "low": levels["LOW RISK"],
        "medium": levels["MEDIUM RISK"],
        "high": levels["HIGH RISK"],
        "private": levels["PRIVATE"],
        "unknown": levels["UNKNOWN"],
        "skipped": skipped,
    }
    markers, outside, unplaced = build_map_data(results)

    scan = {
        "id": uuid.uuid4().hex[:12],
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": source,
        "results": results,
        "stats": stats,
        "map": markers,
        "outside": outside,
        "unplaced": unplaced,
    }
    with _scans_lock:
        SCANS[scan["id"]] = scan
        while len(SCANS) > MAX_SCANS_KEPT:
            SCANS.popitem(last=False)
    return scan


# ---------------------------------------------------------------- exports
def _safe_cell(value):
    """Stops spreadsheet programs from running text that starts with = + - @ as a formula."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def build_csv(scan):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["IP Address", "Country", "Province", "Abuse Score", "Total Reports",
                     "Seen In Log", "Risk Level", "ISP", "Last Reported", "Note"])
    for r in scan["results"]:
        writer.writerow([r["ip"], r["country"], r["province"], r["score"], r["reports"], r["count"],
                         r["risk"], _safe_cell(r["isp"]), r["last_reported"],
                         _safe_cell(r["note"])])
    return out.getvalue()


PDF_COLOURS = {
    "HIGH RISK": colors.HexColor("#f8d7da"),
    "MEDIUM RISK": colors.HexColor("#ffe5cc"),
    "LOW RISK": colors.HexColor("#fff3cd"),
    "CLEAN": colors.HexColor("#d9f2e0"),
    "PRIVATE": colors.HexColor("#e9ecef"),
    "UNKNOWN": colors.HexColor("#e9ecef"),
}


def build_pdf(scan):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=36, rightMargin=36,
                            topMargin=36, bottomMargin=36,
                            title="Threat Intelligence Report",
                            author="Madibana Maria")
    styles = getSampleStyleSheet()
    s = scan["stats"]

    story = [
        Paragraph("Threat Intelligence Report", styles["Title"]),
        Paragraph(f"Generated: {scan['timestamp']}", styles["Normal"]),
        Paragraph(f"Source: {escape(scan['source'])}", styles["Normal"]),
        Paragraph("Created by: Madibana Maria | BCIS Student, University of the Free State",
                  styles["Normal"]),
        Spacer(1, 14),
    ]

    summary = [
        ["IPs found", "Clean", "Low", "Medium", "High", "Private", "Not checked"],
        [s["found"], s["clean"], s["low"], s["medium"], s["high"], s["private"],
         s["unknown"] + s["skipped"]],
    ]
    summary_table = Table(summary, hAlign="LEFT")
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story += [summary_table, Spacer(1, 16)]

    rows = [["IP Address", "Country", "Province", "Score", "Reports", "Seen in log", "Risk level"]]
    for r in scan["results"]:
        rows.append([r["ip"], r["country"] or "-", r["province"] or "-", f'{r["score"]}/100' if r["risk"] not in
                     ("PRIVATE", "UNKNOWN") else "-", r["reports"], r["count"], r["risk"]])
    table = Table(rows, repeatRows=1, colWidths=[110, 45, 85, 50, 55, 65, 90])
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]
    for i, r in enumerate(scan["results"], start=1):
        style.append(("BACKGROUND", (0, i), (-1, i), PDF_COLOURS[r["risk"]]))
    table.setStyle(TableStyle(style))
    story.append(table)

    notes = []
    if s["skipped"]:
        notes.append(f'{s["skipped"]} public IP(s) were not checked because of the '
                     f'{MAX_IPS}-IP limit per scan.')
    if s["unknown"]:
        notes.append(f'{s["unknown"]} IP(s) could not be checked (see the CSV for the reason).')
    for n in notes:
        story += [Spacer(1, 8), Paragraph(n, styles["Italic"])]

    doc.build(story)
    return buffer.getvalue()


# ---------------------------------------------------------------- pages
def _form_error(message, status=400):
    return render_template("index.html", scan=None, error=message, max_ips=MAX_IPS), status


@app.get("/")
def index():
    return render_template("index.html", scan=None, error=None, max_ips=MAX_IPS)


@app.post("/scan")
def scan():
    text = request.form.get("ips", "")
    source = "Pasted IPs"

    upload = request.files.get("logfile")
    if upload and upload.filename:
        text += "\n" + upload.read().decode("utf-8", errors="replace")
        source = os.path.basename(upload.filename)

    counter = extract_ips(text)
    if not counter:
        return _form_error("No valid IP addresses were found. "
                           "Paste some IPs or upload a log file that contains them.")

    if not API_KEY and any(is_public(ip) for ip in counter):
        return _form_error("No AbuseIPDB API key is set. Copy .env.example to .env, "
                           "add your key, and restart the app.", 503)

    result = run_scan(counter, source)
    return redirect(url_for("results", scan_id=result["id"]))


@app.get("/results/<scan_id>")
def results(scan_id):
    scan_data = SCANS.get(scan_id)
    if not scan_data:
        return _form_error("That scan is no longer available. Please run it again.", 404)
    return render_template("index.html", scan=scan_data, error=None, max_ips=MAX_IPS)


@app.get("/export/<scan_id>.csv")
def export_csv(scan_id):
    scan_data = SCANS.get(scan_id)
    if not scan_data:
        abort(404)
    return Response(build_csv(scan_data), mimetype="text/csv", headers={
        "Content-Disposition": f"attachment; filename=threat_report_{scan_id}.csv"})


@app.get("/export/<scan_id>.pdf")
def export_pdf(scan_id):
    scan_data = SCANS.get(scan_id)
    if not scan_data:
        abort(404)
    return Response(build_pdf(scan_data), mimetype="application/pdf", headers={
        "Content-Disposition": f"attachment; filename=threat_report_{scan_id}.pdf"})


@app.errorhandler(413)
def too_large(_error):
    return _form_error("That file is too big. The limit is 2 MB.", 413)


if __name__ == "__main__":
    # Debug mode lets anyone run code on your machine if the page is exposed.
    # It is OFF unless you turn it on yourself: set FLASK_DEBUG=1
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")