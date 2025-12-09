"""
RAKSHAK - Cyber Security Awareness & Protection Toolkit
Flask backend (single-file for simplicity) with session-based storage.
"""

from flask import Flask, render_template, request, redirect, url_for, session, send_file, flash
from werkzeug.utils import secure_filename
from datetime import datetime
import os
import io
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

# Configuration
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXT = set(['txt','pdf','png','jpg','jpeg','gif','zip','rar'])
SUSPICIOUS_EXT = set(['exe','dll','scr','bat','msi','com'])
SECRET_KEY = 'change-this-secret-key'

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.secret_key = SECRET_KEY

# Ensure upload folder exists
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Utility: Initialize session storage
def init_session():
    if 'results' not in session:
        session['results'] = {
            'passwords': [],
            'phishing': [],
            'malware': [],
            'network': []
        }

# -----------------------
# Password Strength Logic
# -----------------------
import re
def analyze_password(pw: str):
    """
    Simple password scoring (0-100) and tips.
    """
    score = 0
    tips = []
    length = len(pw)

    # length score
    if length >= 12:
        score += 35
    elif length >= 8:
        score += 20
    else:
        score += 5
        tips.append("Make your password at least 8–12 characters long.")

    # variety
    if re.search(r'[a-z]', pw) and re.search(r'[A-Z]', pw):
        score += 20
    else:
        tips.append("Use both lowercase and uppercase letters.")

    if re.search(r'\d', pw):
        score += 15
    else:
        tips.append("Include numbers (0-9).")

    if re.search(r'[^A-Za-z0-9]', pw):
        score += 20
    else:
        tips.append("Include special characters (e.g., !@#$%).")

    # dictionary / common patterns (very basic)
    common = ['password','1234','qwerty','admin','letmein']
    lower = pw.lower()
    for c in common:
        if c in lower:
            score -= 25
            tips.append("Avoid common words or sequences.")

    # clamp
    score = max(0, min(100, score))

    classification = "Weak"
    if score >= 75:
        classification = "Strong"
    elif score >= 40:
        classification = "Medium"

    return {'score': score, 'classification': classification, 'tips': tips}

# -----------------------
# Phishing URL Detector
# -----------------------
from urllib.parse import urlparse
def analyze_url(url: str):
    """
    Simple heuristic checks for phishing-like patterns.
    Returns score (0-100), reasons list.
    """
    reasons = []
    score = 100
    if not url.startswith(('http://','https://')):
        reasons.append("Missing URL scheme (http/https).")
        score -= 20
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ''
    except Exception:
        hostname = ''
        reasons.append("Malformed URL.")
        score -= 30

    # IP address in domain
    import ipaddress
    try:
        if hostname:
            ipaddress.ip_address(hostname)
            reasons.append("URL uses an IP address instead of a domain name.")
            score -= 30
    except Exception:
        pass

    # suspicious TLDs or long subdomain chains
    if hostname.count('.') > 3:
        reasons.append("Suspiciously long domain/subdomain chain.")
        score -= 15

    suspicious_words = ['login','secure','update','verify','account','bank']
    for w in suspicious_words:
        if w in url.lower():
            reasons.append(f"URL contains suspicious keyword: '{w}'.")
            score -= 10

    # look for @ in URL (credential-stealing trick)
    if '@' in url:
        reasons.append("URL contains '@' character (may mask true domain).")
        score -= 20

    # final clamp
    score = max(0, min(100, score))
    classification = "Safe"
    if score < 40:
        classification = "Phishy"
    elif score < 75:
        classification = "Suspicious"

    return {'score': score, 'classification': classification, 'reasons': reasons}

# -----------------------
# Malware File Scanner (Dummy)
# -----------------------
def scan_file(filename: str):
    """
    Very basic file-scanner based on extension rules.
    """
    ext = filename.rsplit('.',1)[-1].lower() if '.' in filename else ''
    flagged = False
    reasons = []
    score = 100
    if ext in SUSPICIOUS_EXT:
        flagged = True
        reasons.append(f"Suspicious/Executable extension: .{ext}")
        score -= 80
    elif ext not in ALLOWED_EXT:
        reasons.append(f"Unknown or uncommon extension: .{ext}")
        score -= 30
    else:
        reasons.append("No immediate suspicious extension detected.")

    score = max(0, min(100, score))
    classification = "Malicious" if flagged else "Clean"
    return {'filename': filename, 'ext': ext, 'flagged': flagged, 'classification': classification, 'score': score, 'reasons': reasons}

# -----------------------
# Network Analyzer (Dummy)
# -----------------------
import random
def analyze_network(target: str):
    """
    Dummy host scanner (fake open ports) and wifi info.
    """
    open_ports = []
    for p in [21,22,23,80,443,3389,8080]:
        # pseudo-random per target
        if (hash(target)+p) % 5 == 0:
            open_ports.append({'port': p, 'service': 'tcp', 'state': 'open'})

    wifi_info = {
        'ssid': f"Home_Network_{(hash(target)%100)}",
        'signal': f"{60 + (hash(target)%30)}%",
        'encryption': random.choice(['WPA2','WPA3','WEP','Open'])
    }

    return {'target': target, 'open_ports': open_ports, 'wifi_info': wifi_info}

# -----------------------
# Routes and Views
# -----------------------
@app.route('/')
def index():
    init_session()
    return render_template('index.html')

# Password route
@app.route('/password', methods=['GET','POST'])
def password():
    init_session()
    result = None
    if request.method == 'POST':
        pw = request.form.get('password','')
        result = analyze_password(pw)
        # store
        session['results']['passwords'].append({
            'password_masked': pw[0]+'*'*(max(0,len(pw)-2))+pw[-1] if len(pw)>1 else '*',
            'analysis': result,
            'timestamp': datetime.utcnow().isoformat()
        })
        session.modified = True
    return render_template('password.html', result=result)

# Phishing route
@app.route('/phishing', methods=['GET','POST'])
def phishing():
    init_session()
    result = None
    if request.method == 'POST':
        url = request.form.get('url','')
        result = analyze_url(url)
        session['results']['phishing'].append({
            'url': url,
            'analysis': result,
            'timestamp': datetime.utcnow().isoformat()
        })
        session.modified = True
    return render_template('phishing.html', result=result)

# Malware route
@app.route('/malware', methods=['GET','POST'])
def malware():
    init_session()
    result = None
    if request.method == 'POST':
        f = request.files.get('file')
        if f:
            filename = secure_filename(f.filename)
            path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            f.save(path)
            result = scan_file(filename)
            session['results']['malware'].append({
                'filename': filename,
                'analysis': result,
                'timestamp': datetime.utcnow().isoformat()
            })
            session.modified = True
        else:
            flash("No file uploaded.", "warning")
    return render_template('malware.html', result=result)

# Network route
@app.route('/network', methods=['GET','POST'])
def network():
    init_session()
    result = None
    if request.method == 'POST':
        target = request.form.get('target','localhost')
        result = analyze_network(target)
        session['results']['network'].append({
            'target': target,
            'analysis': result,
            'timestamp': datetime.utcnow().isoformat()
        })
        session.modified = True
    return render_template('network.html', result=result)

# Awareness route
@app.route('/awareness')
def awareness():
    init_session()
    tips = [
        "Use unique passwords for each account.",
        "Enable multi-factor authentication where possible.",
        "Never click suspicious links or attachments.",
        "Keep your software and OS updated.",
        "Backup important data regularly."
    ]
    return render_template('awareness.html', tips=tips)

# Report generation (PDF)
@app.route('/report')
def report():
    init_session()
    results = session.get('results', {})
    return render_template('report.html', results=results)

@app.route('/report/download')
def download_report():
    init_session()
    results = session.get('results', {})
    # create PDF in memory
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter
    y = height - 50
    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, y, "RAKSHAK - Security Report")
    y -= 25
    c.setFont("Helvetica", 10)
    c.drawString(50, y, f"Generated: {datetime.utcnow().isoformat()} UTC")
    y -= 30

    # Passwords
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Password Analysis:")
    y -= 15
    c.setFont("Helvetica", 10)
    for p in results.get('passwords', []):
        if y < 80: c.showPage(); y = height - 50
        c.drawString(60, y, f"- {p.get('password_masked')} => {p['analysis']['classification']} ({p['analysis']['score']})")
        y -= 12
        tips = "; ".join(p['analysis'].get('tips',[]))
        c.drawString(70, y, f"  Tips: {tips}")
        y -= 18

    # Phishing
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Phishing Analysis:")
    y -= 15
    c.setFont("Helvetica", 10)
    for p in results.get('phishing', []):
        if y < 80: c.showPage(); y = height - 50
        c.drawString(60, y, f"- {p['url']} => {p['analysis']['classification']} ({p['analysis']['score']})")
        y -= 12
        reasons = "; ".join(p['analysis'].get('reasons',[]))
        c.drawString(70, y, f"  Reasons: {reasons}")
        y -= 18

    # Malware
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Malware Scans:")
    y -= 15
    c.setFont("Helvetica", 10)
    for m in results.get('malware', []):
        if y < 80: c.showPage(); y = height - 50
        c.drawString(60, y, f"- {m['filename']} => {m['analysis']['classification']} ({m['analysis']['score']})")
        y -= 12
        reasons = "; ".join(m['analysis'].get('reasons',[]))
        c.drawString(70, y, f"  Notes: {reasons}")
        y -= 18

    # Network
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Network Analysis:")
    y -= 15
    c.setFont("Helvetica", 10)
    for n in results.get('network', []):
        if y < 120: c.showPage(); y = height - 50
        c.drawString(60, y, f"- Target: {n['target']}")
        y -= 12
        wifi = n['analysis']['wifi_info']
        c.drawString(70, y, f"  Wi-Fi: SSID={wifi['ssid']}, Signal={wifi['signal']}, Encryption={wifi['encryption']}")
        y -= 12
        ports = n['analysis']['open_ports']
        c.drawString(70, y, f"  Open ports: {', '.join(str(p['port']) for p in ports) if ports else 'None'}")
        y -= 18

    c.showPage()
    c.save()
    buf.seek(0)
    return send_file(buf, as_attachment=True, download_name='rakshak_report.pdf', mimetype='application/pdf')

# Clear session results
@app.route('/clear')
def clear():
    session.pop('results', None)
    flash("Session results cleared.", "info")
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)
