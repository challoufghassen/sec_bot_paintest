from flask import Flask, render_template, request, jsonify, send_file
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import os
import json
from modules.scanner_engine import SecurityScanner
from modules.report_generator import ReportGenerator
from modules.database import db, ScanResult, Vulnerability
import uuid
import requests
import textwrap
import logging

# --- Configuration ---
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET', 'your-secret-key-change-this')
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///security_scanner.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# initialize DB (assuming modules.database.db is SQLAlchemy instance)
db.init_app(app)
with app.app_context():
    db.create_all()

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Report generator instance (re-usable)
report_generator = ReportGenerator()

# --- Helpers for chat/report formatting ---
def format_vulnerabilities_for_prompt(vulns):
    """
    Convert vulnerability ORM objects into a compact, LLM-friendly list.
    Each item: Name / Severity / Short description / Evidence / Payload / Remediation (if present)
    """
    lines = []
    for v in vulns:
        lines.append(f"- Name: {v.name}")
        lines.append(f"  Severity: {v.severity}")
        # preserve short descriptions
        desc = (v.description or "").strip().replace("\n", " ")
        if len(desc) > 800:
            desc = desc[:797] + "..."
        lines.append(f"  Description: {desc}")
        if getattr(v, "evidence", None):
            ev = (v.evidence or "").strip().replace("\n", " ")
            lines.append(f"  Evidence: {ev[:1000]}")
        if getattr(v, "payload", None):
            pl = (v.payload or "").strip().replace("\n", " ")
            lines.append(f"  Payload: {pl[:800]}")
        if getattr(v, "remediation", None):
            rem = (v.remediation or "").strip().replace("\n", " ")
            lines.append(f"  Remediation (existing): {rem[:800]}")
        lines.append("")  # blank line between entries
    return "\n".join(lines)

def build_report_block(scan_result, vulnerabilities):
    """
    Build the textual report block to send into the LLM system prompt.
    Will include executive summary (generated), findings, recommendations, methodology & tools.
    Truncates large sections to prevent huge prompt.
    """
    # Basic metadata
    meta = [
        f"Scan ID: {scan_result.scan_id}",
        f"Target URL: {scan_result.target_url}",
        f"Scan Type: {scan_result.scan_type}",
        f"Scan Date (UTC): {scan_result.created_at.strftime('%Y-%m-%d %H:%M:%S')}"
    ]
    meta_block = "\n".join(meta)

    # Use ReportGenerator helper to create executive summary & recommendations (if available)
    exec_summary = report_generator._generate_executive_summary(vulnerabilities)
    recommendations = report_generator._generate_recommendations(vulnerabilities)
    methodology = report_generator._get_methodology()
    tools_used = report_generator._get_tools_used()

    # Vulnerabilities formatted block
    vuln_block = format_vulnerabilities_for_prompt(vulnerabilities)

    # Combine
    full = (
        "=== SCAN METADATA ===\n"
        f"{meta_block}\n\n"
        "=== EXECUTIVE SUMMARY ===\n"
        f"{exec_summary}\n\n"
        "=== DETAILED FINDINGS ===\n"
        f"{vuln_block}\n\n"
        "=== RECOMMENDATIONS (report generator) ===\n"
        f"{json.dumps(recommendations, ensure_ascii=False, indent=2)}\n\n"
        "=== METHODOLOGY ===\n"
        f"{methodology}\n\n"
        "=== TOOLS USED ===\n"
        f"{json.dumps(tools_used, ensure_ascii=False, indent=2)}\n"
    )

    # Truncate if too long (keeps prompt reasonable). Tunable.
    return truncate_report(full, max_chars=14000)

def truncate_report(text, max_chars=14000):
    """Truncate text to max_chars but try to keep whole findings (split at entries)."""
    if len(text) <= max_chars:
        return text
    # naive truncation with a note
    truncated = text[:max_chars - 200]
    truncated += "\n\n[TRUNCATED] The report was too long to include in full. Provide concise answers."
    return truncated

def build_system_prompt(report_block=None):
    """
    Build the system-level prompt for the LLM, inserting the report block if provided.
    The system prompt instructs the model exactly how to use the report (prioritize fixes, give PoC, remediation code).
    """
    base = textwrap.dedent("""
    You are SecurityBot Pro, an advanced AI cybersecurity expert assistant.
    You specialize in:
    - Web Application Security (OWASP Top 10)
    - Penetration Testing & Vulnerability Assessment
    - Secure Coding Practices
    - Incident Response & Threat Analysis
    - Cryptography & Network Security

    Instructions:
    1) Use the SCAN REPORT provided (if any) as the authoritative context about the target.
    2) For each finding, produce:
       - A short one-line summary (name + severity)
       - Root cause analysis (concise)
       - Concrete remediation steps (ordered by priority)
       - Example patches or config snippets (where applicable) with language/context (e.g., Python/Flask, SQL param examples, nginx config)
       - Short estimated effort (low/medium/high)
       - Any quick mitigations (temporary, to reduce risk immediately)
    3) Provide an overall prioritized remediation roadmap (Critical->High->Medium->Low) and a short executive summary at the top.
    4) Where relevant, map findings to OWASP Top 10 categories and CVSS-like severity guidance.
    5) If evidence or payloads are provided in the report, reference them in the remediation guidance.
    6) Use bullet points, code blocks, and clearly labeled sections. Keep answers actionable and avoid vague generalities.
    7) If the report is missing information necessary to produce a mitigation, list the exact missing artifacts (e.g., "full request/response with headers", "stacktrace", "DB schema") and a minimal test case that the devs can run.

    ALWAYS prioritize safety: do NOT provide actual exploit code that would enable immediate automated attack. Provide PoC-level safe examples (sanitized, non-destructive) and remediation code.
    """)

    if report_block:
        # Insert the report inside a delimiter so the LLM clearly knows what's report content
        return base + "\n\n=== START SCAN REPORT ===\n" + report_block + "\n=== END SCAN REPORT ===\n"
    else:
        return base + "\n\n[Note] No scan report was provided with this chat request."

# --- Routes: scan & chat (existing endpoints kept, scan code unchanged) ---

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scripts')
def scripts():
    return send_file(os.path.join(os.path.dirname(os.path.abspath(__file__)), '5', 'indexx.html'))

@app.route('/scan', methods=['POST'])
def start_scan():
    data = request.get_json()
    target_url = data.get('url')
    scan_type = data.get('scan_type')

    if not target_url:
        return jsonify({'error': 'URL is required'}), 400

    # Generate unique scan ID
    scan_id = str(uuid.uuid4())

    # Initialize scanner
    scanner = SecurityScanner(target_url)

    try:
        # Perform the requested scan (kept your original mapping)
        if scan_type == 'port_scan':
            results = scanner.fast_port_scan()
        elif scan_type == 'directory':
            results = scanner.directory_discovery()
        elif scan_type == 'osint':
            results = scanner.osint_reconnaissance()
        elif scan_type == 'access_control':
            results = scanner.broken_access_control_test()
        elif scan_type == 'crypto':
            results = scanner.cryptographic_failures_test()
        elif scan_type == 'injection':
            results = scanner.injection_test()
        elif scan_type == 'misconfiguration':
            results = scanner.security_misconfiguration_test()
        elif scan_type == 'ssrf':
            results = scanner.ssrf_test()
        elif scan_type == 'owasp':
            results = scanner.owasp_top10_scan()
        elif scan_type == 'lfi':
            results = scanner.lfi_test()
        elif scan_type == 'xss':
            results = scanner.xss_test()
        else:
            return jsonify({'error': 'Invalid scan type'}), 400

        # Save results to database
        scan_result = ScanResult(
            scan_id=scan_id,
            target_url=target_url,
            scan_type=scan_type,
            status='completed',
            results=json.dumps(results),
            created_at=datetime.utcnow()
        )
        db.session.add(scan_result)

        # Save individual vulnerabilities
        for vuln in results.get('vulnerabilities', []):
            vulnerability = Vulnerability(
                scan_id=scan_id,
                name=vuln['name'],
                severity=vuln['severity'],
                description=vuln['description'],
                payload=vuln.get('payload', ''),
                evidence=vuln.get('evidence', ''),
                remediation=vuln.get('remediation', '')
            )
            db.session.add(vulnerability)

        db.session.commit()

        return jsonify({
            'scan_id': scan_id,
            'status': 'completed',
            'results': results
        })

    except Exception as e:
        logger.exception("Scan error")
        return jsonify({'error': str(e)}), 500

# --- CHAT endpoint: now supports injecting latest report into system prompt ---
@app.route('/chat', methods=['POST'])
def chat_with_ai():
    """
    Expects JSON:
    {
      "message": "<user message>",
      "scan_id": "<optional-scan-id>",     # if provided, include that scan report in the system prompt
      "use_latest": true|false             # optional, default true when scan_id not provided
    }
    """
    try:
        data = request.get_json()
        message = (data or {}).get('message', '') or ''
        message = message.strip()
        scan_id = (data or {}).get('scan_id', None)
        use_latest = (data or {}).get('use_latest', True)

        if not message:
            return jsonify({'error': 'Message is required'}), 400

        # Get GROQ/OpenAI API key from env var (do NOT hardcode keys in source)
        GROQ_API_KEY = os.environ.get("GROQ_API_KEY")
        if not GROQ_API_KEY:
            logger.error("GROQ_API_KEY not set in environment")
            return jsonify({'error': 'Server misconfiguration: GROQ_API_KEY not set'}), 500

        GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {GROQ_API_KEY}",
            "Content-Type": "application/json"
        }

        # Prepare report_block (None if no report will be added)
        report_block = None

        if scan_id:
            # If a scan_id is provided, fetch that exact scan
            scan_result = ScanResult.query.filter_by(scan_id=scan_id).first()
            if not scan_result:
                return jsonify({'error': 'Scan not found for provided scan_id'}), 404
            vulnerabilities = Vulnerability.query.filter_by(scan_id=scan_id).order_by(Vulnerability.id).all()
            report_block = build_report_block(scan_result, vulnerabilities)

        else:
            # No scan_id provided: optionally attach the latest scan if allowed
            if use_latest:
                latest_scan = ScanResult.query.order_by(ScanResult.created_at.desc()).first()
                if latest_scan:
                    vulnerabilities = Vulnerability.query.filter_by(scan_id=latest_scan.scan_id).order_by(Vulnerability.id).all()
                    report_block = build_report_block(latest_scan, vulnerabilities)
                    logger.info(f"Using latest scan_id={latest_scan.scan_id} in system prompt.")
                else:
                    # No scans exist in DB — we'll continue but let the user know
                    logger.info("No scans found in DB; continuing without report block.")
                    report_block = None
            else:
                logger.info("use_latest is false and no scan_id provided; continuing without report block.")
                report_block = None

        system_prompt = build_system_prompt(report_block=report_block)

        # Build payload messages
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": message}
        ]

        payload = {
            "model": "llama3-70b-8192",
            "messages": messages,
            "temperature": 0.2,
            "max_tokens": 1400,
            "top_p": 1,
            "stream": False
        }

        # Call LLM provider
        response = requests.post(GROQ_API_URL, headers=headers, json=payload, timeout=60)
        logger.info(f"Groq API Status: {response.status_code}")

        if response.status_code == 200:
            result = response.json()
            # Defensive extraction
            ai_response = ""
            try:
                ai_response = result['choices'][0]['message']['content']
            except Exception:
                ai_response = json.dumps(result)

            return jsonify({
                'response': ai_response,
                'model': payload['model'],
                'timestamp': datetime.utcnow().isoformat()
            })
        else:
            logger.error(f"Groq API Error: {response.status_code} - {response.text}")
            return jsonify({
                'error': f'Groq API error: {response.status_code}',
                'details': response.text
            }), 500

    except requests.exceptions.Timeout:
        logger.exception("Request to LLM timed out")
        return jsonify({'error': 'Request timeout - please try again'}), 500
    except requests.exceptions.ConnectionError:
        logger.exception("Connection error to LLM provider")
        return jsonify({'error': 'Connection error - check your internet / provider'}), 500
    except Exception as e:
        logger.exception("Unexpected chat error")
        return jsonify({'error': f'Chat error: {str(e)}'}), 500


@app.route('/report/<scan_id>')
def generate_report(scan_id):
    try:
        # Get scan results from database
        scan_result = ScanResult.query.filter_by(scan_id=scan_id).first()
        if not scan_result:
            return jsonify({'error': 'Scan not found'}), 404

        vulnerabilities = Vulnerability.query.filter_by(scan_id=scan_id).all()

        # Generate PDF report
        pdf_path = report_generator.generate_report(scan_result, vulnerabilities)

        return send_file(pdf_path, as_attachment=True,
                         download_name=f'security_report_{scan_id}.pdf')

    except Exception as e:
        logger.exception("Report generation error")
        return jsonify({'error': str(e)}), 500


@app.route('/scans')
def list_scans():
    scans = ScanResult.query.order_by(ScanResult.created_at.desc()).all()
    return render_template('scans.html', scans=scans)


@app.route('/scan/<scan_id>')
def view_scan(scan_id):
    scan_result = ScanResult.query.filter_by(scan_id=scan_id).first()
    if not scan_result:
        return "Scan not found", 404

    vulnerabilities = Vulnerability.query.filter_by(scan_id=scan_id).all()
    results = json.loads(scan_result.results)

    return render_template('scan_details.html',
                           scan=scan_result,
                           vulnerabilities=vulnerabilities,
                           results=results)


@app.route('/scans/delete-all', methods=['POST'])
def delete_all_scans():
    try:
        Vulnerability.query.delete()
        ScanResult.query.delete()
        db.session.commit()
        return jsonify({'success': True, 'message': 'All scan history deleted successfully'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    # Use env var FLASK_DEBUG if you want debug mode, but don't leave debug=True in prod
    debug_flag = os.environ.get('FLASK_DEBUG', 'False').lower() in ('1', 'true', 'yes')
    app.run(debug=debug_flag, host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
