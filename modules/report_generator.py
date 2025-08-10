from jinja2 import Template
import pdfkit
import matplotlib.pyplot as plt
import io
import base64
from datetime import datetime
import json
import os

class ReportGenerator:
    def __init__(self):
        self.template_dir = 'templates/reports'
        os.makedirs(self.template_dir, exist_ok=True)
        os.makedirs('reports', exist_ok=True)

    def generate_report(self, scan_result, vulnerabilities):
        """Generate comprehensive penetration testing PDF report"""
        # Parse results
        results = json.loads(scan_result.results)

        # Generate charts
        severity_chart = self._generate_severity_chart(vulnerabilities)

        # Prepare report data
        report_data = {
            'scan_id': scan_result.scan_id,
            'target_url': scan_result.target_url,
            'scan_type': scan_result.scan_type,
            'scan_date': scan_result.created_at.strftime('%Y-%m-%d %H:%M:%S'),
            'vulnerabilities': vulnerabilities,
            'results': results,
            'severity_chart': severity_chart,
            'executive_summary': self._generate_executive_summary(vulnerabilities),
            'methodology': self._get_methodology(),
            'tools_used': self._get_tools_used(),
            'recommendations': self._generate_recommendations(vulnerabilities)
        }

        # Generate HTML report
        html_content = self._render_html_template(report_data)

        # Convert to PDF
        pdf_path = f'reports/security_report_{scan_result.scan_id}.pdf'

        options = {
            'page-size': 'A4',
            'margin-top': '0.75in',
            'margin-right': '0.75in',
            'margin-bottom': '0.75in',
            'margin-left': '0.75in',
            'encoding': "UTF-8",
            'no-outline': None,
            'enable-local-file-access': None
        }

        pdfkit.from_string(html_content, pdf_path, options=options)

        return pdf_path

    def generate_plain_text(self, scan_result, vulnerabilities, include_examples=True):
        """
        Produce a compact plain-text representation of the report suitable for including
        inside an LLM system prompt. Includes exec summary, findings and recommendations.
        """
        results = json.loads(scan_result.results or "{}")
        exec_summary = self._generate_executive_summary(vulnerabilities)
        recommendations = self._generate_recommendations(vulnerabilities)
        methodology = self._get_methodology()
        tools_used = self._get_tools_used()

        lines = []
        lines.append(f"Target: {scan_result.target_url}")
        lines.append(f"Scan ID: {scan_result.scan_id}")
        lines.append(f"Scan Type: {scan_result.scan_type}")
        lines.append(f"Scan Date: {scan_result.created_at.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        lines.append("EXECUTIVE SUMMARY:")
        lines.append(exec_summary)
        lines.append("")
        lines.append("FINDINGS:")
        for v in vulnerabilities:
            sev = getattr(v, "severity", "Unknown")
            lines.append(f"- {v.name} | Severity: {sev}")
            # keep description short
            desc = (v.description or "").replace("\n", " ").strip()
            if len(desc) > 400:
                desc = desc[:397] + "..."
            lines.append(f"  Description: {desc}")
            if getattr(v, "payload", None):
                payload = (v.payload or "").strip()
                if len(payload) > 300:
                    payload = payload[:297] + "..."
                lines.append(f"  Payload: {payload}")
            if getattr(v, "evidence", None):
                ev = (v.evidence or "").strip()
                lines.append(f"  Evidence: {ev[:400]}")
            if getattr(v, "remediation", None):
                rem = (v.remediation or "").strip()
                lines.append(f"  Remediation (current): {rem[:400]}")
            lines.append("")

        lines.append("RECOMMENDATIONS (GENERAL):")
        for r in recommendations:
            lines.append(f"- {r}")

        lines.append("")
        lines.append("METHODOLOGY:")
        lines.append(methodology[:2000])
        lines.append("")
        lines.append("TOOLS USED:")
        lines.extend([f"- {t}" for t in tools_used])

        # Join and return with a reasonable max length
        txt = "\n".join(lines)
        if len(txt) > 14000:
            txt = txt[:13980] + "\n\n[TRUNCATED]"
        return txt

    def _generate_severity_chart(self, vulnerabilities):
        """Generate severity distribution pie chart"""
        severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}

        for vuln in vulnerabilities:
            sev = getattr(vuln, 'severity', 'Low') or 'Low'
            if sev not in severity_counts:
                severity_counts.setdefault(sev, 0)
            severity_counts[sev] += 1

        # Create pie chart
        plt.figure(figsize=(8, 6))
        # note: color palette is present but matplotlib default colors will be used if not desired
        sizes = list(severity_counts.values())
        labels = [f'{k} ({v})' for k, v in severity_counts.items() if v > 0]

        if sum(sizes) > 0:
            plt.pie([v for v in sizes if v > 0], labels=labels, autopct='%1.1f%%')
            plt.title('Vulnerability Severity Distribution')
        else:
            plt.text(0.5, 0.5, 'No Vulnerabilities Found', ha='center', va='center')
            plt.title('Vulnerability Severity Distribution')

        # Convert to base64 string
        img_buffer = io.BytesIO()
        plt.savefig(img_buffer, format='png', bbox_inches='tight', dpi=150)
        img_buffer.seek(0)
        img_string = base64.b64encode(img_buffer.read()).decode()
        plt.close()

        return img_string

    def _generate_executive_summary(self, vulnerabilities):
        """Generate executive summary"""
        total_vulns = len(vulnerabilities)
        critical_count = sum(1 for v in vulnerabilities if getattr(v, 'severity', '') == 'Critical')
        high_count = sum(1 for v in vulnerabilities if getattr(v, 'severity', '') == 'High')

        if total_vulns == 0:
            return "The security assessment revealed no significant vulnerabilities in the target application."

        risk_level = "Critical" if critical_count > 0 else "High" if high_count > 0 else "Medium"

        summary = (
            f"This penetration testing assessment identified {total_vulns} security vulnerabilities "
            f"in the target application. The overall risk level is assessed as {risk_level}.\n\n"
            f"Key findings include:\n"
            f"- {critical_count} Critical severity vulnerabilities\n"
            f"- {high_count} High severity vulnerabilities\n"
            f"- {sum(1 for v in vulnerabilities if getattr(v, 'severity', '') == 'Medium')} Medium severity vulnerabilities\n"
            f"- {sum(1 for v in vulnerabilities if getattr(v, 'severity', '') == 'Low')} Low severity vulnerabilities\n\n"
            "Immediate attention is required for Critical and High severity vulnerabilities to prevent potential security breaches."
        )

        return summary

    def _get_methodology(self):
        """Return testing methodology"""
        return (
            "The security assessment was conducted using a combination of automated tools and manual testing techniques:\n\n"
            "1. Reconnaissance: Information gathering about the target application\n"
            "2. Port Scanning: Network service discovery using Nmap\n"
            "3. Vulnerability Scanning: Automated detection of common vulnerabilities\n"
            "4. Manual Testing: In-depth analysis of identified attack vectors\n"
            "5. Exploitation: Proof-of-concept demonstrations where applicable\n"
            "6. Documentation: Comprehensive reporting of findings and recommendations\n\n"
            "The assessment follows OWASP Testing Guide methodology and industry best practices."
        )

    def _get_tools_used(self):
        """Return list of tools used"""
        return [
            "Nmap - Network port scanner",
            "Custom XSS Scanner - Cross-site scripting detection",
            "Custom SQLi Scanner - SQL injection testing",
            "SSL/TLS Analyzer - Certificate and protocol analysis",
            "CSRF Detector - Cross-site request forgery testing",
            "Python Requests - HTTP client library",
            "BeautifulSoup - HTML parsing and analysis"
        ]

    def _generate_recommendations(self, vulnerabilities):
        """Generate security recommendations"""
        recommendations = [
            "Implement a comprehensive security development lifecycle (SDLC)",
            "Conduct regular security assessments and penetration testing",
            "Implement proper input validation and output encoding",
            "Use parameterized queries to prevent SQL injection",
            "Implement CSRF protection for all state-changing operations",
            "Keep all software components and dependencies up to date",
            "Implement proper error handling to prevent information disclosure",
            "Use HTTPS encryption for all communications",
            "Implement proper session management and authentication controls",
            "Conduct security awareness training for development teams"
        ]

        vuln_types = set(v.name for v in vulnerabilities)

        if any('XSS' in vtype for vtype in vuln_types):
            recommendations.insert(0, "URGENT: Implement XSS protection through input validation and output encoding")

        if any('SQL' in vtype for vtype in vuln_types):
            recommendations.insert(0, "CRITICAL: Implement parameterized queries to prevent SQL injection")

        return recommendations

    def _render_html_template(self, data):
        """Render HTML template for PDF generation"""
        template_content = """
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>Security Assessment Report</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 0; padding: 20px; }
                .header { text-align: center; border-bottom: 2px solid #333; padding-bottom: 20px; }
                .section { margin: 30px 0; }
                .vulnerability { border: 1px solid #ddd; margin: 10px 0; padding: 15px; }
                .critical { border-left: 5px solid #dc3545; }
                .high { border-left: 5px solid #fd7e14; }
                .medium { border-left: 5px solid #ffc107; }
                .low { border-left: 5px solid #28a745; }
                .chart { text-align: center; margin: 20px 0; }
                table { width: 100%; border-collapse: collapse; margin: 10px 0; }
                th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
                th { background-color: #f2f2f2; }
                .code { background-color: #f8f9fa; padding: 10px; font-family: monospace; }
            </style>
        </head>
        <body>
            <div class="header">
                <h1>Security Assessment Report</h1>
                <p><strong>Target:</strong> {{ target_url }}</p>
                <p><strong>Scan Date:</strong> {{ scan_date }}</p>
                <p><strong>Scan ID:</strong> {{ scan_id }}</p>
            </div>

            <div class="section">
                <h2>Executive Summary</h2>
                <p>{{ executive_summary }}</p>
            </div>

            <div class="section">
                <h2>Vulnerability Overview</h2>
                <div class="chart">
                    <img src="data:image/png;base64,{{ severity_chart }}" alt="Severity Chart" style="max-width: 100%;">
                </div>
            </div>

            <div class="section">
                <h2>Detailed Findings</h2>
                {% for vuln in vulnerabilities %}
                <div class="vulnerability {{ vuln.severity.lower() if vuln.severity else '' }}">
                    <h3>{{ vuln.name }}</h3>
                    <p><strong>Severity:</strong> {{ vuln.severity }}</p>
                    <p><strong>Description:</strong> {{ vuln.description }}</p>
                    {% if vuln.payload %}
                    <p><strong>Payload Used:</strong></p>
                    <div class="code">{{ vuln.payload }}</div>
                    {% endif %}
                    {% if vuln.evidence %}
                    <p><strong>Evidence:</strong> {{ vuln.evidence }}</p>
                    {% endif %}
                    <p><strong>Remediation:</strong> {{ vuln.remediation }}</p>
                </div>
                {% endfor %}
            </div>

            <div class="section">
                <h2>Methodology</h2>
                <p>{{ methodology }}</p>
            </div>

            <div class="section">
                <h2>Tools Used</h2>
                <ul>
                {% for tool in tools_used %}
                    <li>{{ tool }}</li>
                {% endfor %}
                </ul>
            </div>

            <div class="section">
                <h2>Recommendations</h2>
                <ol>
                {% for rec in recommendations %}
                    <li>{{ rec }}</li>
                {% endfor %}
                </ol>
            </div>
        </body>
        </html>
        """

        template = Template(template_content)
        return template.render(**data)
