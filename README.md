# SecurityScanner Pro

A comprehensive web application security scanner built with Python Flask, designed to perform automated security assessments similar to commercial tools like Indusface or Detectify.

## Features

### 🔍 Security Tests
- **Port Scanning**: Nmap-based network service discovery
- **XSS Testing**: Cross-Site Scripting vulnerability detection
- **SQL Injection**: Database injection vulnerability testing
- **SSL/TLS Analysis**: Certificate and encryption protocol testing
- **CSRF Detection**: Cross-Site Request Forgery vulnerability assessment
- **OWASP Top 10**: Comprehensive security assessment

### 📊 Professional Reporting
- **TCM-style PDF Reports**: Professional penetration testing reports
- **Executive Summary**: High-level findings for management
- **Detailed Findings**: Technical vulnerability details with payloads
- **Remediation Guidance**: Specific fix recommendations
- **Visual Charts**: Vulnerability severity distribution

### 🛡️ Security Features
- **Safe Execution**: Containerized scanning environment
- **Payload Transparency**: Shows exact payloads used in testing
- **Evidence Collection**: Captures HTTP requests/responses
- **Risk Assessment**: Automated severity classification

## Installation

### Prerequisites
- Python 3.9+
- Docker (optional)
- wkhtmltopdf (for PDF generation)
- nmap

### Local Installation

1. **Clone the repository**
\`\`\`bash
git clone <repository-url>
cd security-scanner
\`\`\`

2. **Install system dependencies**
\`\`\`bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install nmap wkhtmltopdf xvfb

# macOS
brew install nmap wkhtmltopdf
\`\`\`

3. **Install Python dependencies**
\`\`\`bash
pip install -r requirements.txt
\`\`\`

4. **Setup database**
\`\`\`bash
python scripts/setup_database.py
\`\`\`

5. **Run the application**
\`\`\`bash
python app.py
\`\`\`

### Docker Installation

1. **Build and run with Docker Compose**
\`\`\`bash
docker-compose up --build
\`\`\`

The application will be available at `http://localhost:5000`

## Usage

### Basic Scanning

1. **Enter Target URL**: Input the web application URL you want to test
2. **Select Scan Type**: Choose from available security tests
3. **Run Scan**: Click the corresponding button to start testing
4. **Review Results**: Analyze vulnerabilities, payloads, and evidence
5. **Generate Report**: Download professional PDF report

### Scan Types

#### Port Scan (Nmap)
- Discovers open ports and services
- Identifies potentially dangerous services
- Maps network attack surface

#### XSS Testing
- Tests for reflected and stored XSS
- Uses multiple payload variations
- Checks form inputs and URL parameters

#### SQL Injection Testing
- Error-based SQL injection detection
- Tests forms and parameters
- Identifies database vulnerabilities

#### SSL/TLS Testing
- Certificate validation and expiry
- Protocol security assessment
- Encryption strength analysis

#### CSRF Testing
- Missing CSRF token detection
- Form security assessment
- State-changing operation protection

#### OWASP Top 10 Scan
- Comprehensive security assessment
- Multiple vulnerability categories
- Risk scoring and prioritization

## API Endpoints

### Scanning
- `POST /scan` - Start a security scan
- `GET /scan/<scan_id>` - View scan details
- `GET /scans` - List all scans

### Reporting
- `GET /report/<scan_id>` - Download PDF report

## Configuration

### Environment Variables
- `FLASK_ENV`: Application environment (development/production)
- `SECRET_KEY`: Flask secret key for sessions
- `DATABASE_URL`: Database connection string (optional)

### Security Considerations

⚠️ **Important Security Notes**:

1. **Authorized Testing Only**: Only scan applications you own or have explicit permission to test
2. **Network Isolation**: Run in isolated environment for production use
3. **Rate Limiting**: Implement rate limiting for production deployments
4. **Access Control**: Add authentication for multi-user environments
5. **Logging**: Monitor and log all scanning activities

## Architecture

\`\`\`
security-scanner/
├── app.py                 # Main Flask application
├── modules/
│   ├── scanner_engine.py  # Core scanning logic
│   ├── report_generator.py # PDF report generation
│   └── database.py        # Database models
├── templates/             # HTML templates
├── scripts/               # Setup and utility scripts
├── reports/               # Generated PDF reports
└── requirements.txt       # Python dependencies
\`\`\`

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

## Legal Disclaimer

This tool is intended for authorized security testing only. Users are responsible for ensuring they have proper authorization before scanning any systems. Unauthorized scanning may violate laws and regulations.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Support

For issues and questions:
1. Check the documentation
2. Search existing issues
3. Create a new issue with detailed information

## Roadmap

- [ ] Additional OWASP Top 10 tests
- [ ] Integration with external vulnerability databases
- [ ] Advanced payload customization
- [ ] Multi-target scanning
- [ ] API security testing
- [ ] Mobile application testing
- [ ] Cloud security assessments
# sec_bot_paintest
