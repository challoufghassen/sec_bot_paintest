import subprocess
import requests
import ssl
import socket
from urllib.parse import urljoin, urlparse, parse_qs
import re
import time
from bs4 import BeautifulSoup
import json
import threading
from concurrent.futures import ThreadPoolExecutor
import dns.resolver
import whois
from datetime import datetime

class SecurityScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.parsed_url = urlparse(target_url)
        self.host = self.parsed_url.netloc.split(':')[0]  # Remove port if present
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.session.timeout = 10

    def fast_port_scan(self):
        """Fast basic port scan - much faster than nmap"""
        results = {
            'scan_type': 'Fast Port Scan',
            'target': self.target_url,
            'vulnerabilities': [],
            'info': [],
            'open_ports': []
        }
        
        # Common ports to scan
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 8080, 8443, 3389, 5432, 3306, 1433, 6379]
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((self.host, port))
                sock.close()
                return port if result == 0 else None
            except:
                return None
        
        # Use threading for faster scanning
        with ThreadPoolExecutor(max_workers=50) as executor:
            port_results = list(executor.map(scan_port, common_ports))
        
        open_ports = [port for port in port_results if port is not None]
        
        for port in open_ports:
            service = self._get_service_name(port)
            results['open_ports'].append({'port': port, 'service': service})
            results['info'].append({
                'type': 'Open Port',
                'details': f'Port {port} ({service}) is open'
            })
            
            # Check for dangerous services
            if port in [21, 23, 1433, 3306, 5432, 6379]:
                results['vulnerabilities'].append({
                    'name': f'Potentially Dangerous Service on Port {port}',
                    'severity': 'Medium',
                    'description': f'Service {service} on port {port} may be exposed',
                    'evidence': f'Port {port} is accessible from external network',
                    'remediation': f'Ensure {service} service is properly secured or firewalled'
                })
        
        return results

    def directory_discovery(self):
        """Directory and file discovery using wordlist"""
        results = {
            'scan_type': 'Directory Discovery',
            'target': self.target_url,
            'vulnerabilities': [],
            'found_paths': [],
            'payloads': []
        }
        
        # Common paths and files to check
        wordlist = [
            'robots.txt', 'sitemap.xml', '.htaccess', 'web.config', 
            'admin', 'administrator', 'login', 'wp-admin', 'phpmyadmin',
            'backup', 'backups', 'config', 'database', 'db',
            'test', 'dev', 'development', 'staging', 'api',
            '.git', '.svn', '.env', 'config.php', 'wp-config.php',
            'index.php~', 'index.html~', 'backup.sql', 'dump.sql',
            'error_log', 'access_log', 'logs', 'log',
            'readme.txt', 'README.md', 'changelog.txt',
            'install', 'setup', 'phpinfo.php', 'info.php','login.php'
        ]
        
        base_url = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}"
        
        def check_path(path):
            try:
                url = f"{base_url}/{path}"
                response = self.session.get(url, allow_redirects=False)
                return {
                    'path': path,
                    'url': url,
                    'status': response.status_code,
                    'size': len(response.content),
                    'response': response
                }
            except:
                return None
        
        # Check paths concurrently
        with ThreadPoolExecutor(max_workers=20) as executor:
            path_results = list(executor.map(check_path, wordlist))
        
        for result in path_results:
            if result and result['status'] in [200, 301, 302, 403]:
                results['found_paths'].append({
                    'path': result['path'],
                    'status': result['status'],
                    'size': result['size']
                })
                results['payloads'].append(result['url'])
                
                # Check for sensitive files
                if result['path'] in ['robots.txt', '.env', 'web.config', '.htaccess']:
                    if result['status'] == 200:
                        results['vulnerabilities'].append({
                            'name': f'Sensitive File Exposed: {result["path"]}',
                            'severity': 'Medium',
                            'description': f'Sensitive file {result["path"]} is accessible',
                            'evidence': f'HTTP {result["status"]} response for {result["url"]}',
                            'remediation': f'Restrict access to {result["path"]} file'
                        })
                
                # Check for admin panels
                if result['path'] in ['admin', 'administrator', 'wp-admin', 'phpmyadmin']:
                    if result['status'] == 200:
                        results['vulnerabilities'].append({
                            'name': f'Admin Panel Accessible: {result["path"]}',
                            'severity': 'Low',
                            'description': f'Admin panel at {result["path"]} is accessible',
                            'evidence': f'HTTP {result["status"]} response for {result["url"]}',
                            'remediation': 'Implement proper access controls for admin areas'
                        })
        
        return results

    def xss_test(self):
        """Test for Cross-Site Scripting (XSS) vulnerabilities"""
        results = {
            'scan_type': 'XSS Testing',
            'target': self.target_url,
            'vulnerabilities': [],
            'payloads': []
        }
        
        # XSS payloads - comprehensive list
        xss_payloads = [
            '<script>alert("XSS")</script>',
            '<img src=x onerror=alert("XSS")>',
            '<svg onload=alert("XSS")>',
            '"><script>alert("XSS")</script>',
            "'><script>alert('XSS')</script>",
            '<iframe src="javascript:alert(\'XSS\')"></iframe>',
            '<body onload=alert("XSS")>',
            '<input onfocus=alert("XSS") autofocus>',
            '<select onfocus=alert("XSS") autofocus>',
            '<textarea onfocus=alert("XSS") autofocus>',
            '<keygen onfocus=alert("XSS") autofocus>',
            '<video><source onerror="alert(\'XSS\')">',
            '<audio src=x onerror=alert("XSS")>',
            '<details open ontoggle=alert("XSS")>',
            '<marquee onstart=alert("XSS")>',
            'javascript:alert("XSS")',
            '<script>confirm("XSS")</script>',
            '<script>prompt("XSS")</script>',
            '"><img src=x onerror=alert("XSS")>',
            "'><img src=x onerror=alert('XSS')>",
            '<script src="data:text/javascript,alert(\'XSS\')"></script>',
            '<object data="data:text/html,<script>alert(\'XSS\')</script>">',
            '<embed src="data:text/html,<script>alert(\'XSS\')</script>">',
            '<link rel=stylesheet href="data:text/css,body{background:url(javascript:alert(\'XSS\'))}">',
            '<div style="background:url(javascript:alert(\'XSS\'))">',
            '<style>@import"javascript:alert(\'XSS\')";</style>',
            '<meta http-equiv="refresh" content="0;url=javascript:alert(\'XSS\')">',
            '<form><button formaction="javascript:alert(\'XSS\')">XSS</button></form>',
            '<isindex action="javascript:alert(\'XSS\')" type=submit>',
            '<table background="javascript:alert(\'XSS\')">',
        ]
        
        try:
            response = self.session.get(self.target_url)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            # Test forms for XSS
            for form in forms:
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                inputs = form.find_all(['input', 'textarea'])
                
                for payload in xss_payloads:
                    results['payloads'].append(payload)
                    form_data = {}
                    
                    for input_tag in inputs:
                        name = input_tag.get('name')
                        input_type = input_tag.get('type', 'text')
                        
                        if name and input_type not in ['submit', 'button', 'hidden']:
                            form_data[name] = payload
                    
                    if form_data:
                        target_url = urljoin(self.target_url, action) if action else self.target_url
                        
                        try:
                            if method == 'post':
                                test_response = self.session.post(target_url, data=form_data)
                            else:
                                test_response = self.session.get(target_url, params=form_data)
                            
                            # Check for reflected XSS
                            if payload in test_response.text:
                                # Check if it's actually executable (not encoded)
                                if '<script>' in test_response.text or 'onerror=' in test_response.text or 'onload=' in test_response.text:
                                    results['vulnerabilities'].append({
                                        'name': 'Reflected XSS Vulnerability',
                                        'severity': 'High',
                                        'description': 'Reflected Cross-Site Scripting vulnerability detected',
                                        'payload': payload,
                                        'evidence': f'Payload reflected in response without proper encoding',
                                        'remediation': 'Implement proper input validation and output encoding'
                                    })
                                    break
                            
                            # Check for potential stored XSS indicators
                            if any(indicator in test_response.text.lower() for indicator in ['stored', 'saved', 'comment added', 'post created']):
                                # Make another request to see if payload persists
                                verify_response = self.session.get(target_url)
                                if payload in verify_response.text:
                                    results['vulnerabilities'].append({
                                        'name': 'Stored XSS Vulnerability',
                                        'severity': 'Critical',
                                        'description': 'Stored Cross-Site Scripting vulnerability detected',
                                        'payload': payload,
                                        'evidence': f'Payload persists in application and reflects on subsequent requests',
                                        'remediation': 'Implement proper input validation, output encoding, and content filtering'
                                    })
                                    break
                                    
                        except:
                            continue
            
            # Test URL parameters for XSS
            if '?' in self.target_url:
                base_url = self.target_url.split('?')[0]
                original_params = dict(parse_qs(urlparse(self.target_url).query))
                
                for param_name in original_params.keys():
                    for payload in xss_payloads[:10]:  # Test fewer payloads for URL params
                        test_params = original_params.copy()
                        test_params[param_name] = [payload]
                        
                        try:
                            test_response = self.session.get(base_url, params=test_params)
                            
                            if payload in test_response.text:
                                if '<script>' in test_response.text or 'onerror=' in test_response.text:
                                    results['vulnerabilities'].append({
                                        'name': 'Reflected XSS in URL Parameter',
                                        'severity': 'High',
                                        'description': f'XSS vulnerability in URL parameter: {param_name}',
                                        'payload': payload,
                                        'evidence': f'Payload reflected in response via URL parameter',
                                        'remediation': 'Validate and encode URL parameters before output'
                                    })
                                    break
                        except:
                            continue
            
            # Test common XSS vectors in URL path
            xss_paths = [
                '/<script>alert("XSS")</script>',
                '/<img src=x onerror=alert("XSS")>',
                '/<svg onload=alert("XSS")>'
            ]
            
            base_url = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}"
            for xss_path in xss_paths:
                try:
                    test_url = base_url + xss_path
                    test_response = self.session.get(test_url)
                    
                    if xss_path[1:] in test_response.text:  # Remove leading slash
                        results['vulnerabilities'].append({
                            'name': 'XSS in URL Path',
                            'severity': 'Medium',
                            'description': 'XSS vulnerability in URL path',
                            'payload': xss_path,
                            'evidence': f'XSS payload reflected in error page or response',
                            'remediation': 'Properly encode URL path components in error messages'
                        })
                        break
                except:
                    continue
                    
        except Exception as e:
            results['error'] = str(e)
        
        return results

    def osint_reconnaissance(self):
        """OSINT (Open Source Intelligence) gathering"""
        results = {
            'scan_type': 'OSINT Reconnaissance',
            'target': self.target_url,
            'vulnerabilities': [],
            'info': [],
            'domain_info': {}
        }
        
        try:
            # DNS Information
            try:
                dns_info = {}
                record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME']
                
                for record_type in record_types:
                    try:
                        answers = dns.resolver.resolve(self.host, record_type)
                        dns_info[record_type] = [str(answer) for answer in answers]
                    except:
                        dns_info[record_type] = []
                
                results['domain_info']['dns'] = dns_info
                
                # Check for SPF/DMARC records
                if dns_info.get('TXT'):
                    has_spf = any('v=spf1' in txt for txt in dns_info['TXT'])
                    has_dmarc = any('v=DMARC1' in txt for txt in dns_info['TXT'])
                    
                    if not has_spf:
                        results['vulnerabilities'].append({
                            'name': 'Missing SPF Record',
                            'severity': 'Low',
                            'description': 'Domain lacks SPF record for email security',
                            'evidence': 'No SPF record found in DNS TXT records',
                            'remediation': 'Implement SPF record to prevent email spoofing'
                        })
                    
                    if not has_dmarc:
                        results['vulnerabilities'].append({
                            'name': 'Missing DMARC Record',
                            'severity': 'Low',
                            'description': 'Domain lacks DMARC record for email security',
                            'evidence': 'No DMARC record found in DNS TXT records',
                            'remediation': 'Implement DMARC record for email authentication'
                        })
                        
            except Exception as e:
                results['info'].append({'type': 'DNS Error', 'details': str(e)})
            
            # WHOIS Information
            try:
                whois_info = whois.whois(self.host)
                if whois_info:
                    results['domain_info']['whois'] = {
                        'registrar': str(whois_info.registrar) if whois_info.registrar else 'Unknown',
                        'creation_date': str(whois_info.creation_date) if whois_info.creation_date else 'Unknown',
                        'expiration_date': str(whois_info.expiration_date) if whois_info.expiration_date else 'Unknown',
                        'name_servers': whois_info.name_servers if whois_info.name_servers else []
                    }
                    
                    # Check domain expiration
                    if whois_info.expiration_date:
                        try:
                            exp_date = whois_info.expiration_date
                            if isinstance(exp_date, list):
                                exp_date = exp_date[0]
                            
                            days_until_expiry = (exp_date - datetime.now()).days
                            if days_until_expiry < 30:
                                results['vulnerabilities'].append({
                                    'name': 'Domain Expiring Soon',
                                    'severity': 'Medium',
                                    'description': f'Domain expires in {days_until_expiry} days',
                                    'evidence': f'Domain expiration date: {exp_date}',
                                    'remediation': 'Renew domain registration before expiration'
                                })
                        except:
                            pass
                            
            except Exception as e:
                results['info'].append({'type': 'WHOIS Error', 'details': str(e)})
            
            # Subdomain enumeration (basic)
            subdomains = ['www', 'mail', 'ftp', 'admin', 'test', 'dev', 'api', 'blog']
            found_subdomains = []
            
            for subdomain in subdomains:
                try:
                    full_domain = f"{subdomain}.{self.host}"
                    dns.resolver.resolve(full_domain, 'A')
                    found_subdomains.append(full_domain)
                except:
                    pass
            
            if found_subdomains:
                results['info'].append({
                    'type': 'Subdomains Found',
                    'details': ', '.join(found_subdomains)
                })
                
        except Exception as e:
            results['info'].append({'type': 'OSINT Error', 'details': str(e)})
        
        return results

    def broken_access_control_test(self):
        """Test for Broken Access Control (OWASP #1)"""
        results = {
            'scan_type': 'Broken Access Control',
            'target': self.target_url,
            'vulnerabilities': [],
            'payloads': []
        }
        
        # IDOR (Insecure Direct Object Reference) testing
        idor_payloads = [
            '?id=1', '?id=2', '?id=admin', '?user_id=1', '?user_id=2',
            '?file=../../../etc/passwd', '?file=../web.config',
            '?page=admin', '?role=admin', '?access=admin'
        ]
        
        for payload in idor_payloads:
            try:
                test_url = self.target_url + payload
                response = self.session.get(test_url)
                results['payloads'].append(test_url)
                
                # Check for potential IDOR
                if any(keyword in response.text.lower() for keyword in ['user', 'admin', 'password', 'email', 'profile']):
                    if response.status_code == 200:
                        results['vulnerabilities'].append({
                            'name': 'Potential IDOR Vulnerability',
                            'severity': 'High',
                            'description': 'Possible Insecure Direct Object Reference detected',
                            'payload': payload,
                            'evidence': f'Suspicious content found in response from {test_url}',
                            'remediation': 'Implement proper access controls and object reference validation'
                        })
                        break
                        
            except:
                continue
        
        return results

    def cryptographic_failures_test(self):
        """Test for Cryptographic Failures (OWASP #2)"""
        results = {
            'scan_type': 'Cryptographic Failures',
            'target': self.target_url,
            'vulnerabilities': [],
            'info': []
        }
        
        try:
            # Check HTTPS usage
            if self.parsed_url.scheme != 'https':
                results['vulnerabilities'].append({
                    'name': 'Unencrypted HTTP Connection',
                    'severity': 'High',
                    'description': 'Website uses unencrypted HTTP instead of HTTPS',
                    'evidence': f'URL scheme is {self.parsed_url.scheme}',
                    'remediation': 'Implement HTTPS with valid SSL certificate'
                })
                return results
            
            # SSL/TLS Configuration check
            hostname = self.parsed_url.hostname
            port = self.parsed_url.port or 443
            
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    
                    # Check weak ciphers
                    if cipher and len(cipher) >= 3:
                        cipher_suite = cipher[0]
                        if any(weak in cipher_suite for weak in ['RC4', 'DES', 'MD5']):
                            results['vulnerabilities'].append({
                                'name': 'Weak Cipher Suite',
                                'severity': 'Medium',
                                'description': f'Weak cipher suite in use: {cipher_suite}',
                                'evidence': f'SSL cipher: {cipher_suite}',
                                'remediation': 'Configure server to use strong cipher suites only'
                            })
                    
                    # Check certificate validity
                    if cert:
                        not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                        days_until_expiry = (not_after - datetime.now()).days
                        
                        if days_until_expiry < 30:
                            severity = 'High' if days_until_expiry < 7 else 'Medium'
                            results['vulnerabilities'].append({
                                'name': 'SSL Certificate Expiring Soon',
                                'severity': severity,
                                'description': f'SSL certificate expires in {days_until_expiry} days',
                                'evidence': f'Certificate expires on {cert["notAfter"]}',
                                'remediation': 'Renew SSL certificate before expiration'
                            })
                            
        except Exception as e:
            results['vulnerabilities'].append({
                'name': 'SSL/TLS Configuration Error',
                'severity': 'Medium',
                'description': 'Unable to properly assess SSL/TLS configuration',
                'evidence': str(e),
                'remediation': 'Verify SSL/TLS configuration and certificate validity'
            })
        
        return results

    def injection_test(self):
        """Test for Injection vulnerabilities (OWASP #3)"""
        results = {
            'scan_type': 'Injection Testing',
            'target': self.target_url,
            'vulnerabilities': [],
            'payloads': []
        }
        
        # Command Injection payloads
        cmd_payloads = [
            '; ls', '| whoami', '&& id', '; cat /etc/passwd',
            '`whoami`', '$(whoami)', '; ping -c 1 127.0.0.1'
        ]
        
        # SQL Injection payloads
        sql_payloads = [
            "' OR '1'='1", "' OR 1=1--", "' UNION SELECT NULL--",
            "'; DROP TABLE users--", "' AND 1=2--"
        ]
        
        try:
            response = self.session.get(self.target_url)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            for form in forms:
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                inputs = form.find_all(['input', 'textarea'])
                
                # Test Command Injection
                for payload in cmd_payloads:
                    results['payloads'].append(payload)
                    form_data = {}
                    
                    for input_tag in inputs:
                        name = input_tag.get('name')
                        if name and input_tag.get('type') != 'submit':
                            form_data[name] = payload
                    
                    if form_data:
                        target_url = urljoin(self.target_url, action) if action else self.target_url
                        
                        try:
                            if method == 'post':
                                test_response = self.session.post(target_url, data=form_data)
                            else:
                                test_response = self.session.get(target_url, params=form_data)
                            
                            # Check for command injection indicators
                            cmd_indicators = ['uid=', 'gid=', 'root:', '/bin/', 'PING']
                            if any(indicator in test_response.text for indicator in cmd_indicators):
                                results['vulnerabilities'].append({
                                    'name': 'Command Injection Vulnerability',
                                    'severity': 'Critical',
                                    'description': 'Command injection vulnerability detected',
                                    'payload': payload,
                                    'evidence': f'Command execution indicators found in response',
                                    'remediation': 'Implement proper input validation and avoid system command execution'
                                })
                                break
                                
                        except:
                            continue
                
                # Test SQL Injection
                for payload in sql_payloads:
                    results['payloads'].append(payload)
                    form_data = {}
                    
                    for input_tag in inputs:
                        name = input_tag.get('name')
                        if name and input_tag.get('type') != 'submit':
                            form_data[name] = payload
                    
                    if form_data:
                        target_url = urljoin(self.target_url, action) if action else self.target_url
                        
                        try:
                            if method == 'post':
                                test_response = self.session.post(target_url, data=form_data)
                            else:
                                test_response = self.session.get(target_url, params=form_data)
                            
                            # Check for SQL errors
                            sql_errors = [
                                r"SQL syntax.*MySQL", r"Warning.*mysql_.*", r"PostgreSQL.*ERROR",
                                r"sqlite3.OperationalError", r"Microsoft.*ODBC.*SQL Server"
                            ]
                            
                            for error_pattern in sql_errors:
                                if re.search(error_pattern, test_response.text, re.IGNORECASE):
                                    results['vulnerabilities'].append({
                                        'name': 'SQL Injection Vulnerability',
                                        'severity': 'Critical',
                                        'description': 'SQL injection vulnerability detected',
                                        'payload': payload,
                                        'evidence': f'SQL error detected in response',
                                        'remediation': 'Use parameterized queries and input validation'
                                    })
                                    break
                                    
                        except:
                            continue
                            
        except Exception as e:
            results['error'] = str(e)
        
        return results

    def security_misconfiguration_test(self):
        """Test for Security Misconfiguration (OWASP #5)"""
        results = {
            'scan_type': 'Security Misconfiguration',
            'target': self.target_url,
            'vulnerabilities': [],
            'info': []
        }
        
        try:
            response = self.session.get(self.target_url)
            headers = response.headers
            
            # Check security headers
            security_headers = {
                'X-Frame-Options': 'Missing X-Frame-Options header (Clickjacking protection)',
                'X-Content-Type-Options': 'Missing X-Content-Type-Options header',
                'X-XSS-Protection': 'Missing X-XSS-Protection header',
                'Strict-Transport-Security': 'Missing HSTS header',
                'Content-Security-Policy': 'Missing Content Security Policy header'
            }
            
            for header, description in security_headers.items():
                if header not in headers:
                    results['vulnerabilities'].append({
                        'name': f'Missing Security Header: {header}',
                        'severity': 'Medium',
                        'description': description,
                        'evidence': f'Header {header} not found in HTTP response',
                        'remediation': f'Add {header} header to HTTP responses'
                    })
            
            # Check for information disclosure
            server_header = headers.get('Server', '')
            if server_header:
                results['info'].append({
                    'type': 'Server Information',
                    'details': f'Server: {server_header}'
                })
                
                # Check for version disclosure
                if re.search(r'\d+\.\d+', server_header):
                    results['vulnerabilities'].append({
                        'name': 'Server Version Disclosure',
                        'severity': 'Low',
                        'description': 'Server version information disclosed in headers',
                        'evidence': f'Server header: {server_header}',
                        'remediation': 'Configure server to hide version information'
                    })
            
            # Check for default pages
            default_paths = ['/server-info', '/server-status', '/info.php', '/phpinfo.php']
            for path in default_paths:
                try:
                    test_url = urljoin(self.target_url, path)
                    test_response = self.session.get(test_url)
                    if test_response.status_code == 200:
                        results['vulnerabilities'].append({
                            'name': f'Default/Info Page Accessible: {path}',
                            'severity': 'Medium',
                            'description': f'Default information page {path} is accessible',
                            'evidence': f'HTTP 200 response for {test_url}',
                            'remediation': f'Remove or restrict access to {path}'
                        })
                except:
                    continue
                    
        except Exception as e:
            results['error'] = str(e)
        
        return results

    def ssrf_test(self):
        """Test for Server-Side Request Forgery (OWASP #10)"""
        results = {
            'scan_type': 'SSRF Testing',
            'target': self.target_url,
            'vulnerabilities': [],
            'payloads': []
        }
        
        # SSRF payloads
        ssrf_payloads = [
            'http://127.0.0.1:80',
            'http://localhost:22',
            'http://169.254.169.254/latest/meta-data/',  # AWS metadata
            'file:///etc/passwd',
            'http://0.0.0.0:80',
            'http://[::1]:80'
        ]
        
        try:
            response = self.session.get(self.target_url)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            for form in forms:
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                inputs = form.find_all(['input', 'textarea'])
                
                for payload in ssrf_payloads:
                    results['payloads'].append(payload)
                    form_data = {}
                    
                    for input_tag in inputs:
                        name = input_tag.get('name')
                        input_type = input_tag.get('type', 'text')
                        
                        if name and input_type not in ['submit', 'button']:
                            # Try URL-like parameters
                            if any(keyword in name.lower() for keyword in ['url', 'link', 'fetch', 'proxy', 'redirect']):
                                form_data[name] = payload
                            else:
                                form_data[name] = 'test'
                    
                    if form_data:
                        target_url = urljoin(self.target_url, action) if action else self.target_url
                        
                        try:
                            if method == 'post':
                                test_response = self.session.post(target_url, data=form_data, timeout=5)
                            else:
                                test_response = self.session.get(target_url, params=form_data, timeout=5)
                            
                            # Check for SSRF indicators
                            ssrf_indicators = ['root:', 'daemon:', 'bin:', 'sys:', 'adm:', 'mail:', 'ftp:']
                            if any(indicator in test_response.text for indicator in ssrf_indicators):
                                results['vulnerabilities'].append({
                                    'name': 'Server-Side Request Forgery (SSRF)',
                                    'severity': 'High',
                                    'description': 'SSRF vulnerability allows server-side requests',
                                    'payload': payload,
                                    'evidence': f'Internal system information leaked in response',
                                    'remediation': 'Implement URL validation and restrict internal network access'
                                })
                                break
                                
                        except requests.exceptions.Timeout:
                            # Timeout might indicate SSRF attempt
                            continue
                        except:
                            continue
                            
        except Exception as e:
            results['error'] = str(e)
        
        return results

    def lfi_test(self):
        """Test for Local File Inclusion (LFI) vulnerabilities"""
        results = {
            'scan_type': 'Local File Inclusion (LFI)',
            'target': self.target_url,
            'vulnerabilities': [],
            'payloads': []
        }
        
        # LFI payloads
        lfi_payloads = [
            '../../../etc/passwd',
            '..\\..\\..\\windows\\system32\\drivers\\etc\\hosts',
            '../../../../etc/passwd',
            '..%2F..%2F..%2Fetc%2Fpasswd',
            '....//....//....//etc/passwd',
            '%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd',
            '..%252f..%252f..%252fetc%252fpasswd',
            '/etc/passwd',
            'C:\\windows\\system32\\drivers\\etc\\hosts',
            '/proc/version',
            '/proc/self/environ',
            '../../../var/log/apache2/access.log',
            '../../../../var/www/html/config.php'
        ]
        
        try:
            response = self.session.get(self.target_url)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            # Test forms
            for form in forms:
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                inputs = form.find_all(['input', 'textarea'])
                
                for payload in lfi_payloads:
                    results['payloads'].append(payload)
                    form_data = {}
                    
                    for input_tag in inputs:
                        name = input_tag.get('name')
                        input_type = input_tag.get('type', 'text')
                        
                        if name and input_type not in ['submit', 'button']:
                            # Focus on file-related parameters
                            if any(keyword in name.lower() for keyword in ['file', 'path', 'page', 'include', 'template', 'view']):
                                form_data[name] = payload
                            else:
                                form_data[name] = 'test'
                
                if form_data:
                    target_url = urljoin(self.target_url, action) if action else self.target_url
                    
                    try:
                        if method == 'post':
                            test_response = self.session.post(target_url, data=form_data)
                        else:
                            test_response = self.session.get(target_url, params=form_data)
                        
                        # Check for LFI indicators
                        lfi_indicators = [
                            'root:x:0:0:', 'daemon:', 'bin:', 'sys:', 'adm:', 'mail:', 'ftp:',
                            'www-data:', 'nobody:', 'mysql:', 'postgres:', 'apache:',
                            '# localhost', '127.0.0.1', 'localhost',
                            'Linux version', 'GNU/Linux', 'kernel',
                            '<?php', 'mysql_connect', 'mysqli_connect'
                        ]
                        
                        for indicator in lfi_indicators:
                            if indicator in test_response.text:
                                results['vulnerabilities'].append({
                                    'name': 'Local File Inclusion (LFI)',
                                    'severity': 'High',
                                    'description': 'LFI vulnerability allows reading local files',
                                    'payload': payload,
                                    'evidence': f'File content indicators found: {indicator}',
                                    'remediation': 'Implement proper input validation and avoid direct file inclusion'
                                })
                                return results  # Found LFI, no need to continue
                            
                    except:
                        continue
    
            # Test URL parameters
            if '?' in self.target_url:
                base_url = self.target_url.split('?')[0]
                for payload in lfi_payloads[:5]:  # Test fewer payloads for URL params
                    try:
                        test_response = self.session.get(base_url, params={'file': payload, 'page': payload})
                        
                        lfi_indicators = ['root:x:0:0:', 'daemon:', 'Linux version', '<?php']
                        for indicator in lfi_indicators:
                            if indicator in test_response.text:
                                results['vulnerabilities'].append({
                                    'name': 'Local File Inclusion (LFI) - URL Parameter',
                                    'severity': 'High',
                                    'description': 'LFI vulnerability in URL parameters',
                                    'payload': payload,
                                    'evidence': f'File content indicators found: {indicator}',
                                    'remediation': 'Validate and sanitize URL parameters'
                                })
                                return results
                    except:
                        continue
                    
        except Exception as e:
            results['error'] = str(e)
        
        return results

    def owasp_top10_scan(self):
        """Comprehensive OWASP Top 10 scan"""
        results = {
            'scan_type': 'OWASP Top 10 Comprehensive Scan',
            'target': self.target_url,
            'vulnerabilities': [],
            'summary': {}
        }
        
        # Run all OWASP Top 10 tests
        owasp_tests = [
            ('Broken Access Control', self.broken_access_control_test),
            ('Cryptographic Failures', self.cryptographic_failures_test),
            ('Injection', self.injection_test),
            ('XSS', self.xss_test),
            ('Security Misconfiguration', self.security_misconfiguration_test),
            ('SSRF', self.ssrf_test),
            ('LFI', self.lfi_test)
        ]
        
        all_vulnerabilities = []
        
        for test_name, test_func in owasp_tests:
            try:
                print(f"Running {test_name} test...")  # Debug output
                test_results = test_func()
                all_vulnerabilities.extend(test_results.get('vulnerabilities', []))
                results['summary'][test_name] = f"Completed - {len(test_results.get('vulnerabilities', []))} issues found"
            except Exception as e:
                print(f"Error in {test_name}: {str(e)}")  # Debug output
                results['summary'][test_name] = f'Error: {str(e)}'
        
        # Categorize vulnerabilities by severity
        severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
        
        for vuln in all_vulnerabilities:
            severity = vuln.get('severity', 'Low')
            severity_counts[severity] += 1
        
        results['vulnerabilities'] = all_vulnerabilities
        results['summary'].update({
            'total_vulnerabilities': len(all_vulnerabilities),
            'severity_breakdown': severity_counts,
            'risk_score': self._calculate_risk_score(severity_counts)
        })
        
        return results

    def _get_service_name(self, port):
        """Get service name for port"""
        services = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 993: 'IMAPS',
            995: 'POP3S', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 3389: 'RDP',
            5432: 'PostgreSQL', 3306: 'MySQL', 1433: 'MSSQL', 6379: 'Redis'
        }
        return services.get(port, 'Unknown')

    def _calculate_risk_score(self, severity_counts):
        """Calculate overall risk score"""
        weights = {'Critical': 10, 'High': 7, 'Medium': 4, 'Low': 1}
        total_score = sum(count * weights[severity] for severity, count in severity_counts.items())
        max_possible = 100
        return min(total_score, max_possible)
