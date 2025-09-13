# nikto_scanner/views.py - UPDATED dengan Worker Integration
# MENAMBAHKAN: Worker signal integration untuk monitoring

from django.shortcuts import render, redirect
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.conf import settings
from django.core.cache import cache
import cohere
import json
import os
import re
import subprocess
import time
import requests
import logging
from datetime import datetime
from urllib.parse import urljoin, urlparse
from core.models import ScanResult

# TAMBAHAN: Import Redis helper functions
from core.redis_utils import send_scan_signal, estimate_scan_duration, cleanup_old_signals

COHERE_API_KEY = "S4Buo0FoKrGCjvvTLKcjEiCaFW729gDBFE9612cQ"

# EXISTING FUNCTIONS - TIDAK DIUBAH (keep semua fungsi yang sudah ada)

def quick_connectivity_check(target_url):
    """Quick check apakah target reachable sebelum NIKTO scan"""
    try:
        import requests
        response = requests.get(
            target_url,
            timeout=15,
            verify=False,
            headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
        )
        print(f"✅ Target reachable - Status: {response.status_code}")
        return True
    except Exception as e:
        print(f"❌ Target not reachable: {str(e)}")
        return False

def deduplicate_vulnerabilities(vulnerabilities):
    """Menghilangkan duplikasi berdasarkan type dan description"""
    seen = set()
    unique_vulns = []
    
    for vuln in vulnerabilities:
        vuln_type = str(vuln.get('type', '')).strip().lower()
        vuln_desc = str(vuln.get('description', '')).strip().lower()
        
        vuln_desc_clean = re.sub(r'\s+', ' ', vuln_desc)
        vuln_desc_clean = vuln_desc_clean.replace(':', '').replace(',', '').replace('.', '')
        
        fingerprint = f"{vuln_type}||{vuln_desc_clean[:80]}"
        
        if fingerprint not in seen:
            seen.add(fingerprint)
            unique_vulns.append(vuln)
    
    return unique_vulns

class SecureSiteAwareScanner:
    """Scanner yang bisa detect SQL injection, XSS, dll"""
    
    def __init__(self, target_url, timeout=15):
        self.target_url = target_url
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
    def scan_all_vulnerabilities(self):
        """scan yang bisa detect SQL injection, XSS, dll"""
        print(f"🔍 Starting security scan for {self.target_url}")
        
        vulnerabilities = []
        
        critical_vulns = self.scan_critical_vulnerabilities()
        vulnerabilities.extend(critical_vulns)
        
        other_vulns = self.scan_other_vulnerabilities()
        vulnerabilities.extend(other_vulns)
        
        security_features = self.scan_positive_security_features()
        vulnerabilities.extend(security_features)
        
        print(f"✅ Security scan complete: {len(vulnerabilities)} items found")
        return vulnerabilities
    
    def scan_critical_vulnerabilities(self):
        """scan SQL injection, XSS, dll"""
        vulns = []
        
        sql_vulns = self.test_sql_injection()
        vulns.extend(sql_vulns)
        
        xss_vulns = self.test_xss_vulnerabilities()
        vulns.extend(xss_vulns)
        
        cmd_vulns = self.test_command_injection()
        vulns.extend(cmd_vulns)
        
        upload_vulns = self.test_file_upload_vulnerabilities()
        vulns.extend(upload_vulns)
        
        return vulns
    
    def test_sql_injection(self):
        """test SQL injection"""
        vulns = []
        
        sql_payloads = ["' OR '1'='1' --", "admin'--", "' OR 1=1 --"]
        login_endpoints = ['/login', '/admin/login', '/auth/login']
        
        for endpoint in login_endpoints:
            test_url = urljoin(self.target_url, endpoint)
            
            try:
                response = self.session.get(test_url, timeout=self.timeout)
                if response.status_code == 200 and ('login' in response.text.lower() or 'username' in response.text.lower()):
                    
                    for payload in sql_payloads:
                        post_data = {'username': payload, 'password': payload}
                        post_response = self.session.post(test_url, data=post_data, timeout=self.timeout)
                        
                        success_indicators = ['welcome', 'dashboard', 'logged in', 'success', 'home']
                        error_indicators = ['sql syntax', 'mysql_fetch', 'database error', 'sqlite', 'postgresql']
                        
                        content_lower = post_response.text.lower()
                        
                        if (any(indicator in content_lower for indicator in success_indicators) or
                            any(indicator in content_lower for indicator in error_indicators)):
                            
                            vulns.append({
                                'type': 'SQL Injection',
                                'severity': 'critical',
                                'description': f'SQL injection vulnerability detected in login form at {endpoint}',
                                'path': endpoint,
                                'payload': payload,
                                'method': 'POST',
                                'evidence': 'Authentication bypass or SQL error detected',
                                'impact': 'Complete database compromise, authentication bypass, data theft',
                                'recommendation': 'Use parameterized queries/prepared statements immediately',
                                'cvss_score': 9.8,
                                'source': 'application_scanner'
                            })
                            print(f"🚨 CRITICAL: SQL Injection found at {endpoint}")
                            return vulns
                            
            except Exception as e:
                print(f"Error testing SQL injection on {test_url}: {e}")
        
        return vulns
    
    def test_xss_vulnerabilities(self):
        """test XSS"""
        vulns = []
        
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')"
        ]
        
        search_endpoints = ['/search', '/query', '/find']
        search_params = ['q', 'search', 'query', 'term']
        
        for endpoint in search_endpoints:
            test_url = urljoin(self.target_url, endpoint)
            
            try:
                for param in search_params:
                    for payload in xss_payloads:
                        response = self.session.get(
                            test_url,
                            params={param: payload},
                            timeout=self.timeout
                        )
                        
                        if payload in response.text or payload.lower() in response.text.lower():
                            vulns.append({
                                'type': 'Cross-Site Scripting (XSS)',
                                'severity': 'high',
                                'description': f'Reflected XSS vulnerability detected at {endpoint}',
                                'path': endpoint,
                                'parameter': param,
                                'payload': payload,
                                'method': 'GET',
                                'evidence': f'XSS payload reflected unescaped in response',
                                'impact': 'Session hijacking, credential theft, malicious content injection',
                                'recommendation': 'Implement proper input validation and output encoding',
                                'cvss_score': 8.1,
                                'source': 'application_scanner'
                            })
                            print(f"🚨 HIGH: XSS vulnerability found at {endpoint}")
                            return vulns
                    
            except Exception as e:
                print(f"Error testing XSS on {test_url}: {e}")
        
        return vulns
    
    def test_command_injection(self):
        """test command injection"""
        vulns = []
        
        cmd_payloads = ["; ls -la", "&& id", "| whoami", "; cat /etc/passwd"]
        cmd_endpoints = ['/ping', '/traceroute', '/nslookup', '/dig']
        cmd_params = ['host', 'target', 'ip', 'domain']
        
        for endpoint in cmd_endpoints:
            test_url = urljoin(self.target_url, endpoint)
            
            try:
                response = self.session.get(test_url, timeout=self.timeout)
                if response.status_code == 200:
                    
                    for param in cmd_params:
                        for payload in cmd_payloads:
                            test_payload = f"google.com{payload}"
                            post_data = {param: test_payload}
                            post_response = self.session.post(test_url, data=post_data, timeout=self.timeout)
                            
                            command_indicators = [
                                'uid=', 'gid=', 'total ', 'drwx', 'bin/', 'usr/', 'etc/', 'root:',
                                'www-data', 'apache', 'nginx', 'passwd', '/home/'
                            ]
                            
                            content = post_response.text.lower()
                            if any(indicator in content for indicator in command_indicators):
                                vulns.append({
                                    'type': 'Command Injection',
                                    'severity': 'critical',
                                    'description': f'Command injection vulnerability detected at {endpoint}',
                                    'path': endpoint,
                                    'parameter': param,
                                    'payload': test_payload,
                                    'method': 'POST',
                                    'evidence': 'System command output detected in response',
                                    'impact': 'Remote code execution, complete server compromise',
                                    'recommendation': 'Avoid system calls, use safe APIs, validate all input',
                                    'cvss_score': 9.9,
                                    'source': 'application_scanner'
                                })
                                print(f"🚨 CRITICAL: Command Injection found at {endpoint}")
                                return vulns
                            
            except Exception as e:
                print(f"Error testing command injection on {test_url}: {e}")
        
        return vulns
    
    def test_file_upload_vulnerabilities(self):
        """test file upload"""
        vulns = []
        
        upload_endpoints = ['/upload', '/file/upload', '/admin/upload']
        
        for endpoint in upload_endpoints:
            test_url = urljoin(self.target_url, endpoint)
            
            try:
                response = self.session.get(test_url, timeout=self.timeout)
                if response.status_code == 200 and ('upload' in response.text.lower() or 'file' in response.text.lower()):
                    
                    dangerous_content = '<?php system($_GET["cmd"]); ?>'
                    files = {'file': ('shell.php', dangerous_content, 'application/x-php')}
                    
                    upload_response = self.session.post(test_url, files=files, timeout=self.timeout)
                    
                    success_indicators = ['uploaded', 'file saved', 'upload complete', 'successful', 'shell.php']
                    content = upload_response.text.lower()
                    
                    if any(indicator in content for indicator in success_indicators):
                        vulns.append({
                            'type': 'Unrestricted File Upload',
                            'severity': 'critical',
                            'description': f'Unrestricted file upload vulnerability at {endpoint}',
                            'path': endpoint,
                            'method': 'POST',
                            'evidence': 'Successfully uploaded potentially malicious PHP file',
                            'impact': 'Remote code execution, malware distribution, server compromise',
                            'recommendation': 'Implement strict file type validation and content scanning',
                            'cvss_score': 9.1,
                            'source': 'application_scanner'
                        })
                        print(f"🚨 CRITICAL: File Upload vulnerability found at {endpoint}")
                        return vulns
                            
            except Exception as e:
                print(f"Error testing file upload on {test_url}: {e}")
        
        return vulns
    
    def scan_other_vulnerabilities(self):
        """scan vulnerability lainnya"""
        vulns = []
        
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            
            missing_headers = []
            security_headers = ['X-Frame-Options', 'X-Content-Type-Options', 'X-XSS-Protection']
            
            for header in security_headers:
                if header not in response.headers:
                    missing_headers.append(header)
            
            if missing_headers:
                vulns.append({
                    'type': 'Missing Security Headers',
                    'severity': 'medium',
                    'description': f'Missing security headers: {", ".join(missing_headers)}',
                    'path': '/',
                    'method': 'GET',
                    'evidence': f'Headers not found: {", ".join(missing_headers)}',
                    'impact': 'Reduced protection against various attacks',
                    'recommendation': 'Implement missing security headers',
                    'cvss_score': 4.3,
                    'source': 'application_scanner'
                })
            
            server_header = response.headers.get('Server', '')
            if server_header and ('/' in server_header or 'apache' in server_header.lower()):
                vulns.append({
                    'type': 'Server Information Disclosure',
                    'severity': 'low',
                    'description': 'Server version disclosed in headers',
                    'path': '/',
                    'method': 'GET',
                    'evidence': f'Server: {server_header}',
                    'impact': 'Information leakage for attackers',
                    'recommendation': 'Hide server version information',
                    'cvss_score': 2.1,
                    'source': 'application_scanner'
                })
                
        except Exception as e:
            print(f"Error scanning other vulnerabilities: {e}")
        
        return vulns
    
    def scan_positive_security_features(self):
        """scan positive features"""
        security_features = []
        
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            
            security_headers = [
                'X-Frame-Options', 'X-Content-Type-Options', 'Strict-Transport-Security',
                'Content-Security-Policy', 'Referrer-Policy', 'X-XSS-Protection'
            ]
            
            present_headers = []
            for header in security_headers:
                if header in response.headers:
                    present_headers.append(header)
            
            if len(present_headers) >= 6:
                security_features.append({
                    'type': 'Comprehensive Security Headers',  
                    'severity': 'info',
                    'description': f'Excellent security headers: {", ".join(present_headers)}',
                    'path': '/',
                    'method': 'GET',
                    'evidence': f'{len(present_headers)}/6 headers present',
                    'impact': 'POSITIVE: Strong security implementation',
                    'recommendation': 'Maintain current security configuration',
                    'cvss_score': 0.0,
                    'source': 'application_scanner',
                    'is_positive': True
                })
                print(f"✅ POSITIVE: Comprehensive security headers detected")
                
        except Exception as e:
            print(f"Error scanning positive features: {e}")
        
        return security_features

def run_traditional_nikto_scan(target, scan_type):
    """NIKTO command yang sesuai dengan manual test"""
    
    print(f"🔍 Pre-scan connectivity check...")
    if not quick_connectivity_check(target):
        print("⚠️ Target not reachable, NIKTO scan likely to fail")
        timeout_multiplier = 0.5  
    else:
        print("✅ Target reachable, proceeding with full scan")
        timeout_multiplier = 1.0
    
    if scan_type == 'basic':
        base_timeout = 180
        cmd_timeout = 15
        test_level = "5"
    elif scan_type == 'full':
        base_timeout = 300
        cmd_timeout = 20
        test_level = "1,2,3,4,5,6,7,8,9"
    else:
        base_timeout = 120
        cmd_timeout = 10
        test_level = "1,2"
    
    timeout_seconds = int(base_timeout * timeout_multiplier)
    
    cmd_parts = [
        "nikto",
        "-h", target,
        "-timeout", str(cmd_timeout),
        "-maxtime", str(timeout_seconds - 30),
        "-T", test_level
    ]
    
    cmd = " ".join(cmd_parts)
    
    max_retries = 2
    
    for attempt in range(max_retries):
        try:
            if attempt > 0:
                print(f"🔄 NIKTO retry attempt {attempt + 1}/{max_retries}")
                timeout_seconds = int(timeout_seconds * 0.8)
                cmd_parts[5] = str(timeout_seconds - 30)
                cmd = " ".join(cmd_parts)
            
            print(f"🔧 Running NIKTO command: {cmd}")
            print(f"⏰ Timeout set to: {timeout_seconds} seconds")
            
            process = subprocess.Popen(
                cmd, 
                shell=True,
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE, 
                text=True,
                bufsize=1,
                universal_newlines=True
            )
            
            try:
                stdout, stderr = process.communicate(timeout=timeout_seconds)
                return_code = process.returncode
                
                print(f"📊 NIKTO Process completed:")
                print(f"   Return code: {return_code}")
                print(f"   STDOUT length: {len(stdout)} chars")
                print(f"   STDERR length: {len(stderr)} chars")
                
                if stderr:
                    print(f"⚠️ NIKTO STDERR: {stderr[:200]}...")
                
                print(f"🔍 NIKTO RAW OUTPUT (first 300 chars):")
                print(f"'{stdout[:300]}'")
                print(f"🔍 NIKTO RAW OUTPUT (last 300 chars):")
                print(f"'{stdout[-300:]}'")
                
                if len(stdout.strip()) > 50:
                    print(f"✅ NIKTO produced output, parsing...")
                    parsed_results = parse_nikto_output_restore(stdout)
                    
                    if len(parsed_results) > 0:
                        print(f"✅ NIKTO parsing successful: {len(parsed_results)} findings")
                        return parsed_results
                    else:
                        print(f"⚠️ NIKTO parsing found no vulnerabilities")
                        return []
                else:
                    print(f"⚠️ NIKTO output too short: {len(stdout)} chars")
                    if attempt < max_retries - 1:
                        print("🔄 Retrying with different parameters...")
                        continue
                    else:
                        return []
                        
            except subprocess.TimeoutExpired:
                print(f"⏰ NIKTO process timeout after {timeout_seconds} seconds")
                try:
                    process.kill()
                    process.wait(timeout=5)
                except:
                    pass
                
                if attempt < max_retries - 1:
                    print("🔄 Retrying with shorter timeout...")
                    continue
                else:
                    print("❌ NIKTO scan failed after all timeout retries")
                    return []
                    
        except Exception as e:
            print(f"❌ NIKTO scan error: {e}")
            if attempt < max_retries - 1:
                print("🔄 Retrying after error...")
                continue
            else:
                return []
    
    return []

def run_ssl_tls_scan(target):
    """SSL/TLS vulnerability scan"""
    import ssl
    import socket
    from urllib.parse import urlparse
    
    vulnerabilities = []
    
    try:
        parsed = urlparse(target)
        hostname = parsed.hostname or parsed.path
        port = parsed.port or (443 if target.startswith('https') else 80)
        
        print(f"🔒 SSL/TLS scan for {hostname}:{port}")
        
        if not target.startswith('https://'):
            vulnerabilities.append({
                'type': 'No HTTPS',
                'severity': 'medium',
                'description': 'Website not using HTTPS - data transmitted in plaintext',
                'path': '/',
                'method': 'GET',
                'evidence': 'HTTP protocol detected instead of HTTPS',
                'impact': 'Data interception, man-in-the-middle attacks possible',
                'recommendation': 'Implement HTTPS with valid SSL/TLS certificate',
                'cvss_score': 5.3,
                'source': 'ssl_scanner'
            })
            return vulnerabilities
        
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                protocol = ssock.version()
                
                print(f"✅ SSL connection successful: {protocol}")
                
                if protocol in ['TLSv1', 'TLSv1.1']:
                    vulnerabilities.append({
                        'type': 'Weak TLS Protocol',
                        'severity': 'medium',
                        'description': f'Weak TLS protocol {protocol} supported',
                        'path': '/',
                        'method': 'GET',
                        'evidence': f'TLS version: {protocol}',
                        'impact': 'Vulnerable to protocol downgrade attacks',
                        'recommendation': 'Disable TLS 1.0/1.1, use TLS 1.2+ only',
                        'cvss_score': 4.8,
                        'source': 'ssl_scanner'
                    })
                
                if cipher and len(cipher) >= 3:
                    cipher_name = cipher[0]
                    if any(weak in cipher_name.upper() for weak in ['RC4', 'DES', 'MD5', 'NULL']):
                        vulnerabilities.append({
                            'type': 'Weak Cipher Suite',
                            'severity': 'medium',
                            'description': f'Weak cipher suite detected: {cipher_name}',
                            'path': '/',
                            'method': 'GET',
                            'evidence': f'Cipher: {cipher_name}',
                            'impact': 'Cryptographic weakness, data decryption possible',
                            'recommendation': 'Configure strong cipher suites only',
                            'cvss_score': 5.1,
                            'source': 'ssl_scanner'
                        })
                
                if protocol in ['TLSv1.2', 'TLSv1.3'] and len(vulnerabilities) == 0:
                    vulnerabilities.append({
                        'type': 'Strong SSL/TLS Configuration',
                        'severity': 'info',
                        'description': f'Excellent SSL/TLS setup with {protocol}',
                        'path': '/',
                        'method': 'GET',
                        'evidence': f'Protocol: {protocol}, Strong cipher suite',
                        'impact': 'POSITIVE: Excellent transport layer security',
                        'recommendation': 'Maintain current SSL/TLS configuration',
                        'cvss_score': 0.0,
                        'source': 'ssl_scanner',
                        'is_positive': True
                    })
                    print(f"✅ POSITIVE: Strong SSL/TLS configuration detected")
        
    except socket.timeout:
        vulnerabilities.append({
            'type': 'SSL Connection Timeout',
            'severity': 'low',
            'description': 'SSL connection timeout - possible SSL/TLS issues',
            'path': '/',
            'method': 'GET',
            'evidence': 'Connection timeout during SSL handshake',
            'impact': 'Service availability issues',
            'recommendation': 'Check SSL/TLS configuration and server performance',
            'cvss_score': 2.1,
            'source': 'ssl_scanner'
        })
    except Exception as e:
        print(f"⚠️ SSL scan error: {e}")
        vulnerabilities.append({
            'type': 'SSL Scan Error',
            'severity': 'info',
            'description': f'SSL scan could not complete: {str(e)}',
            'path': '/',
            'method': 'GET',
            'evidence': f'Error: {str(e)}',
            'impact': 'Unable to assess SSL/TLS security',
            'recommendation': 'Manual SSL/TLS assessment recommended',
            'cvss_score': 0.0,
            'source': 'ssl_scanner'
        })
    
    print(f"🔒 SSL/TLS scan completed: {len(vulnerabilities)} findings")
    return vulnerabilities

def run_custom_nikto_scan(target, custom_params=None):
    """Custom NIKTO scan dengan parameter user"""
    import subprocess
    import time
    
    if not custom_params:
        custom_params = {}
    
    timeout = custom_params.get('timeout', 120)
    test_level = custom_params.get('test_level', '1,2,3')
    ports = custom_params.get('ports', '')
    
    print(f"🛠️ Custom NIKTO scan with user parameters...")
    print(f"   Timeout: {timeout}s, Test Level: {test_level}")
    
    cmd_parts = ["nikto", "-h", target]
    
    if test_level:
        cmd_parts.extend(["-T", test_level])
    
    if ports:
        cmd_parts.extend(["-p", ports])
    
    cmd_parts.extend(["-timeout", "15", "-maxtime", str(timeout - 30)])
    
    cmd = " ".join(cmd_parts)
    
    try:
        print(f"🔧 Custom command: {cmd}")
        
        process = subprocess.Popen(
            cmd,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        stdout, stderr = process.communicate(timeout=timeout)
        
        if stdout and len(stdout.strip()) > 50:
            return parse_nikto_output_restore(stdout)
        else:
            print("⚠️ Custom NIKTO produced minimal output")
            return []
            
    except subprocess.TimeoutExpired:
        print(f"⏰ Custom NIKTO timeout after {timeout} seconds")
        return []
    except Exception as e:
        print(f"❌ Custom NIKTO error: {e}")
        return []

def parse_nikto_output_restore(output):
    """parse NIKTO yang bisa menangani output dengan benar"""
    
    print(f"🔍 NIKTO OUTPUT DEBUG (first 500 chars):")
    print(f"{output[:500]}")
    print(f"🔍 NIKTO OUTPUT DEBUG (length: {len(output)})")
    
    vulnerabilities = []
    lines = output.split('\n')
    
    for line in lines:
        line = line.strip()
        
        if line.startswith('+ ') and len(line.strip()) > 10:
            description = line.replace('+ ', '').strip()
            
            skip_patterns = [
                'target ip:', 'target hostname:', 'target port:', 'start time:', 'end time:',
                'no cgi directories found', 'items checked:', 'host(s) tested',
                'error:', 'server scan completed', 'nikto v', 'start time', 'end time'
            ]
            
            should_skip = False
            for pattern in skip_patterns:
                if pattern in description.lower():
                    should_skip = True
                    break
            
            if should_skip:
                continue
            
            if len(description) > 15:
                severity = classify_nikto_severity_restore(description)
                
                vulnerability = {
                    'type': 'Infrastructure Finding',
                    'severity': severity,
                    'description': description,
                    'path': extract_path_from_nikto_line(line),
                    'source': 'nikto',
                    'recommendation': get_nikto_recommendation_enhanced(description)
                }
                
                vulnerabilities.append(vulnerability)
    
    print(f"📊 NIKTO PARSER RESULT: {len(vulnerabilities)} findings extracted")
    return vulnerabilities

def classify_nikto_severity_restore(description):
    """Classification yang lebih akurat untuk server info"""
    
    desc_lower = description.lower()
    
    if desc_lower.startswith('server:'):
        server_info = desc_lower.replace('server:', '').strip()
        
        info_servers = [
            'awselb', 'cloudflare', 'nginx-cloudflare', 'akamai', 'fastly', 'varnish'
        ]
        
        low_servers = [
            'apache/', 'nginx/', 'iis/', 'lighttpd/', 'tomcat/'
        ]
        
        for info_server in info_servers:
            if info_server in server_info:
                return 'info'
        
        for low_server in low_servers:
            if low_server in server_info:
                return 'low'
        
        return 'info'
    
    if any(keyword in desc_lower for keyword in [
        'x-frame-options', 'x-content-type-options', 'x-xss-protection',
        'strict-transport-security', 'content-security-policy',
        'header is not present', 'anti-clickjacking'
    ]):
        return 'medium'
    
    if 'allowed http methods' in desc_lower:
        if all(method in desc_lower for method in ['head', 'options', 'get']) and 'post' not in desc_lower and 'put' not in desc_lower and 'delete' not in desc_lower:
            return 'info'
        else:
            return 'medium'
    
    high_patterns = [
        'admin', 'config', 'backup', 'database', 'phpinfo',
        'server-status', 'server-info', 'test', 'shell', 'upload'
    ]
    
    medium_patterns = [
        'version disclosure', 'banner', 'information disclosure', 
        'directory listing', 'debug', 'trace'
    ]
    
    low_patterns = [
        'robots.txt', 'sitemap', 'favicon', 'crossdomain.xml'
    ]
    
    if any(pattern in desc_lower for pattern in high_patterns):
        return 'high'
    elif any(pattern in desc_lower for pattern in medium_patterns):
        return 'medium'
    elif any(pattern in desc_lower for pattern in low_patterns):
        return 'low'
    else:
        return 'info'

def classify_vulnerabilities_by_severity_restore(vulnerabilities):
    """Deduplication + classification yang SUDAH BEKERJA"""
    
    vulnerabilities = deduplicate_vulnerabilities(vulnerabilities)
    
    counts = {
        'critical': 0,
        'high': 0, 
        'medium': 0,
        'low': 0,
        'info': 0
    }
    
    for vuln in vulnerabilities:
        severity = vuln.get('severity', 'info').lower()
        is_positive = vuln.get('is_positive', False)
        
        if not is_positive and severity in counts:
            counts[severity] += 1
        elif is_positive:
            counts['info'] += 1
    
    print(f"📊 Classification Summary:")
    print(f"   🔴 Critical: {counts['critical']}")
    print(f"   🟠 High: {counts['high']}")
    print(f"   🟡 Medium: {counts['medium']}")
    print(f"   🟢 Low: {counts['low']}")
    print(f"   📊 Info: {counts['info']}")
    
    return counts

# UPDATED: run_nikto_scan() - DENGAN WORKER INTEGRATION
def run_nikto_scan(target, scan_type, user):
    """
    UPDATED: Enhanced scan dengan worker integration untuk monitoring
    """
    
    print(f"🔍 Starting {scan_type.upper()} scan for {target}...")
    scan_start_time = time.time()
    
    # TAMBAHAN: Send signal to nikto worker untuk monitoring
    try:
        estimated_duration = estimate_scan_duration('nikto', scan_type)
        signal_sent = send_scan_signal('nikto', target, scan_type, estimated_duration)
        
        if signal_sent:
            print(f"📡 Worker signal sent successfully - Nikto container will be busy for ~{estimated_duration}s")
        else:
            print(f"⚠️ Worker signal failed - monitoring may not work properly")
    except Exception as e:
        print(f"⚠️ Worker signal error: {e}")
    
    # EXISTING: All scanning logic remains the same
    all_vulnerabilities = []
    nikto_vulnerabilities = []
    app_vulnerabilities = []
    
    nikto_scan_failed = False
    app_scan_failed = False
    
    # 1. Run infrastructure scan based on scan type
    try:
        print(f"🔧 Running infrastructure scan type: {scan_type}")
        
        if scan_type == 'ssl':
            nikto_vulns = run_ssl_tls_scan(target)
        elif scan_type == 'custom':
            nikto_vulns = run_custom_nikto_scan(target)
        else:
            nikto_vulns = run_traditional_nikto_scan(target, scan_type)
        
        if nikto_vulns is None or len(nikto_vulns) == 0:
            print(f"⚠️ {scan_type.upper()} scan returned no results")
            nikto_scan_failed = True
            nikto_vulnerabilities = []
        else:
            nikto_vulnerabilities = nikto_vulns
            all_vulnerabilities.extend(nikto_vulns)
            print(f"📊 {scan_type.upper()} found {len(nikto_vulns)} items")
        
    except Exception as e:
        print(f"❌ {scan_type.upper()} scan failed: {e}")
        nikto_scan_failed = True
        nikto_vulnerabilities = []
    
    # 2. Run application scan
    try:
        print("🌐 Running application vulnerability scan...")
        app_scanner = SecureSiteAwareScanner(target)
        app_vulns = app_scanner.scan_all_vulnerabilities()
        
        if app_vulns is None:
            print("⚠️ Application scan failed")
            app_scan_failed = True
            app_vulnerabilities = []
        else:
            app_vulnerabilities = app_vulns
            all_vulnerabilities.extend(app_vulns)
            print(f"📊 Application scan found {len(app_vulns)} items")
        
    except Exception as e:
        print(f"❌ Application scan failed: {e}")
        app_scan_failed = True
        app_vulnerabilities = []
    
    # EXISTING: Deduplication and results processing
    print(f"📊 Before deduplication: {len(all_vulnerabilities)} total items")
    all_vulnerabilities = deduplicate_vulnerabilities(all_vulnerabilities)
    print(f"📊 After deduplication: {len(all_vulnerabilities)} unique items")
    
    scan_duration = time.time() - scan_start_time
    
    # 3. Create comprehensive result
    result = {
        'scan_successful': not (nikto_scan_failed and app_scan_failed),
        'nikto_scan_failed': nikto_scan_failed,
        'app_scan_failed': app_scan_failed,
        'target': target,
        'scan_type': scan_type,
        'total_findings': len(all_vulnerabilities),
        'nikto_findings': len(nikto_vulnerabilities),
        'application_findings': len(app_vulnerabilities),
        'vulnerabilities': all_vulnerabilities,
        'nikto_vulnerabilities': nikto_vulnerabilities,
        'application_vulnerabilities': app_vulnerabilities,
        'scan_duration': f"{scan_duration:.2f} seconds",
        'scan_timestamp': datetime.now().isoformat(),
        'enhancement': f'WORKER_INTEGRATED_{scan_type}_scan'
    }
    
    # 4. Classification and scoring
    vulnerability_stats = classify_vulnerabilities_by_severity_restore(all_vulnerabilities)
    
    print(f"🎯 {scan_type.upper()} Scan Results:")
    print(f"   📊 Total items: {len(all_vulnerabilities)}")
    print(f"   🏗️  Infrastructure: {len(nikto_vulnerabilities)}")
    print(f"   🌐 Application: {len(app_vulnerabilities)}")
    print(f"   🔴 Critical: {vulnerability_stats['critical']}")
    print(f"   🟠 High: {vulnerability_stats['high']}")
    print(f"   🟡 Medium: {vulnerability_stats['medium']}")
    print(f"   🟢 Low: {vulnerability_stats['low']}")
    print(f"   📊 Info: {vulnerability_stats['info']}")
    
    # 5. Store scan result
    try:
        scan_result = ScanResult(
            user=user,
            target=target,
            tool='nikto',
            scan_type=f"{scan_type}_worker_integrated",
            result=json.dumps(result, default=str, indent=2),
            low_count=vulnerability_stats['low'],
            medium_count=vulnerability_stats['medium'],
            high_count=vulnerability_stats['high'],
            critical_count=vulnerability_stats['critical'],
            info_count=vulnerability_stats['info']
        )
        scan_result.save()
        
        # Scoring with failure penalty
        base_security_score = scan_result.get_security_score()
        
        if nikto_scan_failed and app_scan_failed:
            adjusted_score = max(10, base_security_score - 40)
            print(f"⚠️ MAJOR FAILURE PENALTY: Both scans failed")
        elif nikto_scan_failed:
            adjusted_score = max(20, base_security_score - 25)
            print(f"⚠️ {scan_type.upper()} FAILURE PENALTY: Infrastructure scan failed")
        elif app_scan_failed:
            adjusted_score = max(30, base_security_score - 15)
            print(f"⚠️ APP FAILURE PENALTY: Application scan failed")
        else:
            adjusted_score = base_security_score
        
        scan_result._failure_adjusted_score = adjusted_score
        
        risk_level = scan_result.get_risk_level()
        
        print(f"📊 Security Score: {adjusted_score}/100 (base: {base_security_score})")
        print(f"📊 Risk Level: {risk_level}")
        print(f"💾 Scan result saved - ID: {scan_result.id}")
        
        return scan_result
        
    except Exception as save_error:
        print(f"❌ Error saving scan result: {save_error}")
        return None

class FixedCohereClient:
    """FIXED Cohere client - menghapus parameter 'model' yang menyebabkan error"""
    
    def __init__(self):
        self.client = cohere.Client(COHERE_API_KEY)
        self.max_retries = 3
        
    def generate_recommendation_with_retry(self, prompt, scan_id=None):
        """Generate recommendation tanpa parameter 'model'"""
        
        for attempt in range(self.max_retries):
            try:
                print(f"🤖 Cohere attempt {attempt + 1}/{self.max_retries}")
                
                response = self.client.generate(
                    prompt=prompt,
                    max_tokens=1500,
                    temperature=0.1,
                    k=0,
                    stop_sequences=[],
                    return_likelihoods='NONE'
                )
                
                if not response.generations:
                    raise Exception("No response generated from Cohere")
                
                generated_text = response.generations[0].text.strip()
                
                if len(generated_text) > 50:
                    print(f"✅ Cohere response received: {len(generated_text)} characters")
                    return generated_text
                else:
                    print(f"⚠️ Short response, retrying... (attempt {attempt + 1})")
                    if attempt < self.max_retries - 1:
                        time.sleep(1)
                        continue
                    else:
                        return generated_text + "\n\n*[Response may be incomplete]*"
                
            except Exception as e:
                error_msg = str(e)
                print(f"❌ Cohere error on attempt {attempt + 1}: {error_msg}")
                
                if "unknown field" in error_msg and "model" in error_msg:
                    print("🔧 Detected model parameter error - this should be fixed now")
                
                if attempt < self.max_retries - 1:
                    delay = 2 ** attempt
                    print(f"⏳ Retrying in {delay} seconds...")
                    time.sleep(delay)
                else:
                    print(f"❌ All Cohere attempts failed after {self.max_retries} tries")
                    return self.generate_fallback(scan_id)
        
        return self.generate_fallback(scan_id)
    
    def generate_fallback(self, scan_id):
        """Generate fallback when Cohere fails"""
        return """
🤖 **SECURITY ANALYSIS - AI Service Issue**

**IMMEDIATE ACTIONS:**
• Review any critical or high-severity vulnerabilities immediately
• Address missing security controls per industry standards
• Implement essential security headers and protections

**RECOMMENDATIONS:**
• Regular security assessments and monitoring
• Comprehensive vulnerability management program
• Compliance with relevant security frameworks

*AI analysis temporarily unavailable - please review scan results manually.*
        """

# UPDATED: Main view function dengan worker integration
@login_required
def nikto_scan_view(request):
    """
    UPDATED: nikto scan view dengan worker integration untuk monitoring
    """
    
    if request.method == 'POST':
        target = request.POST.get('target', '').strip()
        scan_type = request.POST.get('scan_type', 'basic')
        
        # Enhanced input validation
        if not target:
            messages.error(request, "Target URL is required for vulnerability scanning.")
            return render(request, 'nikto_scanner/scan_form.html')
        
        # Basic URL validation
        if not target.startswith(('http://', 'https://')):
            messages.error(request, "Target must start with http:// or https://")
            return render(request, 'nikto_scanner/scan_form.html')
        
        try:
            print(f"🔍 Starting {scan_type.upper()} scan for {target}")
            
            # TAMBAHAN: Cleanup old signals before starting
            cleanup_old_signals()
            
            # Run ENHANCED scan with worker integration
            scan_result = run_nikto_scan(target, scan_type, request.user)
            
            if not scan_result:
                messages.error(request, "Scan failed to complete. Please check target accessibility.")
                return render(request, 'nikto_scanner/scan_form.html')
            
            # Generate AI recommendations
            print("🤖 Generating AI recommendations...")
            
            try:
                enhanced_prompt = generate_cohere_prompt(scan_result, target, scan_type)
                
                cohere_client = FixedCohereClient()
                enhanced_recommendation = cohere_client.generate_recommendation_with_retry(
                    enhanced_prompt, 
                    scan_id=scan_result.id
                )
                
                scan_result.recommendation = enhanced_recommendation
                scan_result.save()
                print("✅ AI recommendation generated and saved successfully")
                
            except Exception as e:
                print(f"❌ Cohere Error: {str(e)}")
                scan_result.recommendation = "AI service temporarily unavailable. Please review scan results manually."
                scan_result.save()
                messages.warning(request, "AI service temporarily unavailable.")
            
            # Success messages dengan failure-aware scoring
            base_score = scan_result.get_security_score()
            adjusted_score = getattr(scan_result, '_failure_adjusted_score', base_score)
            risk_level = scan_result.get_risk_level()
            total_vulns = scan_result.get_total_vulnerabilities()
            
            # Check for scan failures
            result_data = json.loads(scan_result.result)
            nikto_failed = result_data.get('nikto_scan_failed', False)
            app_failed = result_data.get('app_scan_failed', False)
            
            if nikto_failed or app_failed:
                failure_msg = []
                if nikto_failed:
                    failure_msg.append(f"{scan_type.upper()} infrastructure scan")
                if app_failed:
                    failure_msg.append("application vulnerability scan")
                
                messages.warning(request, 
                    f"⚠️ Partial scan failure: {' and '.join(failure_msg)} failed. Score adjusted to {adjusted_score}/100")
            
            # TAMBAHAN: Worker monitoring status message
            messages.info(request, 
                f"📊 Worker Integration: Nikto container monitoring active during scan")
            
            if total_vulns == 0:
                messages.success(request, 
                    f"🛡️ No vulnerabilities detected. Score: {adjusted_score}/100, Risk: {risk_level}")
            elif scan_result.critical_count > 0 or scan_result.high_count > 0:
                messages.warning(request, 
                    f"⚠️ {total_vulns} vulnerabilities found including {scan_result.critical_count} critical and {scan_result.high_count} high severity. Score: {adjusted_score}/100")
            else:
                messages.info(request, 
                    f"ℹ️ {total_vulns} minor security issues found. Score: {adjusted_score}/100, Risk: {risk_level}")
            
            return redirect('scan_result', scan_id=scan_result.id)
        
        except Exception as e:
            error_msg = str(e)
            print(f"❌ Scan error: {error_msg}")
            
            if "Connection" in error_msg or "timeout" in error_msg.lower():
                messages.error(request, f"Connection error: Unable to reach target {target}.")
            else:
                messages.error(request, f"Scan failed: {error_msg}")
    
    # Render form
    context = {
        'scan_types': [
            ('basic', 'WORKER INTEGRATED Basic Scan - Enhanced monitoring with container activity tracking (2-3 minutes)'),
            ('full', 'WORKER INTEGRATED Full Scan - Comprehensive scan with real-time worker monitoring (5-8 minutes)'),
            ('ssl', 'WORKER INTEGRATED SSL/TLS Scan - Certificate security with worker activity tracking (1-2 minutes)'),
            ('custom', 'WORKER INTEGRATED Custom Scan - Advanced parameters with container monitoring (varies)'),
        ],
        'enhancement_info': {
            'enabled': True,
            'features': [
                '🔥 NEW: Docker Container Worker Integration',
                '📊 NEW: Real-time Container Monitoring',
                '🎯 NEW: Selective Container Activation (Nikto only when scanning)',
                'FIX 1: Cohere AI integration (removed model parameter)',
                'FIX 2: Improved NIKTO timeout handling',
                'FIX 3: Scoring logic penalizes scan failures',
                'FIX 4: Deduplication logic',
                'FIX 5: Severity classification fix',
                'SSL/TLS vulnerability scanning',
                'Custom scan with user parameters',
                'SQL Injection detection',
                'XSS vulnerability detection', 
                'Command Injection detection',
                'File Upload vulnerability detection'
            ]
        }
    }
    
    return render(request, 'nikto_scanner/scan_form.html', context)

def generate_cohere_prompt(scan_result, target, scan_type):
    """Generate enhanced Cohere prompt"""
    
    base_score = scan_result.get_security_score()
    adjusted_score = getattr(scan_result, '_failure_adjusted_score', base_score)
    risk_level = scan_result.get_risk_level()
    total_vulns = scan_result.get_total_vulnerabilities()
    
    result_data = json.loads(scan_result.result)
    scan_failures = []
    if result_data.get('nikto_scan_failed', False):
        scan_failures.append(f"{scan_type.upper()} infrastructure scan failed")
    if result_data.get('app_scan_failed', False):
        scan_failures.append("Application scan failed")
    
    prompt = f"""
**SECURITY ASSESSMENT RESULTS WITH WORKER INTEGRATION**

Target: {target}
Scan Type: {scan_type.upper()} (Enhanced with Docker Container Monitoring)
Security Score: {adjusted_score}/100 (Base: {base_score}/100)
Risk Level: {risk_level}
Total Vulnerabilities: {total_vulns}

**VULNERABILITY BREAKDOWN:**
- Critical: {scan_result.critical_count}
- High: {scan_result.high_count}  
- Medium: {scan_result.medium_count}
- Low: {scan_result.low_count}
- Info: {scan_result.info_count}

**WORKER INTEGRATION STATUS:**
- Docker Container Monitoring: ACTIVE
- Nikto Container: Activated during scan
- Resource Monitoring: Real-time CPU/Memory tracking
"""

    if scan_failures:
        prompt += f"""
**SCAN ISSUES:**
{chr(10).join(f"- {failure}" for failure in scan_failures)}
Score was adjusted down due to incomplete scan coverage.
"""

    prompt += """
Provide comprehensive security recommendations for this target, focusing on the most critical issues first.
Include recommendations for ongoing container-based security monitoring.
"""
    
    return prompt

# Helper functions (EXISTING - tidak diubah)
def extract_path_from_nikto_line(line):
    """Extract path from NIKTO finding"""
    path_match = re.search(r'(/[^\s,\)]*)', line)
    return path_match.group(1) if path_match else '/'

def get_nikto_recommendation_enhanced(description):
    """Get enhanced recommendation for NIKTO finding"""
    desc_lower = description.lower()
    
    recommendations = {
        'admin': 'Secure admin interfaces with strong authentication and access controls',
        'config': 'Remove or secure configuration files from web-accessible directories',
        'version': 'Hide server version information to prevent fingerprinting',
        'backup': 'Remove backup files from web-accessible locations',
        'database': 'Ensure database files are not accessible via web',
        'phpinfo': 'Remove phpinfo() pages from production servers',
        'server-status': 'Disable server status pages in production',
        'server-info': 'Disable server info pages in production'
    }
    
    for keyword, recommendation in recommendations.items():
        if keyword in desc_lower:
            return recommendation
    
    return 'Review and secure the identified issue according to security best practices'