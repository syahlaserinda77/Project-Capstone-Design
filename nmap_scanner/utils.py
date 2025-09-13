import nmap
import json
import re
from urllib.parse import urlparse
from core.models import ScanResult

def clean_target_for_nmap(target):
    """
    Membersihkan target URL untuk NMAP
    Menghilangkan protokol, path, dan query parameters
    """
    # Jika target sudah berupa IP atau hostname sederhana, return as is
    if re.match(r'^[\d\.]+$', target) or not ('://' in target):
        return target.strip()
    
    try:
        # Parse URL
        parsed = urlparse(target)
        # Ambil hostname saja
        hostname = parsed.hostname or parsed.netloc
        return hostname.strip() if hostname else target.strip()
    except:
        # Fallback: hapus protokol manual
        cleaned = re.sub(r'^https?://', '', target)
        cleaned = re.sub(r'/.*$', '', cleaned)  # Hapus path
        return cleaned.strip()

def run_nmap_scan(target, scan_type, user):
    # Bersihkan target untuk NMAP
    cleaned_target = clean_target_for_nmap(target)
    
    print(f"DEBUG: Original target: {target}")
    print(f"DEBUG: Cleaned target for NMAP: {cleaned_target}")
    
    nm = nmap.PortScanner()
    
    print(f"Starting {scan_type} scan for {cleaned_target}...")
    
    try:
        if scan_type == 'os':
            # OS detection scan - FIXED: Lighter command with timeout
            print(f"Running OS detection scan (lightweight with timeout)...")
            
            try:
                # First try: Quick OS detection with timeout
                print("Attempting quick OS fingerprinting...")
                nm.scan(hosts=cleaned_target, arguments='-sV --version-intensity 5 -T4 --host-timeout 60s --max-retries 2 -p 21,22,23,25,53,80,110,111,135,139,143,443,993,995,1723,3389,5900')
            except Exception as os_error:
                print(f"Quick OS scan failed: {os_error}")
                try:
                    # Fallback: Service detection only
                    print("Fallback: Service detection only...")
                    nm.scan(hosts=cleaned_target, arguments='-sV --version-intensity 3 -T4 --host-timeout 30s -p 80,443,22,21,25')
                except Exception as fallback_error:
                    print(f"Service detection failed: {fallback_error}")
                    # Last resort: Simple port scan
                    print("Last resort: Simple port scan...")
                    nm.scan(hosts=cleaned_target, arguments='-sT -T4 --host-timeout 20s -p 80,443,22')
            
        elif scan_type == 'port':
            # Port scan - With timeout
            print(f"Running port scan with timeout...")
            nm.scan(hosts=cleaned_target, arguments='-sT -T4 --host-timeout 90s -p 1-1000')  # Reduced port range for speed
            
        elif scan_type == 'vuln':
            # Vulnerability scan - FIXED: Shorter timeout
            print(f"Running vulnerability scan with short timeout...")
            
            try:
                # Quick vuln scan with strict timeout
                args = '-sT --script http-vuln-cve* --script-timeout=30s --host-timeout=60s -T4 -p 80,443,8080'
                print(f"Executing: nmap {args} {cleaned_target}")
                nm.scan(hosts=cleaned_target, arguments=args)
                print("Vulnerability scan completed successfully")
            except Exception as vuln_error:
                print(f"Vuln scan failed: {vuln_error}")
                try:
                    # Fallback - basic http scripts
                    args = '-sT --script http-title,http-headers --script-timeout=15s --host-timeout=30s -T4 -p 80,443'
                    print(f"Fallback executing: nmap {args} {cleaned_target}")
                    nm.scan(hosts=cleaned_target, arguments=args)
                    print("Fallback vulnerability scan completed")
                except Exception as fallback_error:
                    print(f"Fallback failed: {fallback_error}")
                    # Last resort - just service detection
                    print("Using service detection as last resort")
                    nm.scan(hosts=cleaned_target, arguments='-sT -sV --version-intensity=3 -T4 --host-timeout=20s -p 80,443')
        
        elif scan_type == 'script':
            # Script scan - with timeout
            print(f"Running script scan with timeout...")
            nm.scan(hosts=cleaned_target, arguments='-sT -sC --script=default --script-timeout=45s --host-timeout=60s -T4 -p 80,443,22,21,25')
            
        elif scan_type == 'aggressive':
            # Aggressive scan - reduced intensity with timeout
            print(f"Running aggressive scan with timeout...")
            nm.scan(hosts=cleaned_target, arguments='-sT -sV -sC --version-intensity 6 --script-timeout=60s --host-timeout=120s -T4 -p 1-1000')
            
        else:  # comprehensive
            # Comprehensive scan - FIXED: With timeout
            print(f"Running comprehensive scan with timeout...")
            nm.scan(hosts=cleaned_target, arguments='-sT -sV -sC --script=default --script-timeout=60s --host-timeout=90s -T4 -p 1-1000')
        
        print(f"Scan execution completed, processing results...")
        
        # Check if any hosts were found
        all_hosts = nm.all_hosts()
        print(f"Hosts found: {all_hosts}")
        
        if not all_hosts:
            # No hosts found, but let's check if nm has scan info
            scan_info = nm.scaninfo()
            print(f"Scan info: {scan_info}")
            
            result = {
                'error': 'No hosts found in scan results',
                'scan_info': scan_info,
                'target_attempted': target,  # Original target for display
                'target_cleaned': cleaned_target,  # Cleaned target used for scan
                'scan_type': scan_type,
                'suggestion': 'Target may be unreachable, behind firewall, or blocking scans',
                # Add empty structures to prevent template errors
                'vulnerabilities': [],
                'application_vulnerabilities': [],
                'network_vulnerabilities': [],
                'hosts': [],
                'ports': [],
                'services': [],
                'summary': {
                    'total_hosts': 0,
                    'total_ports': 0,
                    'open_ports': 0,
                    'total_vulnerabilities': 0,
                    'status': 'no_hosts_found',
                    'scan_timeout': True
                }
            }
        else:
            # Use the first host found (usually the target)
            target_host = all_hosts[0]
            print(f"Processing results for host: {target_host}")
            
            # Common host data
            host_data = {
                'host': target_host,
                'status': nm[target_host].get('status', {}),
                'addresses': nm[target_host].get('addresses', {}),
                'hostnames': nm[target_host].get('hostnames', []),
                'ports': []
            }
            
            if scan_type == 'os':
                result = {
                    'scan_successful': True,
                    'host': target_host,
                    'osmatch': nm[target_host].get('osmatch', []),
                    'portused': nm[target_host].get('portused', []),
                    'status': nm[target_host].get('status', {}),
                    'addresses': nm[target_host].get('addresses', {}),
                    'hostnames': nm[target_host].get('hostnames', []),
                    'vendor': nm[target_host].get('vendor', {}),
                    'scan_method': 'lightweight_fingerprinting',
                    'target_attempted': target,
                    'target_cleaned': cleaned_target,
                    # Add template-required structures
                    'vulnerabilities': [],
                    'application_vulnerabilities': [],
                    'network_vulnerabilities': [],
                    'hosts': [host_data],
                    'ports': [],
                    'services': [],
                    'summary': {
                        'total_hosts': 1,
                        'total_ports': 0,
                        'open_ports': 0,
                        'total_vulnerabilities': 0,
                        'status': 'completed',
                        'scan_method': 'quick_os_detection'
                    }
                }
                
                # Add service info to ports and services
                tcp_ports = nm[target_host].get('tcp', {})
                for port_num, port_data in tcp_ports.items():
                    if port_data.get('state') == 'open':
                        port_info = {
                            'port': port_num,
                            'protocol': 'tcp',
                            'state': port_data.get('state', 'unknown'),
                            'service': port_data.get('name', 'unknown'),
                            'version': port_data.get('version', ''),
                            'product': port_data.get('product', '')
                        }
                        result['ports'].append(port_info)
                        result['services'].append(port_info)
                        host_data['ports'].append(port_info)
                
                result['summary']['total_ports'] = len(result['ports'])
                result['summary']['open_ports'] = len([p for p in result['ports'] if p['state'] == 'open'])
                
            elif scan_type == 'port':
                tcp_ports = nm[target_host].get('tcp', {})
                udp_ports = nm[target_host].get('udp', {})
                
                # Convert ports to list format for template
                ports_list = []
                services_list = []
                
                for port_num, port_data in tcp_ports.items():
                    port_info = {
                        'port': port_num,
                        'protocol': 'tcp',
                        'state': port_data.get('state', 'unknown'),
                        'service': port_data.get('name', 'unknown'),
                        'version': port_data.get('version', ''),
                        'product': port_data.get('product', '')
                    }
                    ports_list.append(port_info)
                    if port_data.get('state') == 'open':
                        services_list.append(port_info)
                        host_data['ports'].append(port_info)
                
                for port_num, port_data in udp_ports.items():
                    port_info = {
                        'port': port_num,
                        'protocol': 'udp',
                        'state': port_data.get('state', 'unknown'),
                        'service': port_data.get('name', 'unknown'),
                        'version': port_data.get('version', ''),
                        'product': port_data.get('product', '')
                    }
                    ports_list.append(port_info)
                    if port_data.get('state') == 'open':
                        services_list.append(port_info)
                        host_data['ports'].append(port_info)
                
                result = {
                    'scan_successful': True,
                    'host': target_host,
                    'tcp': tcp_ports,
                    'udp': udp_ports,
                    'status': nm[target_host].get('status', {}),
                    'addresses': nm[target_host].get('addresses', {}),
                    'hostnames': nm[target_host].get('hostnames', []),
                    'open_ports': {
                        'tcp': [port for port, info in tcp_ports.items() if info.get('state') == 'open'],
                        'udp': [port for port, info in udp_ports.items() if info.get('state') == 'open']
                    },
                    'total_ports_scanned': len(tcp_ports) + len(udp_ports),
                    'target_attempted': target,
                    'target_cleaned': cleaned_target,
                    # Template-required structures
                    'vulnerabilities': [],
                    'application_vulnerabilities': [],
                    'network_vulnerabilities': [],
                    'hosts': [host_data],
                    'ports': ports_list,
                    'services': services_list,
                    'summary': {
                        'total_hosts': 1,
                        'total_ports': len(ports_list),
                        'open_ports': len([p for p in ports_list if p['state'] == 'open']),
                        'total_vulnerabilities': 0,
                        'status': 'completed'
                    }
                }
            elif scan_type == 'vuln':
                result = {
                    'scan_successful': True,
                    'host': target_host,
                    'tcp': nm[target_host].get('tcp', {}),
                    'udp': nm[target_host].get('udp', {}),
                    'hostscript': nm[target_host].get('hostscript', []),
                    'status': nm[target_host].get('status', {}),
                    'addresses': nm[target_host].get('addresses', {}),
                    'hostnames': nm[target_host].get('hostnames', []),
                    'vulnerability_scan_completed': True,
                    'scan_method': 'quick_vuln_scripts',
                    'target_attempted': target,
                    'target_cleaned': cleaned_target,
                    # Template-required structures
                    'vulnerabilities': [],
                    'application_vulnerabilities': [],
                    'network_vulnerabilities': [],
                    'hosts': [host_data],
                    'ports': [],
                    'services': [],
                    'summary': {
                        'total_hosts': 1,
                        'total_ports': 0,
                        'open_ports': 0,
                        'total_vulnerabilities': 0,
                        'status': 'completed'
                    }
                }
            else:  # comprehensive, script, aggressive
                result = {
                    'scan_successful': True,
                    'host': target_host,
                    'scan_method': f'{scan_type}_with_timeout',
                    'target_attempted': target,
                    'target_cleaned': cleaned_target,
                    # Template-required structures
                    'vulnerabilities': [],
                    'application_vulnerabilities': [],
                    'network_vulnerabilities': [],
                    'hosts': [host_data],
                    'ports': [],
                    'services': [],
                    'summary': {
                        'total_hosts': 1,
                        'total_ports': 0,
                        'open_ports': 0,
                        'total_vulnerabilities': 0,
                        'status': 'completed'
                    },
                    **nm[target_host]
                }
                
    except Exception as e:
        print(f"NMAP scan exception: {e}")
        result = {
            'error': f'Scan failed: {str(e)}',
            'scan_type': scan_type,
            'target': target,
            'target_attempted': target,
            'target_cleaned': cleaned_target,
            'error_details': 'Scan failed - timeout, network error, or target unreachable',
            'suggestion': 'Target may be blocking scans or unreachable. Try a different scan type or check connectivity.',
            # Add empty structures to prevent template errors
            'vulnerabilities': [],
            'application_vulnerabilities': [],
            'network_vulnerabilities': [],
            'hosts': [],
            'ports': [],
            'services': [],
            'summary': {
                'total_hosts': 0,
                'total_ports': 0,
                'open_ports': 0,
                'total_vulnerabilities': 0,
                'status': 'error',
                'timeout': True
            }
        }
    
    print(f"Starting vulnerability parsing...")
    
    # Count vulnerabilities by severity - ENHANCED
    low, medium, high, critical, info = 0, 0, 0, 0, 0
    
    # Parse results to count vulnerabilities - enhanced for all scan types
    if 'error' not in result and 'scan_successful' in result:
        print(f"Parsing {scan_type} scan results for vulnerabilities...")
        
        # Check TCP ports for script results
        if 'tcp' in result:
            tcp_ports = result['tcp']
            print(f"Checking {len(tcp_ports)} TCP ports for vulnerabilities...")
            
            for port_num, port_data in tcp_ports.items():
                if isinstance(port_data, dict):
                    # Count open ports as potential attack surface
                    if port_data.get('state') == 'open':
                        service_name = port_data.get('name', '').lower()
                        
                        # High-risk services
                        if service_name in ['telnet', 'ftp', 'smtp', 'snmp', 'rsh', 'rlogin']:
                            high += 1
                            print(f"High-risk service found: {service_name} on port {port_num}")
                        # Medium-risk services
                        elif service_name in ['http', 'ssh', 'pop3', 'imap']:
                            medium += 1
                            print(f"Medium-risk service found: {service_name} on port {port_num}")
                        # Low-risk services
                        elif service_name in ['https', 'domain']:
                            low += 1
                            print(f"Low-risk service found: {service_name} on port {port_num}")
                        else:
                            info += 1
                    
                    # Check for script vulnerabilities
                    if 'script' in port_data:
                        scripts = port_data['script']
                        print(f"Port {port_num} has {len(scripts)} scripts")
                        
                        for script_name, output in scripts.items():
                            if isinstance(output, str):
                                severity = classify_vulnerability_severity(script_name, output)
                                if severity != 'none':
                                    print(f"Vulnerability found in {script_name} - Severity: {severity}")
                                    
                                    if severity == 'critical':
                                        critical += 1
                                    elif severity == 'high':
                                        high += 1
                                    elif severity == 'medium':
                                        medium += 1
                                    elif severity == 'low':
                                        low += 1
                                    else:
                                        info += 1
        
        # Check UDP ports for vulnerabilities
        if 'udp' in result:
            udp_ports = result['udp']
            print(f"Checking {len(udp_ports)} UDP ports...")
            
            for port_num, port_data in udp_ports.items():
                if isinstance(port_data, dict) and port_data.get('state') == 'open':
                    service_name = port_data.get('name', '').lower()
                    if service_name in ['snmp', 'tftp', 'ntp']:
                        medium += 1
                        print(f"UDP service found: {service_name} on port {port_num}")
                    else:
                        info += 1
        
        # Check hostscript results
        if 'hostscript' in result:
            hostscripts = result['hostscript']
            print(f"Checking {len(hostscripts)} host scripts...")
            
            for script in hostscripts:
                if isinstance(script, dict) and 'output' in script:
                    script_name = script.get('id', '')
                    output = script['output']
                    severity = classify_vulnerability_severity(script_name, output)
                    
                    if severity != 'none':
                        print(f"Host vulnerability found: {script_name} - Severity: {severity}")
                        
                        if severity == 'critical':
                            critical += 1
                        elif severity == 'high':
                            high += 1
                        elif severity == 'medium':
                            medium += 1
                        elif severity == 'low':
                            low += 1
                        else:
                            info += 1
        
        # Update summary with vulnerability count
        if 'summary' in result:
            result['summary']['total_vulnerabilities'] = critical + high + medium + low
        
        print(f"Final vulnerability count - Critical: {critical}, High: {high}, Medium: {medium}, Low: {low}, Info: {info}")
    
    # Store the scan result
    print(f"Saving scan result to database...")
    scan_result = ScanResult(
        user=user,
        target=target,  # Save original target for display
        tool='nmap',
        scan_type=scan_type,
        result=json.dumps(result, default=str, indent=2),
        low_count=low,
        medium_count=medium,
        high_count=high,
        critical_count=critical,
        info_count=info
    )
    scan_result.save()
    
    print(f"Scan result saved for {target} - Type: {scan_type}, ID: {scan_result.id}")
    return scan_result

def classify_vulnerability_severity(script_name, output):
    """Classify vulnerability severity based on script name and output"""
    script_lower = script_name.lower()
    output_lower = output.lower()
    
    # Critical vulnerabilities
    critical_indicators = [
        'ms17-010', 'eternal', 'wannacry', 'shellshock', 'heartbleed',
        'remote code execution', 'buffer overflow', 'backdoor',
        'cve-2017', 'cve-2019', 'cve-2020', 'cve-2021', 'cve-2022', 'cve-2023', 'cve-2024'
    ]
    
    if any(indicator in script_lower or indicator in output_lower for indicator in critical_indicators):
        return 'critical'
    
    # High vulnerabilities
    high_indicators = [
        'vuln', 'exploit', 'weakness', 'security', 'dangerous',
        'authentication bypass', 'privilege escalation', 'injection',
        'cross-site scripting', 'sql injection', 'directory traversal'
    ]
    
    if any(indicator in script_lower or indicator in output_lower for indicator in high_indicators):
        if 'vulnerable' in output_lower or 'exploit' in output_lower:
            return 'high'
    
    # Medium vulnerabilities
    medium_indicators = [
        'information disclosure', 'enumeration', 'fingerprint',
        'banner grabbing', 'service detection', 'brute force',
        'weak', 'insecure', 'misconfiguration'
    ]
    
    if any(indicator in script_lower or indicator in output_lower for indicator in medium_indicators):
        return 'medium'
    
    # Low vulnerabilities
    low_indicators = [
        'trace', 'options', 'methods', 'headers', 'cookie',
        'redirect', 'robots', 'sitemap'
    ]
    
    if any(indicator in script_lower or indicator in output_lower for indicator in low_indicators):
        return 'low'
    
    # Check for general vulnerability indicators
    if ('vulnerable' in output_lower or 'cve-' in output_lower or 'exploit' in output_lower):
        return 'info'
    
    return 'none'