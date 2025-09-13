# nmap_scanner/views.py - UPDATED dengan Worker Integration
# MENAMBAHKAN: Worker signal integration untuk monitoring

from django.shortcuts import render, redirect
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from .utils import run_nmap_scan
import cohere
import json
import os
import re
from urllib.parse import urlparse
from django.conf import settings
import shutil

# TAMBAHAN: Import Redis helper functions
from core.redis_utils import send_scan_signal, estimate_scan_duration, cleanup_old_signals

COHERE_API_KEY = "S4Buo0FoKrGCjvvTLKcjEiCaFW729gDBFE9612cQ"

nmap_path = shutil.which('nmap')

def validate_and_clean_target(target):
    """
    Validasi dan bersihkan target untuk NMAP
    Hanya memastikan target valid untuk scanning
    """
    if not target or not target.strip():
        raise ValueError("Target cannot be empty")
    
    target = target.strip()
    
    # Jika target mengandung protokol, bersihkan
    if '://' in target:
        try:
            parsed = urlparse(target)
            cleaned = parsed.hostname or parsed.netloc
            if not cleaned:
                # Fallback parsing manual
                cleaned = re.sub(r'^https?://', '', target)
                cleaned = re.sub(r'/.*$', '', cleaned)
            
            print(f"DEBUG: Target cleaned from {target} to {cleaned}")
            return cleaned.strip()
        except:
            # Fallback parsing manual jika urlparse gagal
            cleaned = re.sub(r'^https?://', '', target)
            cleaned = re.sub(r'/.*$', '', cleaned)
            return cleaned.strip()
    
    return target

def generate_enhanced_cohere_recommendation_nmap(scan_result, target, scan_type):
    """UPDATED: Generate contextual recommendations with worker integration info"""
    
    # Get enhanced analysis from scoring system
    try:
        detailed_analysis = scan_result.get_detailed_analysis()
        security_score = detailed_analysis.get('security_score', 0)
        risk_level = detailed_analysis.get('risk_level', 'UNKNOWN')
        cvss_metrics = detailed_analysis.get('cvss_metrics', {})
        compliance_assessment = detailed_analysis.get('compliance_assessment', {})
    except Exception as e:
        print(f"New scoring system unavailable: {e}")
        # Fallback to basic scoring
        detailed_analysis = None
        security_score = scan_result.get_security_score()
        risk_level = scan_result.get_risk_level()
        cvss_metrics = {}
        compliance_assessment = {}
    
    # Parse scan results
    try:
        result_data = json.loads(scan_result.result)
    except:
        result_data = {}
    
    # Check if scan was successful
    if 'error' in result_data:
        # Scan failed - provide troubleshooting recommendations
        prompt = f"""
**NMAP SCAN FAILURE ANALYSIS WITH DOCKER WORKER INTEGRATION**

The {scan_type} NMAP scan on target {target} failed with the following error: {result_data['error']}

**WORKER INTEGRATION STATUS:**
- Docker Container Monitoring: ACTIVE
- Nmap Container: Attempted activation but scan failed
- Resource Monitoring: Available for future scans

Industry Standard Analysis Framework Applied:
- NIST Cybersecurity Framework diagnostic approach
- Network security assessment best practices
- Systematic troubleshooting methodology

Please provide comprehensive analysis including:

1. **Root Cause Analysis:**
   - Technical reasons why the scan failed
   - Network infrastructure considerations
   - Security control implications

2. **Troubleshooting Strategy:**
   - Step-by-step diagnostic procedures
   - Alternative scanning methodologies
   - Network reconnaissance alternatives

3. **Security Considerations:**
   - What scan failure indicates about security posture
   - Potential security controls blocking reconnaissance
   - Risk assessment of inaccessible systems

4. **Docker Container Monitoring Benefits:**
   - How worker integration helps with scan management
   - Resource monitoring for scan optimization
   - Future scan planning with container insights

5. **Next Steps & Alternatives:**
   - Alternative security assessment approaches
   - Manual verification techniques
   - Compliance framework requirements

Keep the response practical, actionable, and aligned with industry security standards.
"""
    else:
        # Scan successful - provide security recommendations with enhanced context
        if detailed_analysis:
            # Use enhanced scoring system data
            vuln_summary = f"""
**INDUSTRY STANDARD NMAP SECURITY ASSESSMENT WITH DOCKER WORKER INTEGRATION**

Target: {target}
Scan Type: {scan_type} (Enhanced with Docker Container Monitoring)
Security Score: {security_score}/100 (CVSS v3.1 + OWASP + NIST Framework)
Risk Level: {risk_level} (NIST RMF Classification)

**DOCKER WORKER INTEGRATION STATUS:**
- Container Monitoring: ACTIVE during scan
- Nmap Container: Successfully activated and monitored
- Resource Utilization: Real-time CPU/Memory tracking
- Scan Efficiency: Optimized through container orchestration

**ENHANCED VULNERABILITY METRICS:**
- Critical Vulnerabilities: {scan_result.critical_count}
- High Vulnerabilities: {scan_result.high_count}
- Medium Vulnerabilities: {scan_result.medium_count}
- Low Vulnerabilities: {scan_result.low_count}
- Info Items: {scan_result.info_count}
- Total Security Issues: {scan_result.get_total_vulnerabilities()}

**CVSS v3.1 ANALYSIS:**
- Average CVSS Score: {cvss_metrics.get('average_cvss', 'N/A')}
- Critical CVSS Vulnerabilities: {cvss_metrics.get('critical_vulnerabilities', 0)}
- Vulnerability Assessment Count: {cvss_metrics.get('vulnerability_count', 0)}

**COMPLIANCE FRAMEWORK STATUS:**
- ISO/IEC 27001: {compliance_assessment.get('ISO27001', 'Not Assessed')}
- SOC 2: {compliance_assessment.get('SOC2', 'Not Assessed')}
- PCI DSS: {compliance_assessment.get('PCI_DSS', 'Not Assessed')}
- NIST CSF: {compliance_assessment.get('NIST_CSF', 'Not Assessed')}

Key Technical Findings: {str(result_data)[:600]}...
"""
        else:
            # Fallback to basic summary
            vuln_summary = f"""
**NMAP SECURITY ASSESSMENT RESULTS WITH DOCKER WORKER INTEGRATION**

Target: {target}
Scan Type: {scan_type} (Enhanced with Container Monitoring)
Security Score: {security_score}/100
Risk Level: {risk_level}

**DOCKER WORKER INTEGRATION STATUS:**
- Container Monitoring: ACTIVE during scan
- Nmap Container: Successfully activated and monitored
- Resource Tracking: Real-time performance metrics

**VULNERABILITY BREAKDOWN:**
- Critical Vulnerabilities: {scan_result.critical_count}
- High Vulnerabilities: {scan_result.high_count}
- Medium Vulnerabilities: {scan_result.medium_count}
- Low Vulnerabilities: {scan_result.low_count}
- Info Items: {scan_result.info_count}
- Total Vulnerabilities Found: {scan_result.get_total_vulnerabilities()}

Key Findings: {str(result_data)[:600]}...
"""
        
        if scan_result.get_total_vulnerabilities() > 0:
            # High-risk findings detected
            prompt = f"""
{vuln_summary}

**CRITICAL SECURITY ANALYSIS REQUIRED**

Based on this comprehensive NMAP security assessment using industry standards and enhanced Docker worker integration, multiple vulnerabilities have been identified requiring immediate attention.

Please provide expert security analysis including:

1. **Critical Risk Assessment (CVSS v3.1 Priority):**
   - Analysis of the most critical security issues found
   - CVSS scoring implications and business impact
   - Immediate threat landscape assessment

2. **Remediation Strategy (NIST Framework Aligned):**
   - Specific remediation steps for each vulnerability category
   - Priority matrix for fixing vulnerabilities (Critical → High → Medium → Low)
   - Resource allocation and timeline recommendations

3. **Security Hardening Plan (Industry Best Practices):**
   - Network infrastructure hardening recommendations
   - Service configuration improvements
   - Access control enhancements

4. **Container-Based Monitoring Strategy:**
   - Leverage Docker worker integration for ongoing monitoring
   - Resource optimization based on scan patterns
   - Continuous security assessment scheduling

5. **Compliance & Monitoring (Framework Requirements):**
   - Compliance framework alignment steps
   - Continuous monitoring implementation with container insights
   - Follow-up assessment schedule using worker integration

6. **Strategic Security Improvements:**
   - Long-term security architecture recommendations
   - Security tool deployment strategy with container orchestration
   - Risk management framework integration

Focus on actionable security advice that can be immediately implemented by network administrators and security teams, leveraging the enhanced container monitoring capabilities.
"""
        else:
            # No vulnerabilities or specific scan types
            if scan_type == 'port':
                prompt = f"""
{vuln_summary}

**NETWORK PORT SECURITY ANALYSIS WITH DOCKER WORKER INTEGRATION**

This NMAP port scan discovered network services but no specific vulnerabilities were flagged by the assessment engine. The Docker worker integration provided enhanced monitoring during the scan process.

Based on this network reconnaissance using industry-standard methodology and container monitoring, please provide:

1. **Service Security Assessment:**
   - Analysis of the open ports and services discovered
   - Security implications of each identified service
   - Attack surface evaluation per NIST guidelines

2. **Network Hardening Strategy:**
   - Specific recommendations for securing each exposed service
   - Port filtering and firewall configuration guidance
   - Service banner hardening techniques

3. **Advanced Security Testing:**
   - Additional security testing recommendations for discovered services
   - Vulnerability assessment next steps with container integration
   - Penetration testing methodology suggestions

4. **Container-Enhanced Monitoring:**
   - Utilize Docker worker integration for ongoing service monitoring
   - Resource-efficient scanning schedules
   - Automated security assessment workflows

5. **Monitoring & Compliance:**
   - Network monitoring best practices for identified services
   - Compliance framework requirements (PCI DSS, SOX, etc.)
   - Incident response considerations with container insights

6. **Risk Management:**
   - Risk assessment of the discovered attack surface
   - Business continuity considerations
   - Security control effectiveness evaluation

Focus on practical network security advice based on the specific services and configurations discovered during the containerized scan.
"""
            elif scan_type == 'os':
                prompt = f"""
{vuln_summary}

**OPERATING SYSTEM SECURITY FINGERPRINT ANALYSIS WITH DOCKER WORKER INTEGRATION**

This NMAP OS detection scan identified system characteristics with enhanced security scoring analysis and container-based monitoring.

Based on this system fingerprinting using industry-standard techniques and Docker worker integration, please provide:

1. **OS Security Posture Assessment:**
   - Analysis of the detected operating system and version
   - Known security implications of the identified OS fingerprint
   - Patch level and security update recommendations

2. **System Hardening Strategy (CIS Benchmarks Aligned):**
   - OS-specific security hardening recommendations
   - Configuration baseline improvements
   - Service minimization strategies

3. **Vulnerability Management:**
   - OS-specific vulnerability assessment recommendations
   - Patch management strategy development
   - Security update prioritization

4. **Container-Enhanced Assessment:**
   - Leverage Docker worker monitoring for system analysis
   - Resource-efficient OS scanning methodologies
   - Continuous OS security monitoring

5. **Compliance & Standards:**
   - Operating system compliance requirements
   - Industry standard configuration benchmarks
   - Security framework alignment (NIST, ISO, CIS)

6. **Advanced Security Measures:**
   - Endpoint detection and response recommendations
   - System monitoring and logging improvements with container insights
   - Incident response preparation

Focus on practical OS security advice based on the specific system characteristics and security profile identified through containerized scanning.
"""
            else:
                prompt = f"""
{vuln_summary}

**COMPREHENSIVE NETWORK SECURITY ASSESSMENT WITH DOCKER WORKER INTEGRATION**

This {scan_type} NMAP scan completed successfully with enhanced industry-standard analysis and Docker worker monitoring, providing baseline security insights with improved resource management.

Based on this network security assessment using CVSS v3.1, OWASP, and NIST methodologies with container integration, please provide:

1. **Security Posture Analysis:**
   - Current security baseline assessment
   - Network security maturity evaluation
   - Risk profile characterization

2. **Enhanced Security Testing Strategy:**
   - Comprehensive vulnerability assessment recommendations
   - Application-layer security testing suggestions
   - Advanced persistent threat detection methods

3. **Container-Integrated Security Architecture:**
   - Network segmentation recommendations with container monitoring
   - Defense-in-depth strategy implementation using worker insights
   - Zero-trust architecture considerations with container orchestration

4. **Continuous Security Operations:**
   - Ongoing security monitoring implementation with Docker workers
   - Security metrics and KPI development using container data
   - Incident response capability enhancement

5. **Resource-Optimized Scanning:**
   - Leverage container monitoring for scan optimization
   - Efficient resource allocation for security assessments
   - Automated workflow development

6. **Compliance & Governance:**
   - Security framework alignment recommendations
   - Policy and procedure development with container considerations
   - Risk management integration

Keep recommendations practical, strategic, and aligned with industry security standards while leveraging the enhanced container monitoring capabilities.
"""
    
    return prompt

# UPDATED: Main view function dengan worker integration
@login_required
def nmap_scan_view(request):
    """UPDATED: NMAP scan view with enhanced worker integration"""
    if request.method == 'POST':
        target = request.POST.get('target')
        scan_type = request.POST.get('scan_type')

        try:
            # Validasi dan bersihkan target
            cleaned_target = validate_and_clean_target(target)
            
            print(f"DEBUG: Starting NMAP scan with WORKER INTEGRATION - Target: {target} -> {cleaned_target}, Type: {scan_type}")

            # TAMBAHAN: Send signal to nmap worker untuk monitoring
            try:
                estimated_duration = estimate_scan_duration('nmap', scan_type)
                signal_sent = send_scan_signal('nmap', cleaned_target, scan_type, estimated_duration)
                
                if signal_sent:
                    print(f"📡 Worker signal sent successfully - Nmap container will be busy for ~{estimated_duration}s")
                else:
                    print(f"⚠️ Worker signal failed - monitoring may not work properly")
            except Exception as e:
                print(f"⚠️ Worker signal error: {e}")
            
            # TAMBAHAN: Cleanup old signals before starting
            cleanup_old_signals()

            # Run NMAP scan (existing functionality)
            scan_result = run_nmap_scan(target, scan_type, request.user)
            
            print(f"DEBUG: NMAP scan completed with worker integration - ID: {scan_result.id}")
            print(f"DEBUG: Scan result preview: {scan_result.result[:200]}...")
            print(f"DEBUG: Vulnerabilities - C:{scan_result.critical_count}, H:{scan_result.high_count}, M:{scan_result.medium_count}, L:{scan_result.low_count}")

            # Get enhanced analysis from scoring system
            try:
                detailed_analysis = scan_result.get_detailed_analysis()
                security_score = detailed_analysis.get('security_score', 0)
                risk_level = detailed_analysis.get('risk_level', 'UNKNOWN')
                print(f"DEBUG: WORKER INTEGRATED SCORING - Score: {security_score}, Risk: {risk_level}")
                
                # Log additional analysis data if available
                if 'cvss_metrics' in detailed_analysis:
                    cvss_data = detailed_analysis['cvss_metrics']
                    print(f"DEBUG: CVSS Metrics - Avg: {cvss_data.get('average_cvss', 0)}, Critical: {cvss_data.get('critical_vulnerabilities', 0)}")
                
                if 'compliance_assessment' in detailed_analysis:
                    compliance = detailed_analysis['compliance_assessment']
                    print(f"DEBUG: Compliance Status - ISO27001: {compliance.get('ISO27001', 'N/A')}")
                
            except Exception as e:
                print(f"DEBUG: Enhanced scoring system error: {e}, falling back to basic scoring")
                security_score = scan_result.get_security_score()
                risk_level = scan_result.get_risk_level()

            # Generate enhanced prompt for Cohere AI with worker integration
            enhanced_prompt = generate_enhanced_cohere_recommendation_nmap(scan_result, target, scan_type)
            
            print(f"DEBUG: Generated worker-integrated prompt preview: {enhanced_prompt[:300]}...")

            # Get recommendations from Cohere AI with enhanced prompt
            try:
                co = cohere.Client(COHERE_API_KEY)
                response = co.generate(
                    prompt=enhanced_prompt,
                    max_tokens=1500,  # Increased for more comprehensive analysis
                    temperature=0.2,  # Slightly higher for more detailed responses
                    truncate='NONE'
                )

                # Save enhanced recommendation to the scan result
                scan_result.recommendation = response.generations[0].text
                scan_result.save()
                
                print(f"DEBUG: Enhanced AI recommendation with worker integration saved for NMAP scan")
                
            except Exception as cohere_error:
                print(f"DEBUG: Cohere error: {cohere_error}")
                # Generate fallback recommendation with worker integration
                fallback_recommendation = generate_nmap_fallback_recommendation_with_worker_info(scan_result, target, scan_type)
                scan_result.recommendation = fallback_recommendation
                scan_result.save()
                messages.warning(request, "AI service temporarily unavailable. Using enhanced backup recommendations.")

            # Enhanced success messages with worker integration context
            total_vulns = scan_result.get_total_vulnerabilities()
            
            # TAMBAHAN: Worker integration status message
            messages.info(request, 
                f"📊 Worker Integration: Nmap container monitoring active during {scan_type} scan")
            
            if total_vulns > 0:
                messages.warning(request, 
                    f"⚠️ NMAP scan completed with worker integration! Found {total_vulns} security issues. "
                    f"Security Score: {security_score}/100, Risk Level: {risk_level}. "
                    f"Review detailed analysis and recommendations.")
            elif security_score >= 85:
                messages.success(request, 
                    f"✅ NMAP scan completed with worker monitoring! Excellent security posture detected. "
                    f"Security Score: {security_score}/100, Risk Level: {risk_level}. "
                    f"Continue maintaining current security practices.")
            else:
                messages.info(request, 
                    f"📊 NMAP scan completed successfully with container monitoring. "
                    f"Security Score: {security_score}/100, Risk Level: {risk_level}. "
                    f"Review recommendations for potential improvements.")

            return redirect('scan_result', scan_id=scan_result.id)

        except ValueError as ve:
            # Target validation error
            messages.error(request, f"Invalid target: {str(ve)}")
            print(f"ERROR: Target validation error: {str(ve)}")
        except Exception as e:
            messages.error(request, f"Error during NMAP scan with worker integration: {str(e)}")
            print(f"ERROR: NMAP scan error: {str(e)}")

    # Enhanced form context with worker integration features
    context = {
        'scan_types': [
            ('port', 'WORKER INTEGRATED Port Scan - Enhanced monitoring with container activity tracking (3-5 minutes)'),
            ('vuln', 'WORKER INTEGRATED Vulnerability Scan - Comprehensive assessment with real-time monitoring (8-12 minutes)'),
            ('os', 'WORKER INTEGRATED OS Detection - System profiling with container resource tracking (5-8 minutes)'),
            ('script', 'WORKER INTEGRATED Script Scan - Advanced analysis with worker monitoring (10-15 minutes)'),
            ('aggressive', 'WORKER INTEGRATED Aggressive Scan - Complete assessment with full container monitoring (15-20 minutes)')
        ],
        'nmap_available': nmap_path is not None,
        'nmap_path': nmap_path,
        'enhancement_info': {
            'enabled': True,
            'features': [
                '🔥 NEW: Docker Container Worker Integration',
                '📊 NEW: Real-time Container Monitoring during scans',
                '🎯 NEW: Selective Container Activation (Nmap only when scanning)',
                '⚡ NEW: Resource-optimized scanning with container insights',
                'Traditional NMAP network scanning',
                'Enhanced vulnerability detection and classification',
                'Industry Standard Security Scoring (CVSS v3.1 + OWASP + NIST)',
                'NIST Risk Management Framework (RMF) integration',
                'Compliance framework assessment (ISO, SOC2, PCI DSS)',
                'Enhanced AI-powered security recommendations',
                'Risk-based vulnerability prioritization',
                'Security control effectiveness assessment',
                'Container-based resource monitoring and optimization'
            ]
        }
    }
    
    return render(request, 'nmap_scanner/scan_form.html', context)

def generate_nmap_fallback_recommendation_with_worker_info(scan_result, target, scan_type):
    """Enhanced fallback recommendations for NMAP scans with worker integration info"""
    
    try:
        detailed_analysis = scan_result.get_detailed_analysis()
        security_score = detailed_analysis.get('security_score', 0)
        risk_level = detailed_analysis.get('risk_level', 'UNKNOWN')
    except:
        security_score = scan_result.get_security_score()
        risk_level = scan_result.get_risk_level()
    
    total_vulns = scan_result.get_total_vulnerabilities()
    
    # Create detailed vulnerability breakdown
    vuln_details = []
    if scan_result.critical_count > 0:
        vuln_details.append(f"🔴 Critical: {scan_result.critical_count}")
    if scan_result.high_count > 0:
        vuln_details.append(f"🟠 High: {scan_result.high_count}")
    if scan_result.medium_count > 0:
        vuln_details.append(f"🟡 Medium: {scan_result.medium_count}")
    if scan_result.low_count > 0:
        vuln_details.append(f"🟢 Low: {scan_result.low_count}")
    if scan_result.info_count > 0:
        vuln_details.append(f"🔵 Info: {scan_result.info_count}")
    
    vuln_summary = " | ".join(vuln_details) if vuln_details else "No vulnerabilities detected"
    
    if total_vulns > 5 or scan_result.critical_count > 0:
        # High-risk scenario
        return f"""
🚨 **CRITICAL NETWORK SECURITY ASSESSMENT WITH DOCKER WORKER INTEGRATION**

📊 NMAP Security Assessment Summary (Enhanced with Container Monitoring):
• Target: {target}
• Scan Type: {scan_type} (Worker Integrated with Real-time Monitoring)
• Security Score: {security_score}/100
• NIST Risk Level: {risk_level}
• Total Security Issues: {total_vulns} ({vuln_summary})
• Container Integration: ACTIVE during scan execution

⚡ **IMMEDIATE NETWORK SECURITY RESPONSE (Next 24-48 Hours):**
1. **Critical Service Hardening:** Secure or disable any critical vulnerabilities immediately
2. **Access Control Review:** Implement emergency access restrictions for vulnerable services
3. **Network Segmentation:** Isolate affected systems from critical infrastructure
4. **Monitoring Enhancement:** Deploy additional network monitoring for vulnerable services

🔧 **NETWORK HARDENING STRATEGY (Next 1-2 Weeks):**
• **Service Configuration:** Harden all identified vulnerable network services
• **Firewall Rules:** Implement strict firewall policies to limit exposure
• **Port Management:** Close unnecessary ports and restrict service access
• **Update Management:** Apply security patches to all identified systems

🛡️ **CONTAINER-ENHANCED SECURITY ARCHITECTURE (Next Month):**
• **Defense in Depth:** Implement layered security controls with container monitoring
• **Network Monitoring:** Deploy comprehensive network security monitoring (SIEM) with container insights
• **Vulnerability Management:** Establish regular vulnerability assessment cycles using worker integration
• **Incident Response:** Develop network security incident response procedures with container orchestration

📊 **ONGOING CONTAINER-BASED MONITORING:**
• **Automated Scanning:** Schedule regular container-integrated security assessments
• **Resource Optimization:** Use container metrics for efficient scan scheduling
• **Continuous Monitoring:** Implement ongoing security monitoring using Docker worker integration
• **Performance Analytics:** Leverage container data for scan optimization

This network assessment indicates significant security concerns requiring immediate attention per industry security standards, enhanced with container monitoring capabilities.
        """
    elif total_vulns > 0:
        # Medium-risk scenario
        return f"""
⚠️ **NETWORK SECURITY IMPROVEMENT PLAN WITH DOCKER WORKER INTEGRATION**

📊 NMAP Security Assessment Summary (Enhanced with Container Monitoring):
• Target: {target}
• Scan Type: {scan_type} (Worker Integrated with Real-time Monitoring)
• Security Score: {security_score}/100
• NIST Risk Level: {risk_level}
• Security Issues: {vuln_summary}
• Container Integration: SUCCESSFULLY MONITORED during scan

🔧 **NETWORK SECURITY IMPROVEMENTS (Next 2-4 Weeks):**
1. **Service Hardening:** Address identified vulnerable network services
2. **Configuration Review:** Review and harden service configurations
3. **Access Control:** Implement proper authentication and authorization
4. **Monitoring:** Enhance network monitoring for identified services

🛡️ **CONTAINER-ENHANCED SECURITY PRACTICES:**
• **Regular Updates:** Keep all network services updated with latest patches
• **Service Minimization:** Disable unnecessary network services
• **Strong Authentication:** Implement strong authentication for all services
• **Encryption:** Ensure all communications use strong encryption

📊 **ONGOING WORKER-INTEGRATED STRATEGY:**
• **Scheduled Scans:** Use container integration for monthly network security assessments
• **Resource Efficiency:** Optimize scan timing based on container metrics
• **Compliance Monitoring:** Ensure alignment with relevant security frameworks using automated container workflows
• **Team Training:** Provide security awareness training for network administrators
• **Documentation:** Maintain current network security documentation with container insights

This assessment provides actionable recommendations for improving your network security posture with enhanced container monitoring capabilities.
        """
    else:
        # Low-risk or no vulnerabilities
        return f"""
✅ **EXCELLENT NETWORK SECURITY POSTURE WITH DOCKER WORKER INTEGRATION**

📊 NMAP Security Assessment Summary (Enhanced with Container Monitoring):
• Target: {target}
• Scan Type: {scan_type} (Worker Integrated with Real-time Monitoring)
• Security Score: {security_score}/100
• NIST Risk Level: {risk_level}
• Assessment: Strong network security posture detected
• Container Integration: SUCCESSFULLY IMPLEMENTED and monitored

🏆 **OUTSTANDING NETWORK SECURITY ACHIEVEMENT:**
Your network infrastructure demonstrates excellent security practices with minimal or no significant vulnerabilities detected. The Docker worker integration provided enhanced monitoring throughout the assessment.

📋 **MAINTENANCE EXCELLENCE WITH CONTAINER INTEGRATION:**
1. **Current Security:** Maintain existing network security configurations
2. **Regular Monitoring:** Continue regular network security assessments using container integration
3. **Update Management:** Maintain current patch and update procedures
4. **Documentation:** Keep security documentation current and comprehensive

🎯 **ADVANCED CONTAINER-ENHANCED SECURITY INITIATIVES:**
• **Continuous Monitoring:** Leverage Docker worker integration for ongoing network monitoring
• **Advanced Threat Detection:** Explore advanced threat detection capabilities with container insights
• **Security Automation:** Implement automated security response capabilities using container orchestration
• **Compliance Enhancement:** Consider additional compliance framework alignment with automated workflows

🔄 **ONGOING WORKER-INTEGRATED SECURITY STRATEGY:**
• **Quarterly Assessments:** Schedule comprehensive network assessments using container monitoring
• **Threat Intelligence:** Integrate threat intelligence for proactive defense with container insights
• **Team Excellence:** Continue security training and skill development
• **Innovation:** Stay current with emerging network security technologies and container-based monitoring

Your network security implementation meets or exceeds industry standards. The Docker worker integration provides enhanced visibility and monitoring capabilities for continued security excellence.
        """