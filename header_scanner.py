import requests
import sys
import json
import csv
import time
import random
from datetime import datetime

class Colors:
    red = "\033[31m"
    green = "\033[32m"
    yellow = "\033[93m"
    reset = "\033[0m"
    bold = "\033[1m"

def show_legal_warning():
    """Simple legal warning"""
    print("\n" + "="*60)
    print("LEGAL WARNING")
    print("="*60)
    print("This tool is for authorized security testing only.")
    print("Unauthorized use may result in legal consequences.")
    print("\nBy continuing, you accept full legal responsibility.")
    
    while True:
        choice = input("\nAccept? (y/n): ").strip().lower()
        if choice == 'y':
            print("Starting scanner...")
            return True
        elif choice == 'n':
            print("Exiting.")
            sys.exit(0)


security_headers = {
    'Content-Security-Policy': {
        'name': 'CSP',
        'description': 'Prevents XSS, data injection, and other code injection attacks by specifying allowed sources for scripts, styles, and other resources.',
        'risk': 'HIGH: Critical protection against Cross-Site Scripting (XSS) and data exfiltration.',
        'weight': 10,  # CRITICAL: XSS is the #1 web vulnerability
        'category': 'Critical Protection'
    },
    'Strict-Transport-Security': {
        'name': 'HSTS',
        'description': 'Instructs browsers to only access the site over HTTPS, preventing SSL/TLS stripping and protocol downgrade attacks.',
        'risk': 'HIGH: Site vulnerable to man-in-the-middle attacks and HTTPS downgrades.',
        'weight': 9,   # ESSENTIAL: MITM protection for all modern websites
        'category': 'Transport Security'
    },
    'X-Content-Type-Options': {
        'name': 'XCTO',
        'description': 'Prevents browsers from MIME-sniffing a response away from the declared Content-Type, reducing exposure to drive-by downloads and content-type confusion attacks.',
        'risk': 'MEDIUM: Risk of MIME confusion attacks which can lead to execution of malicious content.',
        'weight': 7,   # IMPORTANT: Prevents content-sniffing attacks
        'category': 'Content Protection'
    },
    'X-Frame-Options': {
        'name': 'XFO',
        'description': 'Controls whether a page can be rendered in a <frame>, <iframe>, <embed>, or <object> to prevent clickjacking attacks.',
        'risk': 'MEDIUM: Site is vulnerable to UI redress (clickjacking) attacks.',
        'weight': 6,   # IMPORTANT: Common attack vector, easy to implement
        'category': 'UI Protection'
    },
    'Referrer-Policy': {
        'name': 'Referrer Policy',
        'description': 'Controls the amount of referrer information (in the Referer header) that should be included with requests, enhancing privacy and security by limiting sensitive URL data leakage.',
        'risk': 'LOW to MEDIUM: Information disclosure risk. Sensitive data in URLs may be leaked to third-party sites.',
        'weight': 5,   # MODERATE: Privacy protection, prevents data leakage
        'category': 'Privacy'
    },
    'Permissions-Policy': {
        'name': 'Permissions Policy (formerly Feature Policy)',
        'description': 'Allows a site to enable, disable, or modify the behavior of specific browser features and APIs (e.g., camera, geolocation, autoplay) for itself and its embedded frames.',
        'risk': 'MEDIUM: Uncontrolled features can lead to privacy issues, annoying behaviors, or resource abuse.',
        'weight': 4,   # MODERATE: Privacy and annoyance control
        'category': 'Feature Control'
    },
    'Cross-Origin-Opener-Policy': {
        'name': 'COOP',
        'description': 'Isolates a browsing context from other documents by ensuring a top-level document does not share a browsing context group with cross-origin documents, mitigating speculative side-channel attacks like Spectre.',
        'risk': 'MEDIUM: Site may be vulnerable to cross-origin window attacks and speculative execution side-channels.',
        'weight': 4,   # MODERATE: Advanced protection against side-channel attacks
        'category': 'Isolation'
    },
    'Cross-Origin-Embedder-Policy': {
        'name': 'COEP',
        'description': 'Prevents a document from loading cross-origin resources that don\'t explicitly grant permission (via CORS or CORP). Enables use of powerful features like SharedArrayBuffer and performance.measureUserAgentSpecificMemory().',
        'risk': 'LOW to MEDIUM: May break cross-origin resource loading if not configured correctly, but missing it limits isolation capabilities.',
        'weight': 3,   # LOW-MODERATE: Enables advanced features, partial isolation
        'category': 'Isolation'
    },
    'Cross-Origin-Resource-Policy': {
        'name': 'CORP',
        'description': 'Prevents other origins (sites) from reading the response of the resources to which it is applied, acting as a "same-origin" policy for individual resources.',
        'risk': 'LOW to MEDIUM: Risk of cross-origin information leakage if sensitive resources (e.g., user data JSON) are not protected.',
        'weight': 3,   # LOW-MODERATE: Additional layer for resource protection
        'category': 'Resource Protection'
    }
}

def check_header(response, header_key, header_info):
    """Check a single header and return result"""
    headers_lower = {k.lower(): v for k, v in response.headers.items()}
   
    if header_key.lower() in headers_lower:
     
        return{
            'found': True,
            'value': headers_lower[header_key.lower()],
            'name': header_info['name'],
            'risk': 'LOW'
        }
    else:
        return{
        'found': False,
        'value': 'N/A',
        'risk': header_info['risk'],
        'name': header_info['name']
        }
        
USER_AGENTS = [
    
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1',
]
debug = False
def get_random_user_agent():
    return random.choice(USER_AGENTS)

def is_challenge_page(response):
    """Detect if response is a challenge/block page"""
    challenge_indicators = [
        ('cf-mitigated', 'challenge'),
        ('server', 'cloudflare'),
        ('x-protected-by', None),
        ('status', '403'),
        ('status', '429'),
    ]
    
    for header, value in challenge_indicators:
        if header in response.headers:
            if value is None or value in response.headers[header].lower():
                return True
    
    # Also check for common challenge text in body
    challenge_texts = ['access denied', 'challenge', 'security check', 'captcha']
    if any(text in response.text.lower() for text in challenge_texts):
        return True
    
    return False
        

def scan_url(url):
    """Scan a URL for security headers"""
    try:
        headers = {
            'User-Agent': get_random_user_agent(),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
        }
        
        response = requests.get(url, timeout=10, allow_redirects=True, headers=headers)
        
        print(f"{Colors.bold}\n=== Scanning: {url} ===")
        print(f"Status: {response.status_code}{Colors.reset}")
        
        # Show redirects if any
        if response.history:
            print(f"Redirects: {len(response.history)}")
            for resp in response.history:
                print(f"  {resp.status_code}: {resp.url}")
            print(f"Final URL: {response.url}")
        
        # Check for challenge/block pages
        if is_challenge_page(response):
            print(f"{Colors.red}[!] WARNING: Site is blocking automated scanning{Colors.reset}")
            print(f"{Colors.yellow}[*] Results may be inaccurate (challenge page detected){Colors.reset}")
            return []  # Return empty results instead of partial/inaccurate data
        
        # Show headers only in debug mode
        if debug:
            print(f"\nDEBUG: Headers from {url}:")
            for header_name, header_value in response.headers.items():
                print(f"  {header_name}: {header_value[:100]}")
            print("-" * 60)
        
        results = []
        for header_key, header_info in security_headers.items():
           # lower_header_key = header_key.casefold()
            result = check_header(response, header_key, header_info)
            results.append(result)
            #Print result
            
            if result['found']:
                print(f"{Colors.green}[√] {result['name']}: Present")
                print(f"    value: {result['value'][:50]}...{Colors.reset}")
            else:
                print(f"{Colors.red}[⨉] {result['name']} Missing")
                print(f"    Risk: {result['risk']}{Colors.reset}")
        return results
    
    except requests.exceptions.RequestException as e:
        print(f"{Colors.red}[!] Connection failed: {type(e).__name__}{Colors.reset}")
        return []
    except Exception as e:
        print(f"{Colors.red}[!] Unexpected error: {e}{Colors.reset}")
        return []
        
        
def normalize_url_advanced(url):
    """
    Advanced URL normalization with port detection.
    Returns: (normalized_url, scheme_used, port_used)
    """
    url = url.strip()
    
    # Default values
    scheme = None
    port = None
    normalized = url
    
    # Check for existing scheme
    if url.startswith('https://'):
        scheme = 'https'
        normalized = url
    elif url.startswith('http://'):
        scheme = 'http'
        normalized = url
    else:
        # No scheme, add one
        # Check if it has a port
        if ':' in url and not url.startswith('['):  # IPv6 check
            # Split by last colon
            parts = url.rsplit(':', 1)
            if len(parts) == 2 and parts[1].isdigit():
                host, port_str = parts
                port = int(port_str)
                # Common port -> scheme mapping
                if port == 443:
                    scheme = 'https'
                    normalized = f'https://{host}'
                elif port == 80:
                    scheme = 'http'
                    normalized = f'http://{host}'
                else:
                    # Unknown port, default to http
                    scheme = 'http'
                    normalized = f'http://{url}'  # Keep port in URL
            else:
                # No port or invalid format, default to HTTPS
                scheme = 'https'
                normalized = f'https://{url}'
        else:
            # No port, default to HTTPS for public domains
            if '.' in url or url in ['localhost', '127.0.0.1']:
                # For domains with dots (google.com, github.com) use HTTPS
                # For localhost/127.0.0.1 use HTTP
                scheme = 'https' if '.' in url else 'http'
                normalized = f'{scheme}://{url}'
            else:
                # Might be a local network address
                scheme = 'http'
                normalized = f'http://{url}'
    
    # Extract port if present in normalized URL
    if ':' in normalized and '://' in normalized:
        # Get part after :// and before path
        url_parts = normalized.split('://', 1)[1].split('/', 1)[0]
        if ':' in url_parts:
            host, port_str = url_parts.rsplit(':', 1)
            if port_str.isdigit():
                port = int(port_str)
    
    return normalized, scheme, port
    
    
def calculate_weighted_score(results):
    """Calculate weighted security score as percentage (0-100)"""
    if not results:
        return 0
    
    total_possible = 0
    total_earned = 0
    
    for i, result in enumerate(results):
        # Get the corresponding header from security_headers
        header_key = list(security_headers.keys())[i]
        weight = security_headers[header_key].get('weight', 1)
        
        total_possible += weight
        if result['found']:
            total_earned += weight
    
    if total_possible == 0:
        return 0
    
    # Calculate percentage
    return (total_earned / total_possible) * 100
        


def export_json(results, url, filename=None):
    """Export result as json"""
    if filename is None:
        filename = f"scan_{url.replace('://','_')}.json"
    
    data = {
        'url': url,
        'scan_date': datetime.now().isoformat(),
        'results': results,
        'score': calculate_weighted_score(results)
    }
    
    with open(filename, 'w') as f:
        json.dump(data, f, indent=2)
    print(f"Results exported to {filename}")
    return filename
        

def export_csv(results, url, filename=None):
    """Export result as csv"""
    if filename is None:
        safe_url = url.replace('://','_').replace('/','_').replace(':','_')
        filename = f"scan_{safe_url}.csv"
    
    with open(filename, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Header', 'Found', 'Value', 'Risk'])
        for result in results:
            writer.writerow([
            result['name'],
            'Yes' if result['found'] else 'NO',
            result.get('value', 'N/A'),
            result.get('risk', 'N/A')
            ])
        print(f"Results exported to {filename}")
        return filename
            #status = "PRESENT" if result['found'] else "MISSING"
            #risk = result.get('risk', 'N/A') if not result['found'] else 'LOW'
            #value = result.get('value', 'N/A')[:100] if result['found'] else 'N/A'
            #writer.writerow([result['name'], status, value])
            
            
def check_ssl(url):
    """Check SSL Certificate Expiry"""
    # Check if URL is HTTPS
    if not url.startswith('https://'):
        return {
            'success': False,
            'error': f'URL must use HTTPS, not {url.split("://")[0]}'
        }
    
    import ssl
    import socket
    from datetime import datetime
    
    try:
        hostname = url.split('://')[1].split('/')[0]
        
        # Handle ports in hostname
        if ':' in hostname:
            hostname, port_str = hostname.split(':', 1)
            port = int(port_str)
        else:
            port = 443
        
        context = ssl.create_default_context()
        
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssl_sock:
                cert = ssl_sock.getpeercert()
                
                if not cert:
                    return {'success': False, 'error': 'No certificate found'}
                
                # Parse expiry date
                expiry_str = cert['notAfter']
                expiry_date = datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')
                days_until_expiry = (expiry_date - datetime.now()).days
                
                return {
                    'success': True,
                    'hostname': hostname,
                    'issuer': dict(x[0] for x in cert['issuer']),
                    'expiry_date': expiry_date.strftime('%Y-%m-%d %H:%M:%S'),
                    'days_remaining': days_until_expiry,
                    'valid': days_until_expiry > 0
                }
    
    except socket.timeout:
        return {'success': False, 'error': 'Connection timeout'}
    except ConnectionRefusedError:
        return {'success': False, 'error': 'Connection refused'}
    except Exception as e:
        return {'success': False, 'error': str(e)}
        
        
        
def print_ssl_report(ssl_result, url):
    """Display SSL certificate information"""
    print(f"\n{'='*60}")
    print(f"SSL CERTIFICATE CHECK: {url}")
    print(f"{'='*60}")
    
    if not ssl_result['success']:
        print(f"{Colors.red}[✗] SSL Check Failed: {ssl_result['error']}{Colors.reset}")
        return
    
    print(f"{Colors.green}[✓] SSL Certificate Valid{Colors.reset}")
    print(f"    Hostname: {ssl_result['hostname']}")
    
    # Issuer info
    issuer_str = ssl_result['issuer'].get('organizationName', 'Unknown')
    if 'commonName' in ssl_result['issuer']:
        issuer_str += f" ({ssl_result['issuer']['commonName']})"
    print(f"    Issuer: {issuer_str}")
    
    # Expiry info with color coding
    days = ssl_result['days_remaining']
    if days > 30:
        color = Colors.green
        status = "OK"
    elif days > 7:
        color = Colors.yellow
        status = "WARNING"
    else:
        color = Colors.red
        status = "CRITICAL"
    
    print(f"    Expiry Date: {ssl_result['expiry_date']}")
    print(f"    Days Remaining: {color}{days} days ({status}){Colors.reset}")

            
 
def  print_report(results):
    """Generate detailed report"""
    score = calculate_weighted_score(results)
    
    print(f"\n{'='*50}")
    print(f"SECURITY REPORT")
    print(f"{'='*50}")
    print(f"Score: {score:.1f}%")
    
    print(f"\nMissing Headers:")
    for result in results:
        if not result['found']:
            print(f" ⚠ {result['name']}: {result.get('risk', 'Unknown risk')}")
    
    if score >= 80:
        print(f"\n{Colors.green} GOOD Security Posture {Colors.reset}")
    elif score >= 50:
        print(f"\n{Colors.yellow} MODERATE Security Posture {Colors.reset}")
    else:
        print(f"\n{Colors.red} POOR Security Posture {Colors.reset}")


def main():
    
    if len(sys.argv) < 2:
        print(f"Usage: python {sys.argv[0]} url1 url2 url3 ....")
        print(f"    or python {sys.argv[0]} --file urls.txt")
        print(f"Options: --json (export JSON) --csv (export CSV)")
        print(f"Options: --check-ssl (show SSL expiry)")
        print(f"Options: --delay SECONDS (delay between scans, default: 1)")
        print(f"Examples:")
        print(f"  python {sys.argv[0]} google.com")
        print(f"  python {sys.argv[0]} www.example.com --json")
        print(f"  python {sys.argv[0]} --file sites.txt --check-ssl --delay 2")
        sys.exit(1)
        
    if '--accept' in sys.argv:
        print(f"{Colors.red}[!] Terms accepted via command line{Colors.reset}")
        sys.argv.remove('--accept')  # Remove so it doesn't interfere with other args
    elif len(sys.argv) > 1 and sys.argv[1] in ['-h', '--help']:
        # Skip warning for help
        pass
    else:
        show_legal_warning()
        
    global debug
    urls = []
    export_format = None
    check_ssl_mode = False
    delay = 1.0  # Default 1 second delay
    show_help = False
            
    i = 1
    while i < len(sys.argv):
        arg = sys.argv[i]
        
        # Handle arguments
        if arg == '--file' and i + 1 < len(sys.argv):
            # Read URLs from file
            with open(sys.argv[i + 1], 'r') as f:
                file_urls = [line.strip() for line in f if line.strip()]
                urls.extend(file_urls)
            i += 1
        elif arg == "--json":
            export_format = 'json'
        elif arg == "--csv":
            export_format = 'csv'
        elif arg == '--check-ssl':
            check_ssl_mode = True
        elif arg == '--delay' and i + 1 < len(sys.argv):
            try:
                delay = float(sys.argv[i + 1])
                if delay < 0:
                    print(f"{Colors.red}[!] Delay must be positive{Colors.reset}")
                    sys.exit(1)
                i += 1
            except ValueError:
                print(f"{Colors.red}[!] Invalid delay value: {sys.argv[i+1]}{Colors.reset}")
                sys.exit(1)
        elif arg in ['-h', '--help']:
            show_help = True
        elif not arg.startswith('-'):
            # It's a URL (not an option)
            urls.append(arg)
        elif arg == "--debug":
            global debug  # Import the global variable
            debug = True
        else:
            print(f"{Colors.yellow}[!] Unknown argument: {arg}{Colors.reset}")
            print(f"    Use -h or --help for usage information")
            sys.exit(1)
                    
        i += 1
    
    if show_help:
        # Help already printed above, just exit
        sys.exit(0)
    
    if not urls:
        print(f"{Colors.red}[!] No URLs provided{Colors.reset}")
        print(f"    Usage: python {sys.argv[0]} google.com github.com")
        print(f"    Use -h for help")
        sys.exit(1)
    
    # Remove duplicates while preserving order
    seen = set()
    urls = [url for url in urls if not (url in seen or seen.add(url))]
    
    print(f"{Colors.bold}Security Header Scanner{Colors.reset}")
    print(f"Scanning {len(urls)} URL(s) with {delay}s delay between requests")
    print(f"{'='*60}")
    
    all_results = []
    
    for i, original_url in enumerate(urls):
        print(f"\n{'='*60}")
        print(f"URL {i+1}/{len(urls)}: {original_url}")
        
        # Normalize the URL
        normalized_url, scheme, port = normalize_url_advanced(original_url)
        
        if normalized_url != original_url:
            print(f"Normalized to: {normalized_url} (scheme: {scheme})")
        
        url = normalized_url
        
        # Scan the URL
        result = scan_url(url)
        
        if result:
            print_report(result)
            all_results.append((url, result, scheme))
            
            # Export if requested
            if export_format == 'json':
                export_json(result, url)
            elif export_format == 'csv':
                export_csv(result, url)
        
        # SSL check only for HTTPS URLs
        if check_ssl_mode and scheme == 'https':
            print(f"{Colors.bold}[*] Running SSL Certificate Check...{Colors.reset}")
            try:
                ssl_result = check_ssl(url)
                print_ssl_report(ssl_result, url)
            except Exception as e:
                print(f"{Colors.red}[!] SSL Check Failed: {e}{Colors.reset}")
        elif check_ssl_mode and scheme != 'https':
            print(f"{Colors.yellow}[!] Skipping SSL check (URL uses {scheme}, not HTTPS){Colors.reset}")
        
        # Add delay unless this is the last URL
        if i < len(urls) - 1 and delay > 0:
            print(f"{Colors.yellow}[*] Waiting {delay} second(s) before next scan...{Colors.reset}")
            time.sleep(delay)
    
    # Print summary if multiple URLs
    if len(all_results) > 1:
        print(f"\n{'='*60}")
        print(f"{Colors.bold}SCAN SUMMARY ({len(all_results)} URLs){Colors.reset}")
        print(f"{'='*60}")
        
        print(f"{'URL':<50} {'Score':<8} {'Status':<12}")
        print(f"{'-'*70}")
        
        for url, result, scheme in all_results:
            if result:
                score = calculate_weighted_score(result)
                if score >= 80:
                    status = "✅ GOOD"
                    color = Colors.green
                elif score >= 50:
                    status = "⚠️ MODERATE"
                    color = Colors.yellow
                else:
                    status = "❌ POOR"
                    color = Colors.red
                
                print(f"{url[:48]:<50} {color}{score:>6.1f}%{Colors.reset}  {color}{status:<12}{Colors.reset}")
            else:
                print(f"{url[:48]:<50} {Colors.red}{'FAILED':>6}  {'❌ ERROR':<12}{Colors.reset}")
    
    print(f"\n{'='*60}")
    print(f"{Colors.bold}Scan completed{Colors.reset}")
    if export_format:
        print(f"Results exported as {export_format.upper()} files")
    print(f"{'='*60}")
        
if __name__ == "__main__":
   main()