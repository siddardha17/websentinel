"""
WebSentinel - Web Vulnerability Scanner
OWASP Top 10 based security analysis tool
"""

from flask import Flask, render_template, request, jsonify
import requests
from bs4 import BeautifulSoup
import socket, ssl, re, time, urllib.parse, warnings
from datetime import datetime
import concurrent.futures

warnings.filterwarnings('ignore')

app = Flask(__name__)
app.config['SECRET_KEY'] = 'websentinel-dev-key'

SECURITY_HEADERS = {
    'Strict-Transport-Security': {'desc': 'HTTP Strict Transport Security (HSTS)', 'risk': 'HIGH', 'rec': 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains'},
    'Content-Security-Policy': {'desc': 'Content Security Policy (CSP)', 'risk': 'HIGH', 'rec': "Add: Content-Security-Policy: default-src 'self'"},
    'X-Frame-Options': {'desc': 'Clickjacking Protection', 'risk': 'MEDIUM', 'rec': 'Add: X-Frame-Options: DENY'},
    'X-Content-Type-Options': {'desc': 'MIME Sniffing Protection', 'risk': 'MEDIUM', 'rec': 'Add: X-Content-Type-Options: nosniff'},
    'X-XSS-Protection': {'desc': 'XSS Filter Header', 'risk': 'LOW', 'rec': 'Add: X-XSS-Protection: 1; mode=block'},
    'Referrer-Policy': {'desc': 'Referrer Policy', 'risk': 'LOW', 'rec': 'Add: Referrer-Policy: strict-origin-when-cross-origin'},
    'Permissions-Policy': {'desc': 'Permissions Policy', 'risk': 'LOW', 'rec': 'Add: Permissions-Policy: geolocation=(), camera=()'},
}

COMMON_PORTS = {21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',80:'HTTP',443:'HTTPS',3306:'MySQL',5432:'PostgreSQL',6379:'Redis',8080:'HTTP-Alt',8443:'HTTPS-Alt',27017:'MongoDB'}

SENSITIVE_DIRS = ['/.git/','/.env','/admin/','/wp-admin/','/backup/','/config/','/test/','/debug/','/phpinfo.php','/.htaccess','/robots.txt','/sitemap.xml','/console/','/api/v1/']

SQL_PATTERNS = [r'sql syntax',r'mysql_fetch',r'you have an error in your sql',r'ora-\d{5}',r'unclosed quotation mark',r'sqlite_error',r'warning.*mysql',r'postgresql.*error',r'microsoft ole db']


class VulnerabilityScanner:
    def __init__(self, url):
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        self.url = url.rstrip('/')
        self.parsed = urllib.parse.urlparse(self.url)
        self.hostname = self.parsed.hostname
        self.findings = []
        self.score = 100
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'WebSentinel/1.0 (Educational)'

    def _add(self, category, title, desc, risk, rec, details=None):
        self.findings.append({'id': len(self.findings)+1, 'category': category, 'title': title, 'description': desc, 'risk': risk, 'recommendation': rec, 'details': details or [], 'timestamp': datetime.now().strftime('%H:%M:%S')})
        self.score = max(0, self.score - {'CRITICAL':25,'HIGH':15,'MEDIUM':8,'LOW':3,'INFO':0}.get(risk, 0))

    def check_https(self):
        if not self.url.startswith('https://'):
            self._add('Transport Security', 'No HTTPS — Insecure Connection', 'The website does not use HTTPS. All data is sent in plaintext.', 'HIGH', 'Enable HTTPS and redirect all HTTP traffic.', ['Vulnerable to man-in-the-middle attacks'])
            return
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.hostname, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
                    expire = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days = (expire - datetime.utcnow()).days
                    if days < 30:
                        self._add('Transport Security', f'SSL Certificate Expires in {days} Days', 'SSL certificate is expiring soon.', 'MEDIUM', 'Renew SSL certificate immediately.', [f'Expires: {expire.strftime("%Y-%m-%d")}'])
        except ssl.SSLCertVerificationError:
            self._add('Transport Security', 'Invalid SSL Certificate', 'SSL certificate failed validation.', 'HIGH', 'Use a valid certificate from a trusted CA.', ['Certificate verification failed'])
        except Exception:
            pass

    def check_security_headers(self, response):
        headers_lower = {k.lower() for k in response.headers}
        for header, meta in SECURITY_HEADERS.items():
            if header.lower() not in headers_lower:
                self._add('Security Headers', f'Missing {meta["desc"]}', f'Response is missing the {header} security header.', meta['risk'], meta['rec'], [f'Header "{header}" not present in HTTP response'])

    def check_information_disclosure(self, response):
        server = response.headers.get('Server', '')
        powered = response.headers.get('X-Powered-By', '')
        if server and any(v in server for v in ['Apache/', 'nginx/', 'IIS/', 'lighttpd/']):
            self._add('Information Disclosure', 'Web Server Version Exposed', f'Server header reveals software version.', 'MEDIUM', 'Configure server to hide version info.', [f'Server: {server}'])
        if powered:
            self._add('Information Disclosure', 'Backend Technology Exposed', 'X-Powered-By reveals your tech stack.', 'MEDIUM', 'Remove the X-Powered-By header.', [f'X-Powered-By: {powered}'])
        body_lower = response.text.lower()
        for sig in ['stack trace', 'traceback (most recent', 'debug mode', 'fatal error in', 'exception details']:
            if sig in body_lower:
                self._add('Information Disclosure', 'Debug Information Exposed', 'Page exposes internal debug or error info.', 'HIGH', 'Disable debug mode in production.', [f'Detected: "{sig}"'])
                break

    def check_cookies(self, response):
        raw_cookie = response.headers.get('Set-Cookie', '')
        for cookie in response.cookies:
            issues = []
            if not cookie.secure:
                issues.append('Missing Secure flag')
            if 'httponly' not in raw_cookie.lower():
                issues.append('Missing HttpOnly flag')
            if 'samesite' not in raw_cookie.lower():
                issues.append('Missing SameSite attribute')
            if issues:
                self._add('Cookie Security', f'Insecure Cookie: {cookie.name}', f'Cookie "{cookie.name}" is missing security attributes.', 'MEDIUM', 'Add Secure, HttpOnly and SameSite=Strict to all cookies.', issues)

    def check_xss_reflection(self, response):
        try:
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            if forms:
                form_list = [f'{f.get("method","GET").upper()} → {f.get("action","/")} (fields: {[i.get("name","?") for i in f.find_all("input")]})' for f in forms[:5]]
                self._add('Input Validation', f'{len(forms)} Form(s) Detected — XSS Risk', 'Input forms found. These may be vulnerable to XSS if not properly sanitised.', 'INFO', 'Implement input validation, output encoding, and a CSP header.', form_list)
        except Exception:
            pass

    def check_sql_patterns(self, response):
        body_lower = response.text.lower()
        hits = [p for p in SQL_PATTERNS if re.search(p, body_lower)]
        if hits:
            self._add('Injection', 'SQL Error Messages Visible', 'Raw SQL errors found in response — indicates injection points.', 'CRITICAL', 'Use parameterised queries. Never expose raw DB errors.', [f'Pattern matched: "{h}"' for h in hits])

    def check_mixed_content(self, response):
        if not self.url.startswith('https://'):
            return
        try:
            soup = BeautifulSoup(response.text, 'html.parser')
            mixed = [tag.get('src') or tag.get('href','') for tag in soup.find_all(['script','link','img','iframe']) if (tag.get('src') or tag.get('href','')).startswith('http://')]
            if mixed:
                self._add('Transport Security', f'Mixed Content — {len(mixed)} HTTP Resource(s)', 'HTTPS page loads resources over HTTP.', 'MEDIUM', 'Update all resource URLs to use HTTPS.', [m[:100] for m in mixed[:8]])
        except Exception:
            pass

    def check_open_ports(self):
        def probe(port):
            try:
                with socket.create_connection((self.hostname, port), timeout=1): return port
            except Exception: return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
            open_ports = [p for p in ex.map(probe, COMMON_PORTS.keys()) if p]
        if not open_ports:
            return
        dangerous = [p for p in open_ports if p in [21,23,3306,5432,6379,27017]]
        non_web   = [p for p in open_ports if p not in [80,443]]
        if dangerous:
            self._add('Network Security', 'Sensitive Service Ports Exposed', 'Database/service ports are public.', 'CRITICAL', 'Firewall all ports except 80/443.', [f'Port {p} ({COMMON_PORTS[p]}) is OPEN' for p in dangerous])
        elif non_web:
            self._add('Network Security', 'Non-Standard Ports Open', 'Ports beyond 80/443 are accessible.', 'LOW', 'Review and close unnecessary open ports.', [f'Port {p} ({COMMON_PORTS[p]}) is open' for p in non_web])

    def check_directory_exposure(self):
        def probe(path):
            try:
                r = requests.get(self.url.rstrip('/')+path, timeout=4, allow_redirects=False, verify=False, headers={'User-Agent':'WebSentinel/1.0'})
                if r.status_code in [200,403]: return {'path':path,'status':r.status_code}
            except Exception: pass
            return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            found = [r for r in ex.map(probe, SENSITIVE_DIRS) if r]
        if not found: return
        accessible = [f for f in found if f['status']==200]
        forbidden  = [f for f in found if f['status']==403]
        if accessible:
            self._add('Directory Exposure', f'{len(accessible)} Sensitive Path(s) Accessible', 'Sensitive paths return HTTP 200 and may expose critical data.', 'HIGH', 'Block sensitive paths via server config.', [f'{f["path"]} → HTTP 200' for f in accessible])
        if forbidden:
            self._add('Directory Exposure', f'{len(forbidden)} Path(s) Return 403 Forbidden', 'These paths exist but are blocked. Verify they cannot be bypassed.', 'LOW', 'Confirm these restrictions cannot be bypassed.', [f'{f["path"]} → HTTP 403' for f in forbidden])

    def run(self):
        start = time.time()
        report = {'url':self.url,'hostname':self.hostname,'scan_time':datetime.now().strftime('%Y-%m-%d %H:%M:%S'),'findings':[],'summary':{'CRITICAL':0,'HIGH':0,'MEDIUM':0,'LOW':0,'INFO':0},'score':100,'grade':'A','checks_run':[],'duration':0,'status_code':None,'response_time':None,'error':None}

        response = None
        try:
            response = self.session.get(self.url, timeout=12, verify=True)
        except requests.exceptions.SSLError:
            try:
                response = self.session.get(self.url, timeout=12, verify=False)
                self._add('Transport Security','SSL Certificate Verification Failed','SSL cert could not be verified. Scan ran without SSL verification.','HIGH','Use a valid certificate from a trusted CA.',['SSL verification disabled'])
            except Exception as e:
                report['error'] = f'SSL error: {e}'
        except requests.exceptions.ConnectionError:
            report['error'] = f'Cannot connect to {self.hostname}. Check the URL.'
        except requests.exceptions.Timeout:
            report['error'] = 'Connection timed out.'
        except Exception as e:
            report['error'] = str(e)[:200]

        if response is None:
            report['findings'] = self.findings
            report['score'] = 0
            report['grade'] = 'F'
            report['duration'] = round(time.time()-start, 2)
            return report

        report['status_code'] = response.status_code
        report['response_time'] = round(response.elapsed.total_seconds()*1000)

        checks = [
            ('HTTPS / SSL',            lambda: self.check_https()),
            ('Security Headers',       lambda: self.check_security_headers(response)),
            ('Information Disclosure', lambda: self.check_information_disclosure(response)),
            ('Cookie Security',        lambda: self.check_cookies(response)),
            ('XSS Detection',          lambda: self.check_xss_reflection(response)),
            ('SQL Injection Patterns', lambda: self.check_sql_patterns(response)),
            ('Mixed Content',          lambda: self.check_mixed_content(response)),
            ('Open Ports',             lambda: self.check_open_ports()),
            ('Directory Exposure',     lambda: self.check_directory_exposure()),
        ]

        for name, fn in checks:
            report['checks_run'].append(name)
            try:
                fn()
            except Exception as e:
                self._add('Scanner', f'Check Error: {name}', f'Check failed: {str(e)[:150]}', 'INFO', 'Scanner issue — not a site vulnerability.')

        report['findings'] = self.findings
        report['score']    = self.score
        report['grade']    = ('A' if self.score>=90 else 'B' if self.score>=75 else 'C' if self.score>=60 else 'D' if self.score>=40 else 'F')
        report['duration'] = round(time.time()-start, 2)
        for f in self.findings:
            report['summary'][f['risk']] = report['summary'].get(f['risk'],0)+1
        return report


@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    data = request.get_json(silent=True) or {}
    url  = data.get('url','').strip()
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
    scanner = VulnerabilityScanner(url)
    return jsonify(scanner.run())

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)