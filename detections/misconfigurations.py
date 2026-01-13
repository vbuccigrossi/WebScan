import re
import json
import os
import requests
from analysis import AnalysisPlugin

class MisconfigurationsPlugin(AnalysisPlugin):
    """Plugin to detect insecure CORS, CSP, and HTTP header misconfigurations."""
    
    def __init__(self):
        self.vuln_patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load misconfiguration patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'misconfigurations_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: Misconfigurations patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.vuln_patterns = data.get('vulnerabilities', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading misconfigurations patterns: {e}")

    def is_excluded(self, match):
        """Check if a match should be excluded (e.g., comments, test files)."""
        for exclusion in self.exclusions:
            if exclusion.search(match):
                return True
        return False

    def is_in_comment(self, content, match_start):
        """Check if the match is inside a comment."""
        comment_patterns = [
            r'<!--[\s\S]*?-->',
            r'//[^\n]*',
            r'# [^\n]*',
            r'/\*[\s\S]*?\*/'
        ]
        for pattern in comment_patterns:
            for comment in re.finditer(pattern, content):
                if comment.start() <= match_start <= comment.end():
                    return True
        return False

    def is_sanitized(self, content, match_start, sanitizers):
        """Check if the matched configuration is sanitized or safe."""
        for sanitizer in sanitizers:
            if re.search(sanitizer, content[:match_start], re.IGNORECASE):
                return True
        return False

    def analyze_headers(self, url, vuln):
        """Analyze HTTP response headers for misconfigurations."""
        findings = []
        try:
            response = requests.get(url, timeout=5)
            headers = response.headers

            for pattern in vuln['patterns']:
                if pattern.startswith('^'):
                    # Check for missing headers
                    header_name = pattern.split('.*')[1].replace(').*', '')
                    if header_name not in headers:
                        findings.append({
                            'type': vuln['name'],
                            'details': f"{vuln['description']}: Missing {header_name} header",
                            'file': url,
                            'line': 0,
                            'severity': vuln['severity'],
                            'confidence': vuln['confidence']
                        })
                else:
                    # Check for insecure header values
                    for header, value in headers.items():
                        if re.search(pattern, f"{header}: {value}", re.IGNORECASE):
                            if not any(re.search(sanitizer, f"{header}: {value}", re.IGNORECASE) for sanitizer in vuln.get('sanitizers', [])):
                                findings.append({
                                    'type': vuln['name'],
                                    'details': f"{vuln['description']}: Insecure {header}: {value}",
                                    'file': url,
                                    'line': 0,
                                    'severity': vuln['severity'],
                                    'confidence': vuln['confidence']
                                })

        except Exception as e:
            print(f"Error fetching headers from {url}: {e}")

        return findings

    def analyze_code(self, content, file_path, vuln):
        """Analyze server-side code or config files for misconfigurations."""
        findings = []
        try:
            for pattern in vuln['patterns']:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    matched_string = match.group(0)
                    match_start = match.start()

                    # Skip excluded matches, comments, or sanitized configurations
                    if self.is_excluded(matched_string) or self.is_in_comment(content, match_start) or self.is_sanitized(content, match_start, vuln.get('sanitizers', [])):
                        continue

                    findings.append({
                        'type': vuln['name'],
                        'details': f"{vuln['description']}: {matched_string}",
                        'file': file_path,
                        'line': content[:match_start].count('\n') + 1,
                        'severity': vuln['severity'],
                        'confidence': vuln['confidence']
                    })

        except Exception as e:
            print(f"Error analyzing code in {file_path}: {e}")

        return findings

    def analyze(self, file_path, content, url=None):
        """Analyze a file or URL for misconfigurations."""
        findings = []
        valid_extensions = {'.py', '.js', '.rb', '.java', '.php', '.go', '.cs', '.config', '.htaccess', '.conf', '.properties', '.yml', '.yaml'}
        
        try:
            for vuln in self.vuln_patterns:
                # Check if the file extension matches the vulnerability's target
                if file_path and not any(file_path.endswith(ext) for ext in vuln.get('file_extensions', [])):
                    continue

                # Analyze HTTP headers if URL is provided
                if url and vuln['context'] == ['http_header'] and file_path is None:
                    findings.extend(self.analyze_headers(url, vuln))
                
                # Analyze server-side code or config files
                if file_path and vuln['context'] in (['server_side'], ['config_file']):
                    findings.extend(self.analyze_code(content, file_path, vuln))

        except Exception as e:
            print(f"Error analyzing {file_path or url}: {e}")

        return findings
