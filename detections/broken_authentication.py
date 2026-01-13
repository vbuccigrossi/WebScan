import re
import json
import os
import requests
from bs4 import BeautifulSoup, Comment
from analysis import AnalysisPlugin

class BrokenAuthenticationPlugin(AnalysisPlugin):
    """Plugin to detect broken authentication vulnerabilities in password policies, session management, password reset, OAuth, and JWT."""
    
    def __init__(self):
        self.vuln_patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load broken authentication patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'broken_authentication_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: Broken authentication patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.vuln_patterns = data.get('vulnerabilities', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading broken authentication patterns: {e}")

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
        """Check if the matched configuration or input is sanitized."""
        for sanitizer in sanitizers:
            if re.search(sanitizer, content[:match_start], re.IGNORECASE):
                return True
        return False

    def analyze_html(self, content, file_path, vuln):
        """Analyze HTML content for weak password policies."""
        findings = []
        try:
            soup = BeautifulSoup(content, 'html.parser')
            password_inputs = soup.find_all('input', type='password')
            
            for input_tag in password_inputs:
                input_str = str(input_tag)
                input_start = content.find(input_str)
                
                for pattern in vuln['patterns']:
                    if re.search(pattern, input_str, re.IGNORECASE):
                        if not self.is_excluded(input_str) and not self.is_in_comment(content, input_start) and not self.is_sanitized(content, input_start, vuln.get('sanitizers', [])):
                            findings.append({
                                'type': vuln['name'],
                                'details': f"{vuln['description']}: Password input without validation: {input_str}",
                                'file': file_path,
                                'line': content[:input_start].count('\n') + 1,
                                'severity': vuln['severity'],
                                'confidence': vuln['confidence']
                            })

        except Exception as e:
            print(f"Error parsing HTML in {file_path}: {e}")

        return findings

    def analyze_headers(self, url, vuln):
        """Analyze HTTP response headers for insecure session cookies, OAuth, or JWT issues."""
        findings = []
        try:
            response = requests.get(url, timeout=5, allow_redirects=True)
            headers = response.headers

            for pattern in vuln['patterns']:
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

            # Check OAuth redirect URIs in response history
            if vuln['name'] == "Insecure OAuth Configuration":
                for resp in response.history:
                    if 'Location' in resp.headers:
                        location = resp.headers['Location']
                        for pattern in vuln['patterns']:
                            if re.search(pattern, f"Location: {location}", re.IGNORECASE):
                                if not any(re.search(sanitizer, f"Location: {location}", re.IGNORECASE) for sanitizer in vuln.get('sanitizers', [])):
                                    findings.append({
                                        'type': vuln['name'],
                                        'details': f"{vuln['description']}: Insecure redirect URI: {location}",
                                        'file': url,
                                        'line': 0,
                                        'severity': vuln['severity'],
                                        'confidence': vuln['confidence']
                                    })

        except Exception as e:
            print(f"Error fetching headers from {url}: {e}")

        return findings

    def analyze_code(self, content, file_path, vuln):
        """Analyze server-side code or config files for broken authentication issues."""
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

    def analyze(self, file_path, content):
        """Analyze a file for broken authentication vulnerabilities."""
        findings = []
        valid_extensions = {'.html', '.php', '.blade.php', '.erb', '.jsp', '.cshtml', '.py', '.js', '.rb', '.java', '.go', '.cs', '.config', '.yml', '.yaml'}

        # Skip files with non-matching extensions
        if not any(file_path.endswith(ext) for ext in valid_extensions):
            return findings

        try:
            for vuln in self.vuln_patterns:
                # Check if the file extension matches the vulnerability's target
                if not any(file_path.endswith(ext) for ext in vuln.get('file_extensions', [])):
                    continue

                # Analyze HTML forms for weak password policies
                if vuln.get('context') and 'html_form' in vuln['context'] and file_path.endswith(('.html', '.blade.php', '.erb', '.jsp', '.cshtml')):
                    findings.extend(self.analyze_html(content, file_path, vuln))

                # Note: HTTP header analysis removed since we only have file content, not live URLs
                # This functionality would need to be implemented separately if needed

                # Analyze server-side code or config files
                if vuln.get('context') and any(ctx in vuln['context'] for ctx in ['server_side', 'config_file']):
                    findings.extend(self.analyze_code(content, file_path, vuln))

        except Exception as e:
            print(f"Error analyzing {file_path}: {e}")

        return findings
