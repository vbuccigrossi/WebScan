import re
import json
import os
import requests
from analysis import AnalysisPlugin

class IDORPlugin(AnalysisPlugin):
    """Plugin to detect Insecure Direct Object References (IDOR) vulnerabilities."""
    
    def __init__(self):
        self.vuln_patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load IDOR patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'idor_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: IDOR patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.vuln_patterns = data.get('vulnerabilities', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading IDOR patterns: {e}")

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
        """Check if the matched code is sanitized with access controls."""
        for sanitizer in sanitizers:
            if re.search(sanitizer, content[:match_start], re.IGNORECASE):
                return True
        return False

    def analyze_headers(self, url, vuln):
        """Analyze HTTP responses for exposed resource endpoints."""
        findings = []
        try:
            response = requests.get(url, timeout=5, allow_redirects=True)
            # Check response URL and history for exposed IDs
            urls = [response.url] + [r.url for r in response.history]
            for url in urls:
                for pattern in vuln['patterns']:
                    if re.search(pattern, url, re.IGNORECASE):
                        if not any(re.search(sanitizer, url, re.IGNORECASE) for sanitizer in vuln.get('sanitizers', [])):
                            findings.append({
                                'type': vuln['name'],
                                'details': f"{vuln['description']}: Exposed resource in URL: {url}",
                                'file': url,
                                'line': 0,
                                'severity': vuln['severity'],
                                'confidence': vuln['confidence']
                            })

        except Exception as e:
            print(f"Error fetching headers from {url}: {e}")

        return findings

    def analyze_code(self, content, file_path, vuln):
        """Analyze server-side code or config files for IDOR vulnerabilities."""
        findings = []
        try:
            for pattern in vuln['patterns']:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    matched_string = match.group(0)
                    match_start = match.start()

                    # Skip excluded matches, comments, or sanitized code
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
        """Analyze a file for IDOR vulnerabilities."""
        findings = []
        valid_extensions = {'.py', '.js', '.rb', '.java', '.php', '.go', '.cs', '.config', '.yml', '.yaml'}

        # Skip files with non-matching extensions
        if not any(file_path.endswith(ext) for ext in valid_extensions):
            return findings

        try:
            for vuln in self.vuln_patterns:
                # Check if the file extension matches the vulnerability's target
                if not any(file_path.endswith(ext) for ext in vuln.get('file_extensions', [])):
                    continue

                # Note: HTTP header analysis removed since we only have file content, not live URLs
                # This functionality would need to be implemented separately if needed

                # Analyze server-side code or config files
                if any(ctx in vuln.get('context', []) for ctx in ['server_side', 'config_file']):
                    findings.extend(self.analyze_code(content, file_path, vuln))

        except Exception as e:
            print(f"Error analyzing {file_path}: {e}")

        return findings
