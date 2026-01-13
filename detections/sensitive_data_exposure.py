import re
import json
import os
from bs4 import BeautifulSoup, Comment
from analysis import AnalysisPlugin

class SensitiveDataExposurePlugin(AnalysisPlugin):
    """Plugin to detect sensitive data exposure (emails, phone numbers, PII) in HTML, JS, and PHP."""
    
    def __init__(self):
        self.vuln_patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load sensitive data exposure patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'sensitive_data_exposure_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: Sensitive data exposure patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.vuln_patterns = data.get('vulnerabilities', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading sensitive data exposure patterns: {e}")

    def is_excluded(self, match):
        """Check if a match should be excluded (e.g., comments, test data)."""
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

    def analyze_html(self, content, file_path, vuln):
        """Analyze HTML content for sensitive data exposure."""
        findings = []
        try:
            soup = BeautifulSoup(content, 'html.parser')
            
            # Analyze text content and attributes
            for element in soup.find_all(True):
                # Skip comments
                if isinstance(element, Comment):
                    continue
                
                # Check element text
                if element.string:
                    for pattern in vuln['patterns']:
                        matches = re.finditer(pattern, element.string, re.IGNORECASE)
                        for match in matches:
                            matched_string = match.group(0)
                            match_start = content.find(matched_string, max(0, element.sourcepos if hasattr(element, 'sourcepos') else 0))
                            
                            if not self.is_excluded(matched_string) and not self.is_in_comment(content, match_start):
                                findings.append({
                                    'type': vuln['name'],
                                    'details': f"{vuln['description']}: {matched_string}",
                                    'file': file_path,
                                    'line': content[:match_start].count('\n') + 1,
                                    'severity': vuln['severity'],
                                    'confidence': vuln['confidence']
                                })

                # Check attributes
                for attr, value in element.attrs.items():
                    if isinstance(value, str):
                        for pattern in vuln['patterns']:
                            matches = re.finditer(pattern, value, re.IGNORECASE)
                            for match in matches:
                                matched_string = match.group(0)
                                match_start = content.find(matched_string, max(0, element.sourcepos if hasattr(element, 'sourcepos') else 0))
                                
                                if not self.is_excluded(matched_string) and not self.is_in_comment(content, match_start):
                                    findings.append({
                                        'type': vuln['name'],
                                        'details': f"{vuln['description']}: {matched_string} in attribute '{attr}'",
                                        'file': file_path,
                                        'line': content[:match_start].count('\n') + 1,
                                        'severity': vuln['severity'],
                                        'confidence': vuln['confidence']
                                    })

        except Exception as e:
            print(f"Error parsing HTML in {file_path}: {e}")

        return findings

    def analyze_code(self, content, file_path, vuln):
        """Analyze JS/PHP code for sensitive data exposure."""
        findings = []
        try:
            for pattern in vuln['patterns']:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    matched_string = match.group(0)
                    match_start = match.start()

                    # Skip excluded matches or comments
                    if self.is_excluded(matched_string) or self.is_in_comment(content, match_start):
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
        """Analyze a file for sensitive data exposure."""
        findings = []
        valid_extensions = {'.html', '.js', '.php', '.blade.php', '.erb', '.jsp', '.cshtml'}
        if not any(file_path.endswith(ext) for ext in valid_extensions) or not self.vuln_patterns:
            return findings

        try:
            for vuln in self.vuln_patterns:
                # Check if the file extension matches the vulnerability's target
                if not any(file_path.endswith(ext) for ext in vuln.get('file_extensions', [])):
                    continue

                # Analyze HTML content
                if file_path.endswith(('.html', '.blade.php', '.erb', '.jsp', '.cshtml')):
                    findings.extend(self.analyze_html(content, file_path, vuln))
                
                # Analyze JS/PHP code
                if file_path.endswith(('.js', '.php', '.blade.php')):
                    findings.extend(self.analyze_code(content, file_path, vuln))

        except Exception as e:
            print(f"Error analyzing {file_path}: {e}")

        return findings
