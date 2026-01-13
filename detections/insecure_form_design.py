import re
import json
import os
from bs4 import BeautifulSoup, Comment
from analysis import AnalysisPlugin

class InsecureFormDesignPlugin(AnalysisPlugin):
    """Plugin to detect insecure form designs vulnerable to credential theft and CSRF."""
    
    def __init__(self):
        self.vuln_patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load insecure form design patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'insecure_form_design_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: Insecure form design patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.vuln_patterns = data.get('vulnerabilities', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading insecure form design patterns: {e}")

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

    def analyze_html_form(self, content, file_path, vuln):
        """Analyze HTML content for insecure form designs."""
        findings = []
        try:
            soup = BeautifulSoup(content, 'html.parser')
            forms = soup.find_all('form')
            
            for form in forms:
                form_str = str(form)
                form_start = content.find(form_str)
                line_number = content[:form_start].count('\n') + 1

                # Skip if form is in a comment
                if any(isinstance(child, Comment) for child in form.children):
                    continue

                method = form.get('method', '').lower()
                action = form.get('action', '')
                
                # Check for patterns
                for pattern in vuln['patterns']:
                    if re.search(pattern, form_str, re.IGNORECASE):
                        # For CSRF detection, verify lack of tokens
                        if vuln['name'] == "Insecure Form: Missing CSRF Token":
                            has_csrf = False
                            for sanitizer in vuln.get('sanitizers', []):
                                if re.search(sanitizer, form_str, re.IGNORECASE):
                                    has_csrf = True
                                    break
                            if has_csrf:
                                continue

                        if not self.is_excluded(form_str) and not self.is_in_comment(content, form_start):
                            findings.append({
                                'type': vuln['name'],
                                'details': f"{vuln['description']}: Form with method='{method}', action='{action}'",
                                'file': file_path,
                                'line': line_number,
                                'severity': vuln['severity'],
                                'confidence': vuln['confidence']
                            })

        except Exception as e:
            print(f"Error parsing HTML in {file_path}: {e}")

        return findings

    def analyze_server_side(self, content, file_path, vuln):
        """Analyze server-side code for insecure form generation."""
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

                    # For CSRF detection, verify lack of tokens
                    has_csrf = False
                    if vuln['name'] == "Insecure Form Generation: Missing CSRF Token":
                        for sanitizer in vuln.get('sanitizers', []):
                            if re.search(sanitizer, content[:match_start], re.IGNORECASE):
                                has_csrf = True
                                break
                        if has_csrf:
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
            print(f"Error analyzing server-side code in {file_path}: {e}")

        return findings

    def analyze(self, file_path, content):
        """Analyze a file for insecure form designs."""
        findings = []
        valid_extensions = {'.html', '.php', '.blade.php', '.erb', '.jsp', '.cshtml', '.py', '.rb', '.java', '.go', '.cs'}
        if not any(file_path.endswith(ext) for ext in valid_extensions) or not self.vuln_patterns:
            return findings

        try:
            for vuln in self.vuln_patterns:
                # Check if the file extension matches the vulnerability's target
                if not any(file_path.endswith(ext) for ext in vuln.get('file_extensions', [])):
                    continue

                # Analyze HTML forms
                if vuln['context'] == ["html_form"] and file_path.endswith(('.html', '.php', '.blade.php', '.erb', '.jsp', '.cshtml')):
                    findings.extend(self.analyze_html_form(content, file_path, vuln))
                
                # Analyze server-side code
                if vuln['context'] == ["call_expression"] and file_path.endswith(('.py', '.rb', '.java', '.php', '.go', '.cs')):
                    findings.extend(self.analyze_server_side(content, file_path, vuln))

        except Exception as e:
            print(f"Error analyzing {file_path}: {e}")

        return findings
