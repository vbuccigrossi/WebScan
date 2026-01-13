import re
import json
import os
from bs4 import BeautifulSoup
from analysis import AnalysisPlugin

class MissingCSRFPlugin(AnalysisPlugin):
    """Plugin to detect forms and requests lacking CSRF protection."""
    
    def __init__(self):
        self.patterns = []
        self.exclusions = {}
        self.load_patterns()

    def load_patterns(self):
        """Load CSRF token patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'csrf_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: CSRF patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.patterns = data.get('frameworks', [])
                self.exclusions = data.get('exclusions', {})
        except Exception as e:
            print(f"Error loading CSRF patterns: {e}")

    def has_csrf_protection(self, content, html_content):
        """Check if the file contains CSRF tokens or headers."""
        for framework in self.patterns:
            for pattern in framework['token_patterns']:
                if re.search(pattern, content, re.IGNORECASE):
                    return True
        return False

    def is_excluded_form(self, form, action):
        """Check if the form should be excluded from CSRF checks."""
        # Check method
        method = form.get('method', 'get').lower()
        if method in [m.lower() for m in self.exclusions.get('form_methods', [])]:
            return True

        # Check action
        if action:
            for excl_action in self.exclusions.get('form_actions', []):
                if re.search(excl_action, action, re.IGNORECASE):
                    return True
        
        return False

    def analyze(self, file_path, content):
        """Analyze a file for forms or requests lacking CSRF protection."""
        findings = []
        if not file_path.endswith(('.html', '.js')) or not self.patterns:
            return findings

        try:
            # Parse HTML for forms
            soup = BeautifulSoup(content, 'html.parser')
            forms = soup.find_all('form')

            for form in forms:
                # Get form method and action
                method = form.get('method', 'get').lower()
                action = form.get('action', '')

                # Skip excluded forms
                if self.is_excluded_form(form, action):
                    continue

                # Check for CSRF tokens in the form
                has_token = False
                inputs = form.find_all('input', {'type': 'hidden'})
                for input_tag in inputs:
                    name = input_tag.get('name', '').lower()
                    if any(re.search(pattern, f"name='{name}'", re.IGNORECASE) for framework in self.patterns for pattern in framework['token_patterns']):
                        has_token = True
                        break

                # Check for CSRF tokens elsewhere in the file
                if not has_token and self.has_csrf_protection(content, content):
                    has_token = True

                # Report missing CSRF protection for POST forms
                if not has_token and method == 'post':
                    confidence = 0.8
                    details = 'POST form lacks CSRF protection'
                    if 'delete' in action.lower() or 'update' in action.lower() or 'admin' in action.lower():
                        confidence = 0.9
                        details += ' (sensitive action detected)'

                    findings.append({
                        'type': 'Missing CSRF Protection',
                        'details': details,
                        'file': file_path,
                        'line': content[:form.sourceline].count('\n') + 1 if hasattr(form, 'sourceline') else -1,
                        'severity': 'Medium' if confidence < 0.9 else 'High',
                        'confidence': confidence
                    })

            # Check JavaScript for AJAX requests without CSRF headers
            if file_path.endswith('.js'):
                ajax_patterns = [
                    r'\$\.ajax\s*\(',
                    r'fetch\s*\(',
                    r'XMLHttpRequest'
                ]
                for pattern in ajax_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        # Look for CSRF headers or tokens
                        has_csrf_header = any(
                            re.search(rf'(?i)(X-CSRF-Token|X-XSRF-Token|CSRF-Token)\s*:\s*[\'"].+[\'"]', content)
                            for framework in self.patterns
                        )
                        if not has_csrf_header and not self.has_csrf_protection(content, content):
                            findings.append({
                                'type': 'Missing CSRF Protection',
                                'details': 'AJAX request may lack CSRF token header',
                                'file': file_path,
                                'line': -1,
                                'severity': 'Medium',
                                'confidence': 0.7
                            })

        except Exception as e:
            print(f"Error parsing {file_path} with BeautifulSoup: {e}")

        return findings
