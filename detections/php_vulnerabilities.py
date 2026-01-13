import re
import json
import os
from analysis import AnalysisPlugin

class PHPVulnerabilitiesPlugin(AnalysisPlugin):
    """Plugin to detect PHP vulnerabilities like SQL injection, XSS, and insecure file handling."""
    
    def __init__(self):
        self.vuln_patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load vulnerability patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'php_vuln_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: PHP vulnerability patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.vuln_patterns = data.get('vulnerabilities', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading PHP vulnerability patterns: {e}")

    def is_excluded(self, match):
        """Check if a match should be excluded (e.g., comments, test files)."""
        for exclusion in self.exclusions:
            if exclusion.search(match):
                return True
        return False

    def is_in_comment(self, content, match_start):
        """Check if the match is inside a PHP comment."""
        comment_patterns = [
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
        """Check if the input is sanitized before the match."""
        for sanitizer in sanitizers:
            # Look for sanitizer calls before the match
            sanitizer_pattern = rf'{sanitizer}\s*\(\s*[^)]+\)\s*[;\n]'
            for m in re.finditer(sanitizer_pattern, content):
                if m.end() <= match_start:
                    return True
        return False

    def trace_taint(self, content, variable, match_start):
        """Trace if a variable is tainted by user input."""
        taint_pattern = rf'\${variable}\s*=\s*(\$_(GET|POST|REQUEST|COOKIE|argv|input)\b|[^;]*\$_.*?\b)'
        for m in re.finditer(taint_pattern, content):
            if m.start() < match_start:
                return True
        return False

    def analyze(self, file_path, content):
        """Analyze a PHP file for vulnerabilities."""
        findings = []
        if not file_path.endswith('.php') or not self.vuln_patterns:
            return findings

        try:
            for vuln in self.vuln_patterns:
                severity = vuln.get('severity', 'Medium')
                confidence = vuln.get('confidence', 0.5)
                description = vuln.get('description', 'Unknown vulnerability')
                taint_sources = vuln.get('taint_sources', [])
                sanitizers = vuln.get('sanitizers', [])

                for pattern in vuln['patterns']:
                    matches = re.finditer(pattern, content, re.IGNORECASE)
                    for match in matches:
                        matched_string = match.group(0)
                        match_start = match.start()

                        # Skip excluded matches or comments
                        if self.is_excluded(matched_string) or self.is_in_comment(content, match_start):
                            continue

                        # Extract variable names from the match
                        var_matches = re.findall(r'\$([_a-zA-Z0-9]+)', matched_string)
                        tainted = False
                        if var_matches:
                            for var in var_matches:
                                if self.trace_taint(content, var, match_start):
                                    tainted = True
                                    break

                        # Check for sanitization
                        if tainted and self.is_sanitized(content, match_start, sanitizers):
                            continue

                        # Adjust confidence based on taint
                        adjusted_confidence = confidence + 0.2 if tainted else confidence

                        findings.append({
                            'type': vuln['name'],
                            'details': f"{description}: {matched_string}{' (tainted input)' if tainted else ''}",
                            'file': file_path,
                            'line': content[:match_start].count('\n') + 1,
                            'severity': severity,
                            'confidence': min(adjusted_confidence, 1.0)
                        })

        except Exception as e:
            print(f"Error analyzing {file_path}: {e}")

        return findings
