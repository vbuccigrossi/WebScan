import re
import json
import os
import math
from analysis import AnalysisPlugin

class HardcodedCredentialsPlugin(AnalysisPlugin):
    """Plugin to detect hardcoded credentials and sensitive secrets."""
    
    def __init__(self):
        self.patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load secret detection patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'secrets_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: Secrets patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.patterns = data.get('secrets', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading secrets patterns: {e}")

    def calculate_entropy(self, string):
        """Calculate Shannon entropy of a string to detect high-entropy secrets."""
        if not string:
            return 0.0
        length = len(string)
        counts = {}
        for char in string:
            counts[char] = counts.get(char, 0) + 1
        entropy = 0
        for count in counts.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        return entropy

    def is_excluded(self, match):
        """Check if a match should be excluded (e.g., example keys, empty strings)."""
        for exclusion in self.exclusions:
            if exclusion.search(match):
                return True
        return False

    def is_in_comment(self, content, match_start):
        """Check if the match is inside a comment."""
        # Check for HTML comments (<!-- -->)
        html_comment = re.compile(r'<!--[\s\S]*?-->')
        for comment in html_comment.finditer(content):
            if comment.start() <= match_start <= comment.end():
                return True
        
        # Check for JavaScript/CSS comments (// or /* */)
        js_comment = re.compile(r'(//[^\n]*$|/\*[\s\S]*?\*/)', re.MULTILINE)
        for comment in js_comment.finditer(content):
            if comment.start() <= match_start <= comment.end():
                return True
        
        return False

    def analyze(self, file_path, content):
        """Analyze a file for hardcoded credentials and secrets."""
        findings = []
        if not self.patterns:
            return findings

        for pattern_info in self.patterns:
            pattern = re.compile(pattern_info['pattern'], re.IGNORECASE)
            severity = pattern_info.get('severity', 'Medium')
            confidence = pattern_info.get('confidence', 0.5)
            secret_name = pattern_info.get('name', 'Unknown Secret')
            entropy_threshold = pattern_info.get('entropy_threshold', None)

            matches = pattern.finditer(content)
            for match in matches:
                matched_string = match.group(0)
                secret_value = match.group(2) if match.lastindex >= 2 else matched_string

                # Skip excluded matches
                if self.is_excluded(matched_string):
                    continue

                # Skip matches in comments
                if self.is_in_comment(content, match.start()):
                    continue

                # Entropy check for high-entropy strings
                if entropy_threshold:
                    entropy = self.calculate_entropy(secret_value)
                    if entropy < entropy_threshold:
                        continue

                # Adjust confidence based on context
                adjusted_confidence = confidence
                if 'assignment' in pattern_info.get('context', []) and '=' in matched_string:
                    adjusted_confidence += 0.1
                if 'json' in pattern_info.get('context', []) and ('{' in content[max(0, match.start()-50):match.start()] or '}' in content[match.end():match.end()+50]):
                    adjusted_confidence += 0.1

                # Cap confidence at 1.0
                adjusted_confidence = min(adjusted_confidence, 1.0)

                findings.append({
                    'type': 'Hardcoded Secret',
                    'details': f"Found {secret_name}: {matched_string[:50]}... (Confidence: {adjusted_confidence:.2f})",
                    'file': file_path,
                    'line': content[:match.start()].count('\n') + 1,
                    'severity': severity,
                    'confidence': adjusted_confidence
                })

        return findings
