import re
import json
import os
from analysis import AnalysisPlugin

class PathTraversalLFIPlugin(AnalysisPlugin):
    """Plugin to detect Path Traversal and Local File Inclusion vulnerabilities in multiple languages."""
    
    def __init__(self):
        self.vuln_patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load Path Traversal and LFI patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'path_traversal_lfi_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: Path Traversal and LFI patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.vuln_patterns = data.get('vulnerabilities', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading Path Traversal and LFI patterns: {e}")

    def is_excluded(self, match):
        """Check if a match should be excluded (e.g., comments, test files)."""
        for exclusion in self.exclusions:
            if exclusion.search(match):
                return True
        return False

    def is_in_comment(self, content, match_start):
        """Check if the match is inside a comment."""
        comment_patterns = [
            r'//[^\n]*',
            r'# [^\n]*',
            r'/\*[\s\S]*?\*/',
            r'<!--[\s\S]*?-->'
        ]
        for pattern in comment_patterns:
            for comment in re.finditer(pattern, content):
                if comment.start() <= match_start <= comment.end():
                    return True
        return False

    def is_sanitized(self, content, match_start, sanitizers):
        """Check if the input is sanitized before the match."""
        for sanitizer in sanitizers:
            sanitizer_pattern = rf'{sanitizer}'
            for m in re.finditer(sanitizer_pattern, content):
                if m.end() <= match_start:
                    return True
        return False

    def trace_taint(self, content, match_start, taint_sources):
        """Trace if a variable in the match is tainted by user input."""
        match_context = content[max(0, match_start-100):match_start]
        var_matches = re.findall(r'[a-zA-Z_][a-zA-Z0-9_]*(?=\s*[\+\.\%]\s*|\s*\$\{|\s*\#\{)', match_context)
        
        for var in var_matches:
            for source in taint_sources:
                taint_pattern = rf'{var}\s*=.*{source}'
                for m in re.finditer(taint_pattern, content):
                    if m.start() < match_start:
                        return True
        return False

    def analyze(self, file_path, content):
        """Analyze a file for Path Traversal and LFI vulnerabilities."""
        findings = []
        valid_extensions = {'.py', '.js', '.rb', '.java', '.php', '.go', '.cs', '.blade.php'}
        if not any(file_path.endswith(ext) for ext in valid_extensions) or not self.vuln_patterns:
            return findings

        try:
            for vuln in self.vuln_patterns:
                # Check if the file extension matches the vulnerability's target
                if not any(file_path.endswith(ext) for ext in vuln.get('file_extensions', [])):
                    continue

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

                        # Check for sanitization
                        if self.is_sanitized(content, match_start, sanitizers):
                            continue

                        # Trace taint (only for vulnerabilities with taint sources)
                        tainted = False
                        if taint_sources:
                            tainted = self.trace_taint(content, match_start, taint_sources)
                            adjusted_confidence = confidence + 0.2 if tainted else confidence
                        else:
                            adjusted_confidence = confidence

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
