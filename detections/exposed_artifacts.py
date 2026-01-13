import re
import json
import os
from analysis import AnalysisPlugin

class ExposedArtifactsPlugin(AnalysisPlugin):
    """Plugin to detect exposed build and environment artifacts in multiple languages."""
    
    def __init__(self):
        self.vuln_patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load exposed artifacts patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'exposed_artifacts_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: Exposed artifacts patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.vuln_patterns = data.get('vulnerabilities', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading exposed artifacts patterns: {e}")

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

    def check_file_existence(self, file_path, vuln):
        """Check if the file matches a vulnerable pattern and is in a web-accessible directory."""
        file_name = os.path.basename(file_path)
        dir_path = os.path.dirname(file_path)
        web_accessible_dirs = ['public', 'static', 'www', 'uploads', 'web', 'app']
        is_web_accessible = any(d in dir_path.lower() for d in web_accessible_dirs)

        for pattern in vuln['patterns']:
            if re.search(pattern, file_name, re.IGNORECASE) and not self.is_excluded(file_name):
                if is_web_accessible or vuln['context'] == ['file_name']:
                    return True
        return False

    def analyze(self, file_path, content):
        """Analyze a file for exposed build and environment artifacts."""
        findings = []
        valid_extensions = {
            '.py', '.js', '.rb', '.java', '.php', '.go', '.cs', '.blade.php',
            '.env', '.properties', '.yml', '.yaml', '.dockerfile', '.xml', '.txt',
            '.mod', '.sum', '.lock', '.json', '.npmrc', '.pypirc', '.pub', '.sql',
            '.dump', '.bak', '.gz', '.bz2', '.xz', '.config', '.htaccess'
        }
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

                # Check for file existence in web-accessible directories
                if self.check_file_existence(file_path, vuln):
                    findings.append({
                        'type': vuln['name'],
                        'details': f"{description}: {os.path.basename(file_path)} found in {os.path.dirname(file_path)}",
                        'file': file_path,
                        'line': 1,
                        'severity': severity,
                        'confidence': confidence
                    })

                # Check for code references to sensitive files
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
                            'details': f"{description}: {matched_string}",
                            'file': file_path,
                            'line': content[:match_start].count('\n') + 1,
                            'severity': severity,
                            'confidence': confidence
                        })

        except Exception as e:
            print(f"Error analyzing {file_path}: {e}")

        return findings
