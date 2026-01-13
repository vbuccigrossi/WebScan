import re
import json
import os
import requests
from analysis import AnalysisPlugin

class OutdatedLibraryPlugin(AnalysisPlugin):
    """Plugin to detect outdated JavaScript libraries using Retire.js database."""
    
    def __init__(self):
        self.database = None
        self.load_database()

    def load_database(self):
        """Load or fetch the Retire.js vulnerability database."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        db_path = os.path.join(data_dir, 'jsrepository.json')

        # Create data directory if it doesn't exist
        if not os.path.exists(data_dir):
            os.makedirs(data_dir)

        # Fetch database from GitHub if not present locally
        if not os.path.exists(db_path):
            print("Fetching Retire.js database...")
            try:
                url = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository.json"
                response = requests.get(url, timeout=10)
                response.raise_for_status()
                with open(db_path, 'w', encoding='utf-8') as f:
                    f.write(response.text)
                print("Retire.js database downloaded.")
            except Exception as e:
                print(f"Error fetching Retire.js database: {e}")
                return

        # Load the database
        try:
            with open(db_path, 'r', encoding='utf-8') as f:
                self.database = json.load(f)
        except Exception as e:
            print(f"Error loading Retire.js database: {e}")

    def analyze(self, file_path, content):
        """Analyze a file for outdated or vulnerable JavaScript libraries."""
        findings = []
        if not file_path.endswith(('.html', '.js')) or not self.database:
            return findings

        # Iterate through libraries in the Retire.js database
        for lib_name, lib_data in self.database.items():
            # Skip non-JavaScript libraries (e.g., Node.js packages)
            if 'extractors' not in lib_data:
                continue

            # Check for library presence using regex patterns
            extractors = lib_data.get('extractors', {})
            version_patterns = extractors.get('version', []) + extractors.get('filename', [])

            for pattern in version_patterns:
                # Replace Retire.js regex syntax (e.g., %%version%%) with capture groups
                pattern = re.escape(pattern).replace(r'\%%version%%', r'([\d\.]+)')
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    version = match.group(1) if match.lastindex else None
                    if not version:
                        continue

                    # Check if the version is vulnerable
                    vulnerabilities = lib_data.get('vulnerabilities', [])
                    for vuln in vulnerabilities:
                        vulnerable_versions = vuln.get('atOrBelow', '') or vuln.get('below', '')
                        if vulnerable_versions and self.is_version_vulnerable(version, vulnerable_versions):
                            cve = vuln.get('identifiers', {}).get('CVE', 'Unknown')
                            severity = vuln.get('severity', 'Unknown')
                            details = vuln.get('info', ['No details available'])[0]
                            findings.append({
                                'type': 'Vulnerable JavaScript Library',
                                'details': f"Found {lib_name} {version}: {details} (CVE: {cve})",
                                'file': file_path,
                                'line': content[:match.start()].count('\n') + 1,
                                'severity': severity.capitalize() if severity != 'Unknown' else 'High'
                            })

        return findings

    def is_version_vulnerable(self, detected_version, vulnerable_version):
        """Check if the detected version is vulnerable based on Retire.js version ranges."""
        try:
            detected_parts = [int(x) for x in detected_version.split('.')]
            vulnerable_parts = [int(x) for x in vulnerable_version.split('.')]
            
            # Compare version parts
            for d, v in zip(detected_parts, vulnerable_parts):
                if d < v:
                    return True
                elif d > v:
                    return False
            return True  # Equal versions are vulnerable if atOrBelow
        except (ValueError, AttributeError):
            # Fallback to string comparison if version format is non-standard
            return detected_version <= vulnerable_version
