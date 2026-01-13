import re
import json
import os
import esprima
from analysis import AnalysisPlugin

class InsecureJavaScriptPlugin(AnalysisPlugin):
    """Plugin to detect insecure JavaScript patterns and vulnerabilities."""
    
    def __init__(self):
        self.vuln_patterns = []
        self.exclusions = []
        self.load_patterns()

    def load_patterns(self):
        """Load vulnerability patterns from a JSON file."""
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        patterns_file = os.path.join(data_dir, 'js_vuln_patterns.json')

        if not os.path.exists(patterns_file):
            print(f"Warning: Vulnerability patterns file {patterns_file} not found.")
            return

        try:
            with open(patterns_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.vuln_patterns = data.get('vulnerabilities', [])
                self.exclusions = [re.compile(pattern, re.IGNORECASE) for pattern in data.get('exclusions', [])]
        except Exception as e:
            print(f"Error loading vulnerability patterns: {e}")

    def is_excluded(self, match):
        """Check if a match should be excluded (e.g., comments, framework code)."""
        for exclusion in self.exclusions:
            if exclusion.search(match):
                return True
        return False

    def is_in_comment(self, content, match_start):
        """Check if the match is inside a comment."""
        js_comment = re.compile(r'(//[^\n]*$|/\*[\s\S]*?\*/)', re.MULTILINE)
        html_comment = re.compile(r'<!--[\s\S]*?-->')
        for comment in js_comment.finditer(content):
            if comment.start() <= match_start <= comment.end():
                return True
        for comment in html_comment.finditer(content):
            if comment.start() <= match_start <= comment.end():
                return True
        return False

    def analyze_ast(self, file_path, content):
        """Analyze JavaScript code using AST for taint-based vulnerabilities."""
        findings = []
        try:
            ast = esprima.parseScript(content, loc=True, tolerant=True)
            for vuln in self.vuln_patterns:
                severity = vuln.get('severity', 'Medium')
                confidence = vuln.get('confidence', 0.5)
                description = vuln.get('description', 'Unknown vulnerability')
                taint_sources = vuln.get('taint_sources', [])

                # Walk the AST to find dangerous calls or assignments
                def walk_node(node):
                    if not hasattr(node, 'type'):
                        return

                    # Check for CallExpression (e.g., eval(), setTimeout())
                    if node.type == 'CallExpression' and 'call_expression' in vuln.get('context', []):
                        callee = node.callee
                        if hasattr(callee, 'name') and any(re.search(pattern, callee.name) for pattern in vuln['patterns']):
                            findings.append({
                                'type': vuln['name'],
                                'details': f"{description}: {callee.name} call",
                                'file': file_path,
                                'line': node.loc.start.line,
                                'severity': severity,
                                'confidence': confidence
                            })

                    # Check for AssignmentExpression (e.g., innerHTML = ...)
                    if node.type == 'AssignmentExpression' and 'assignment' in vuln.get('context', []):
                        left = node.left
                        if hasattr(left, 'type') and left.type == 'MemberExpression':
                            prop = f"{left.object.name}.{left.property.name}"
                            if any(re.search(pattern, prop) for pattern in vuln['patterns']):
                                # Check for taint sources
                                right = node.right
                                tainted = False
                                if taint_sources and hasattr(right, 'type'):
                                    if right.type == 'MemberExpression':
                                        source_prop = f"{right.object.name}.{right.property.name}"
                                        if any(re.search(source, source_prop) for source in taint_sources):
                                            tainted = True
                                    elif right.type == 'CallExpression' and any(re.search(source, content[right.start:right.end]) for source in taint_sources):
                                        tainted = True
                                confidence_adj = confidence + 0.2 if tainted else confidence
                                findings.append({
                                    'type': vuln['name'],
                                    'details': f"{description}: {prop} assignment{' (tainted input)' if tainted else ''}",
                                    'file': file_path,
                                    'line': node.loc.start.line,
                                    'severity': severity,
                                    'confidence': min(confidence_adj, 1.0)
                                })

                    # Recursively walk child nodes
                    for key, value in node.__dict__.items():
                        if isinstance(value, list):
                            for item in value:
                                if isinstance(item, esprima.nodes.Node):
                                    walk_node(item)
                        elif isinstance(value, esprima.nodes.Node):
                            walk_node(value)

                walk_node(ast)

        except esprima.Error as e:
            print(f"Error parsing JavaScript in {file_path}: {e}")
        return findings

    def analyze(self, file_path, content):
        """Analyze a file for insecure JavaScript patterns."""
        findings = []
        if not file_path.endswith(('.html', '.js')) or not self.vuln_patterns:
            return findings

        # Regex-based analysis for inline scripts and simple patterns
        for vuln in self.vuln_patterns:
            severity = vuln.get('severity', 'Medium')
            confidence = vuln.get('confidence', 0.5)
            description = vuln.get('description', 'Unknown vulnerability')

            for pattern in vuln['patterns']:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    matched_string = match.group(0)
                    if self.is_excluded(matched_string) or self.is_in_comment(content, match.start()):
                        continue

                    context = vuln.get('context', [])
                    adjusted_confidence = confidence
                    if 'html' in context and file_path.endswith('.html'):
                        adjusted_confidence += 0.1
                    elif 'call_expression' in context and '(' in matched_string:
                        adjusted_confidence += 0.1
                    elif 'assignment' in context and '=' in matched_string:
                        adjusted_confidence += 0.1

                    findings.append({
                        'type': vuln['name'],
                        'details': f"{description}: {matched_string}",
                        'file': file_path,
                        'line': content[:match.start()].count('\n') + 1,
                        'severity': severity,
                        'confidence': min(adjusted_confidence, 1.0)
                    })

        # AST-based analysis for JavaScript files
        if file_path.endswith('.js'):
            findings.extend(self.analyze_ast(file_path, content))

        return findings
