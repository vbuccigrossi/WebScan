#!/usr/bin/env python3
"""
Taint Analysis Engine for Phase 2

Tracks untrusted data flow from sources (user input) to sinks (dangerous operations)
to detect vulnerabilities that static pattern matching might miss.
"""

from .parser import CodeParser


class TaintAnalyzer:
    """
    Advanced taint analysis engine

    Tracks data flow from sources (user input) to sinks (dangerous operations)
    to identify security vulnerabilities.
    """

    def __init__(self):
        """Initialize taint analyzer with sources and sinks"""
        # Sources: Where untrusted data comes from
        self.sources = {
            'python': [
                'request.GET',
                'request.POST',
                'request.args',
                'request.form',
                'request.data',
                'request.json',
                'input(',
                'sys.argv',
                'os.environ',
            ],
            'javascript': [
                'req.query',
                'req.body',
                'req.params',
                'req.headers',
                'window.location',
                'document.cookie',
                'localStorage',
                'sessionStorage',
            ],
            'php': [
                '$_GET',
                '$_POST',
                '$_REQUEST',
                '$_COOKIE',
                '$_SERVER',
                '$_FILES',
            ]
        }

        # Sinks: Dangerous operations that shouldn't receive untrusted data
        self.sinks = {
            'python': [
                'execute(',
                'system(',
                'eval(',
                'exec(',
                'compile(',
                '__import__(',
                'open(',
                'os.system(',
                'subprocess.call(',
                'subprocess.run(',
                'subprocess.Popen(',
            ],
            'javascript': [
                'eval(',
                'Function(',
                'setTimeout(',
                'setInterval(',
                'document.write(',
                'innerHTML',
                'outerHTML',
                'insertAdjacentHTML(',
            ],
            'php': [
                'eval(',
                'system(',
                'exec(',
                'passthru(',
                'shell_exec(',
                'mysqli_query(',
                'mysql_query(',
                'pg_query(',
            ]
        }

        # Sanitizers: Functions that clean untrusted data
        self.sanitizers = {
            'python': [
                'escape(',
                'quote(',
                'sanitize(',
                'clean(',
                'html.escape(',
                'bleach.clean(',
            ],
            'javascript': [
                'escape(',
                'encodeURIComponent(',
                'encodeURI(',
                'DOMPurify.sanitize(',
            ],
            'php': [
                'htmlspecialchars(',
                'htmlentities(',
                'mysqli_real_escape_string(',
                'addslashes(',
                'filter_var(',
            ]
        }

        # Tainted variables tracker
        self.tainted_vars = {}  # {var_name: {'source': source, 'line': line}}
        self.sanitized_vars = set()

    def analyze(self, code, language='python'):
        """
        Analyze code for taint flows

        Args:
            code: Source code string
            language: Programming language

        Returns:
            List of taint flow vulnerabilities found
        """
        parser = CodeParser()

        try:
            tree = parser.parse(code, language)
        except ValueError as e:
            print(f"Warning: {e}")
            return []

        # Reset state
        self.tainted_vars = {}
        self.sanitized_vars = set()

        vulnerabilities = []
        source_list = self.sources.get(language, [])
        sink_list = self.sinks.get(language, [])
        sanitizer_list = self.sanitizers.get(language, [])

        # Walk AST and track taint
        def visit_node(node):
            # Check for assignments from sources
            if node.type == 'assignment':
                self._analyze_assignment(node, code, source_list, sanitizer_list, vulnerabilities)

            # Check for function calls to sinks
            elif node.type == 'call':
                self._analyze_call(node, code, sink_list, vulnerabilities)

        parser.walk_ast(tree, visit_node)

        return vulnerabilities

    def _analyze_assignment(self, node, source_code, source_list, sanitizer_list, vulnerabilities):
        """Analyze an assignment node for taint sources"""
        if len(node.children) < 3:
            return

        # Get left side (variable being assigned)
        target_node = node.children[0]
        target = self._get_node_text(target_node, source_code)

        # Get right side (value)
        value_node = node.children[2]
        value_text = self._get_node_text(value_node, source_code)

        # Check if right side is a source
        is_source = False
        source_type = None
        for source in source_list:
            if source in value_text:
                is_source = True
                source_type = source
                break

        if is_source:
            # Mark variable as tainted
            self.tainted_vars[target] = {
                'source': source_type,
                'line': node.start_point[0] + 1,
                'node': node
            }

        # Check if right side contains a sanitizer
        is_sanitized = False
        for sanitizer in sanitizer_list:
            if sanitizer in value_text:
                is_sanitized = True
                break

        if is_sanitized:
            # Mark variable as sanitized
            self.sanitized_vars.add(target)
            # Also remove from tainted if it was there
            if target in self.tainted_vars:
                del self.tainted_vars[target]

        # Propagate taint: if value uses a tainted variable, target is also tainted
        for tainted_var in list(self.tainted_vars.keys()):
            if tainted_var in value_text and target not in self.tainted_vars:
                # Check if sanitized in this assignment
                if not is_sanitized:
                    self.tainted_vars[target] = {
                        'source': self.tainted_vars[tainted_var]['source'],
                        'line': node.start_point[0] + 1,
                        'node': node,
                        'propagated_from': tainted_var
                    }

    def _analyze_call(self, node, source_code, sink_list, vulnerabilities):
        """Analyze a function call for taint sinks"""
        if not node.children:
            return

        # Get function name (handle both direct calls and method calls)
        func_node = node.children[0]
        func_name = self._get_node_text(func_node, source_code)

        # For attribute access (e.g., cursor.execute), extract the method name
        if func_node.type == 'attribute':
            # Get the last identifier (method name)
            for child in func_node.children:
                if child.type == 'identifier' and child != func_node.children[0]:
                    method_name = child.text.decode('utf8')
                    # Reconstruct as "method(" for matching against sinks
                    func_name = f"{method_name}("

        # Check if it's a sink
        is_sink = False
        sink_type = None
        for sink in sink_list:
            if sink in func_name:
                is_sink = True
                sink_type = sink
                break

        if not is_sink:
            return

        # Check arguments for tainted variables
        args_text = self._get_node_text(node, source_code)

        for tainted_var, taint_info in self.tainted_vars.items():
            # Check if tainted variable is in arguments
            if tainted_var in args_text and tainted_var not in self.sanitized_vars:
                vulnerabilities.append({
                    'type': 'Taint Flow Vulnerability',
                    'source_var': tainted_var,
                    'source': taint_info['source'],
                    'source_line': taint_info['line'],
                    'sink': self._get_node_text(func_node, source_code),
                    'sink_line': node.start_point[0] + 1,
                    'severity': self._determine_severity(taint_info['source'], sink_type),
                    'confidence': 0.85,
                    'details': f"Untrusted data from {taint_info['source']} flows to {self._get_node_text(func_node, source_code)}",
                    'recommendation': self._get_recommendation(taint_info['source'], sink_type)
                })

    def _get_node_text(self, node, source_code):
        """Get source code text for a node"""
        start = node.start_byte
        end = node.end_byte
        return source_code[start:end]

    def _determine_severity(self, source, sink):
        """Determine severity based on source and sink types"""
        critical_sinks = ['eval(', 'exec(', 'system(', 'shell_exec(', 'execute(']

        for critical in critical_sinks:
            if critical in sink:
                return 'Critical'

        return 'High'

    def _get_recommendation(self, source, sink):
        """Get fix recommendation for taint flow"""
        if 'eval' in sink or 'exec' in sink:
            return "Avoid using eval/exec with user input. Use safer alternatives like ast.literal_eval() or built-in functions."
        elif 'system' in sink or 'exec(' in sink:
            return "Use parameterized commands with subprocess.run() and avoid shell=True. Validate and sanitize all input."
        elif 'query' in sink:
            return "Use parameterized queries (prepared statements) instead of string concatenation."
        elif 'HTML' in sink or 'write' in sink:
            return "Use proper output encoding (HTML escaping) before displaying user input."
        else:
            return "Validate and sanitize all user input before using it in sensitive operations."

    def generate_taint_graph(self):
        """
        Generate a visual representation of taint flows

        Returns:
            Dictionary describing taint graph
        """
        graph = {
            'nodes': [],
            'edges': []
        }

        # Add source nodes
        for var_name, taint_info in self.tainted_vars.items():
            graph['nodes'].append({
                'id': var_name,
                'type': 'tainted_variable',
                'source': taint_info['source'],
                'line': taint_info['line']
            })

            # Add edge from source to variable
            graph['edges'].append({
                'from': taint_info['source'],
                'to': var_name,
                'type': 'taint_flow'
            })

        return graph


class SimpleTaintAnalyzer:
    """
    Simplified taint analyzer for quick analysis

    This is a lighter version that's faster but less accurate.
    Use TaintAnalyzer for comprehensive analysis.
    """

    def __init__(self):
        """Initialize simple taint analyzer"""
        # Basic sources
        self.sources = [
            'request.GET',
            'request.POST',
            '$_GET',
            '$_POST',
            'input(',
            'req.query',
            'req.body',
        ]

        # Basic sinks
        self.sinks = [
            'execute(',
            'system(',
            'eval(',
            'exec(',
            'query(',
        ]

        self.tainted_vars = set()

    def analyze(self, code, language='python'):
        """
        Analyze code for basic taint flows

        Args:
            code: Source code string
            language: Programming language

        Returns:
            List of potential vulnerabilities
        """
        parser = CodeParser()

        try:
            tree = parser.parse(code, language)
        except ValueError:
            # Fallback to regex-based analysis
            return self._fallback_analysis(code)

        vulnerabilities = []
        self.tainted_vars = set()

        def visit_node(node):
            # Check assignments
            if node.type == 'assignment' and len(node.children) >= 3:
                target = parser.get_node_text(node.children[0], code)
                value = parser.get_node_text(node.children[2], code)

                # Check if value contains a source
                for source in self.sources:
                    if source in value:
                        self.tainted_vars.add(target)

            # Check function calls
            elif node.type == 'call' and node.children:
                func_name = parser.get_node_text(node.children[0], code)

                # Check if it's a sink
                for sink in self.sinks:
                    if sink in func_name:
                        # Check if any tainted var is in the call
                        call_text = parser.get_node_text(node, code)
                        for tainted_var in self.tainted_vars:
                            if tainted_var in call_text:
                                vulnerabilities.append({
                                    'type': 'Taint Flow',
                                    'source_var': tainted_var,
                                    'sink': func_name,
                                    'line': node.start_point[0] + 1,
                                    'severity': 'Critical'
                                })

        parser.walk_ast(tree, visit_node)
        return vulnerabilities

    def _fallback_analysis(self, code):
        """Fallback to simple regex-based analysis"""
        import re

        vulnerabilities = []
        lines = code.split('\n')

        # Track tainted variables
        tainted = set()

        for i, line in enumerate(lines, 1):
            # Check for sources
            for source in self.sources:
                if source in line:
                    # Extract variable name (simple regex)
                    match = re.search(r'(\w+)\s*=.*' + re.escape(source), line)
                    if match:
                        tainted.add(match.group(1))

            # Check for sinks
            for sink in self.sinks:
                if sink in line:
                    # Check if any tainted variable is used
                    for var in tainted:
                        if var in line:
                            vulnerabilities.append({
                                'type': 'Taint Flow',
                                'source_var': var,
                                'sink': sink,
                                'line': i,
                                'severity': 'Critical'
                            })

        return vulnerabilities
