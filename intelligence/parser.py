#!/usr/bin/env python3
"""
Multi-language code parser using tree-sitter

This module provides AST parsing capabilities for multiple programming languages
to enable advanced static analysis in Phase 2.
"""

from tree_sitter import Language, Parser
import tree_sitter_python as tspython
import tree_sitter_javascript as tsjavascript


class CodeParser:
    """Multi-language code parser using tree-sitter"""

    def __init__(self):
        """Initialize parsers for supported languages"""
        # Initialize parsers for each language
        self.parsers = {}

        # Set up languages
        try:
            # Python parser
            py_lang = Language(tspython.language())
            self.parsers['python'] = Parser(py_lang)

            # JavaScript parser
            js_lang = Language(tsjavascript.language())
            self.parsers['javascript'] = Parser(js_lang)

        except Exception as e:
            print(f"Warning: Failed to initialize some language parsers: {e}")

        # Track supported languages
        self.supported_languages = list(self.parsers.keys())

    def parse(self, code, language='python'):
        """
        Parse code into AST

        Args:
            code: Source code string
            language: Programming language (python, javascript)

        Returns:
            Root node of the AST

        Raises:
            ValueError: If language is not supported
        """
        parser = self.parsers.get(language)
        if not parser:
            raise ValueError(f"Unsupported language: {language}. Supported: {self.supported_languages}")

        # Convert string to bytes for tree-sitter
        tree = parser.parse(bytes(code, 'utf8'))
        return tree.root_node

    def walk_ast(self, node, callback):
        """
        Walk AST and call callback for each node

        Args:
            node: Starting AST node
            callback: Function to call for each node (takes node as argument)
        """
        callback(node)

        # Recursively walk children
        for child in node.children:
            self.walk_ast(child, callback)

    def find_nodes_by_type(self, root_node, node_type):
        """
        Find all nodes of a specific type in the AST

        Args:
            root_node: Root AST node to search from
            node_type: Type of node to find (e.g., 'assignment', 'call')

        Returns:
            List of matching nodes
        """
        matching_nodes = []

        def collect_matching(node):
            if node.type == node_type:
                matching_nodes.append(node)

        self.walk_ast(root_node, collect_matching)
        return matching_nodes

    def get_node_text(self, node, source_code):
        """
        Get source code text for a node

        Args:
            node: AST node
            source_code: Original source code string

        Returns:
            Text content of the node
        """
        start = node.start_byte
        end = node.end_byte
        return source_code[start:end]

    def get_identifier_name(self, node):
        """
        Extract identifier name from node

        Args:
            node: AST node

        Returns:
            Identifier name string, or None if not an identifier
        """
        if node.type == 'identifier':
            return node.text.decode('utf8')
        return None

    def find_function_calls(self, root_node, source_code):
        """
        Find all function calls in the AST

        Args:
            root_node: Root AST node
            source_code: Original source code

        Returns:
            List of dicts with call information: {name, args, line, node}
        """
        calls = []

        def collect_calls(node):
            if node.type == 'call':
                func_name = self.get_node_text(node.children[0], source_code)
                calls.append({
                    'name': func_name,
                    'line': node.start_point[0] + 1,
                    'column': node.start_point[1],
                    'node': node
                })

        self.walk_ast(root_node, collect_calls)
        return calls

    def find_assignments(self, root_node, source_code):
        """
        Find all variable assignments in the AST

        Args:
            root_node: Root AST node
            source_code: Original source code

        Returns:
            List of dicts with assignment information: {target, value, line, node}
        """
        assignments = []

        def collect_assignments(node):
            if node.type == 'assignment':
                # Get variable being assigned
                target = self.get_node_text(node.children[0], source_code)

                # Get value being assigned
                value = self.get_node_text(node.children[2], source_code) if len(node.children) > 2 else ''

                assignments.append({
                    'target': target,
                    'value': value,
                    'line': node.start_point[0] + 1,
                    'column': node.start_point[1],
                    'node': node
                })

        self.walk_ast(root_node, collect_assignments)
        return assignments

    def get_function_definitions(self, root_node, source_code):
        """
        Find all function definitions in the AST

        Args:
            root_node: Root AST node
            source_code: Original source code

        Returns:
            List of dicts with function information: {name, params, line, node}
        """
        functions = []

        def collect_functions(node):
            if node.type in ('function_definition', 'function_declaration'):
                # Try to get function name
                func_name = ''
                for child in node.children:
                    if child.type == 'identifier':
                        func_name = child.text.decode('utf8')
                        break

                functions.append({
                    'name': func_name,
                    'line': node.start_point[0] + 1,
                    'column': node.start_point[1],
                    'node': node
                })

        self.walk_ast(root_node, collect_functions)
        return functions

    def detect_language(self, file_path):
        """
        Detect programming language from file extension

        Args:
            file_path: Path to source file

        Returns:
            Language string (python, javascript) or None if unknown
        """
        if file_path.endswith('.py'):
            return 'python'
        elif file_path.endswith('.js'):
            return 'javascript'
        elif file_path.endswith('.jsx'):
            return 'javascript'
        elif file_path.endswith('.ts'):
            return 'javascript'  # TypeScript uses similar syntax
        elif file_path.endswith('.tsx'):
            return 'javascript'
        elif file_path.endswith('.php'):
            return None  # PHP support coming later
        else:
            return None


# Convenience function for quick parsing
def quick_parse(code, language='python'):
    """
    Quick parse code into AST

    Args:
        code: Source code string
        language: Programming language

    Returns:
        Root AST node
    """
    parser = CodeParser()
    return parser.parse(code, language)
