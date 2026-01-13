#!/usr/bin/env python3
"""
Data Flow Analysis for Phase 2

Builds control flow graphs (CFG) and data flow graphs (DFG) to understand
how data moves through code and enable advanced vulnerability detection.
"""

import networkx as nx
from .parser import CodeParser


class DataFlowAnalyzer:
    """
    Advanced data flow analyzer

    Builds control flow and data flow graphs to track:
    - Variable definitions and uses
    - Data dependencies
    - Execution paths
    """

    def __init__(self):
        """Initialize data flow analyzer"""
        self.graph = nx.DiGraph()
        self.var_defs = {}  # variable -> defining node
        self.var_uses = {}  # variable -> [using nodes]

    def analyze(self, code, language='python'):
        """
        Build data flow graph for code

        Args:
            code: Source code string
            language: Programming language

        Returns:
            NetworkX directed graph representing data flow
        """
        parser = CodeParser()

        try:
            tree = parser.parse(code, language)
        except ValueError as e:
            print(f"Warning: {e}")
            return self.graph

        # Reset state
        self.graph = nx.DiGraph()
        self.var_defs = {}
        self.var_uses = {}

        # Track line number for ordering
        line_counter = [0]

        def visit_node(node):
            line = node.start_point[0]

            # Variable definitions (assignments)
            if node.type == 'assignment' and len(node.children) >= 3:
                var_name = parser.get_node_text(node.children[0], code)
                if var_name:
                    def_id = f"def_{var_name}_{line}"
                    self.graph.add_node(def_id, type='definition', var=var_name, line=line)
                    self.var_defs[var_name] = def_id

                    # Track value dependencies
                    value_node = node.children[2]
                    self._track_dependencies(value_node, def_id, code, parser, line)

            # Variable uses (identifiers in expressions)
            elif node.type == 'identifier':
                var_name = node.text.decode('utf8')
                use_id = f"use_{var_name}_{line}_{node.start_byte}"
                self.graph.add_node(use_id, type='use', var=var_name, line=line)

                # Add edge from definition to use
                if var_name in self.var_defs:
                    def_id = self.var_defs[var_name]
                    self.graph.add_edge(def_id, use_id, label=var_name, type='data_flow')

                # Track uses
                if var_name not in self.var_uses:
                    self.var_uses[var_name] = []
                self.var_uses[var_name].append(use_id)

            # Function calls
            elif node.type == 'call' and node.children:
                func_name = parser.get_node_text(node.children[0], code)
                call_id = f"call_{func_name}_{line}"
                self.graph.add_node(call_id, type='call', func=func_name, line=line)

            line_counter[0] = max(line_counter[0], line)

        parser.walk_ast(tree, visit_node)
        return self.graph

    def _track_dependencies(self, value_node, def_id, code, parser, line):
        """Track variable dependencies in value expression"""
        def find_vars(node):
            if node.type == 'identifier':
                var_name = node.text.decode('utf8')
                # If this variable was previously defined, add dependency edge
                if var_name in self.var_defs:
                    dep_id = self.var_defs[var_name]
                    self.graph.add_edge(dep_id, def_id, type='dependency', var=var_name)

            for child in node.children:
                find_vars(child)

        find_vars(value_node)

    def find_paths(self, source_var, sink_var):
        """
        Find all paths from source variable to sink variable

        Args:
            source_var: Starting variable name
            sink_var: Target variable name

        Returns:
            List of paths (each path is a list of node IDs)
        """
        # Find definition nodes
        source_nodes = [n for n, d in self.graph.nodes(data=True)
                       if d.get('var') == source_var and d.get('type') == 'definition']
        sink_nodes = [n for n, d in self.graph.nodes(data=True)
                     if d.get('var') == sink_var]

        all_paths = []
        for source in source_nodes:
            for sink in sink_nodes:
                try:
                    paths = nx.all_simple_paths(self.graph, source, sink)
                    all_paths.extend(list(paths))
                except nx.NetworkXNoPath:
                    continue

        return all_paths

    def find_reaching_definitions(self, var_name, line):
        """
        Find all definitions that reach a given use of a variable

        Args:
            var_name: Variable name
            line: Line number where variable is used

        Returns:
            List of definition node IDs that reach this use
        """
        # Find use nodes at this line
        use_nodes = [n for n, d in self.graph.nodes(data=True)
                    if d.get('var') == var_name and d.get('line') == line]

        reaching_defs = []
        for use_node in use_nodes:
            # Find predecessors (definitions that flow here)
            preds = list(self.graph.predecessors(use_node))
            reaching_defs.extend([p for p in preds
                                 if self.graph.nodes[p].get('type') == 'definition'])

        return reaching_defs

    def get_variable_lifetime(self, var_name):
        """
        Get the lifetime of a variable (first def to last use)

        Args:
            var_name: Variable name

        Returns:
            Tuple of (first_line, last_line)
        """
        nodes = [n for n, d in self.graph.nodes(data=True) if d.get('var') == var_name]

        if not nodes:
            return None

        lines = [self.graph.nodes[n].get('line', 0) for n in nodes]
        return (min(lines), max(lines))

    def detect_unused_variables(self):
        """
        Find variables that are defined but never used

        Returns:
            List of unused variable names
        """
        defined_vars = set(self.var_defs.keys())
        used_vars = set(self.var_uses.keys())
        return list(defined_vars - used_vars)

    def detect_use_before_def(self):
        """
        Find variables that are used before being defined

        Returns:
            List of dicts: {var, use_line, def_line}
        """
        issues = []

        for var_name, use_nodes in self.var_uses.items():
            if var_name not in self.var_defs:
                # Variable never defined
                for use_node in use_nodes:
                    use_line = self.graph.nodes[use_node].get('line', 0)
                    issues.append({
                        'var': var_name,
                        'use_line': use_line,
                        'def_line': None,
                        'issue': 'never_defined'
                    })
            else:
                def_line = self.graph.nodes[self.var_defs[var_name]].get('line', 0)
                for use_node in use_nodes:
                    use_line = self.graph.nodes[use_node].get('line', 0)
                    if use_line < def_line:
                        issues.append({
                            'var': var_name,
                            'use_line': use_line,
                            'def_line': def_line,
                            'issue': 'use_before_def'
                        })

        return issues

    def visualize(self, output_file='dataflow.png'):
        """
        Visualize the data flow graph

        Args:
            output_file: Path to save visualization
        """
        try:
            import matplotlib.pyplot as plt

            if self.graph.number_of_nodes() == 0:
                print("No nodes to visualize")
                return

            # Create layout
            pos = nx.spring_layout(self.graph, k=2, iterations=50)

            # Color nodes by type
            node_colors = []
            for node in self.graph.nodes():
                node_type = self.graph.nodes[node].get('type', 'unknown')
                if node_type == 'definition':
                    node_colors.append('lightblue')
                elif node_type == 'use':
                    node_colors.append('lightgreen')
                elif node_type == 'call':
                    node_colors.append('salmon')
                else:
                    node_colors.append('lightgray')

            # Draw graph
            plt.figure(figsize=(12, 8))
            nx.draw(self.graph, pos,
                   node_color=node_colors,
                   node_size=1000,
                   font_size=8,
                   with_labels=True,
                   arrows=True,
                   edge_color='gray',
                   arrowsize=20)

            plt.title('Data Flow Graph')
            plt.tight_layout()
            plt.savefig(output_file, dpi=300, bbox_inches='tight')
            plt.close()
            print(f"Graph saved to {output_file}")

        except ImportError:
            print("Warning: matplotlib not available for visualization")
        except Exception as e:
            print(f"Warning: Visualization failed: {e}")

    def export_graph(self):
        """
        Export graph as dictionary for analysis

        Returns:
            Dictionary with nodes and edges
        """
        return {
            'nodes': [
                {
                    'id': node,
                    **self.graph.nodes[node]
                }
                for node in self.graph.nodes()
            ],
            'edges': [
                {
                    'source': edge[0],
                    'target': edge[1],
                    **self.graph.edges[edge]
                }
                for edge in self.graph.edges()
            ],
            'stats': {
                'num_nodes': self.graph.number_of_nodes(),
                'num_edges': self.graph.number_of_edges(),
                'num_variables': len(self.var_defs)
            }
        }


class SimpleDataFlowAnalyzer:
    """
    Simplified data flow analyzer for quick analysis

    This is a lighter version that's faster but less comprehensive.
    Use DataFlowAnalyzer for full analysis.
    """

    def __init__(self):
        """Initialize simple data flow analyzer"""
        self.graph = nx.DiGraph()

    def analyze(self, code, language='python'):
        """
        Build simple data flow graph

        Args:
            code: Source code string
            language: Programming language

        Returns:
            NetworkX directed graph
        """
        parser = CodeParser()

        try:
            tree = parser.parse(code, language)
        except ValueError:
            return self.graph

        self.graph = nx.DiGraph()
        var_defs = {}

        def visit_node(node):
            if node.type == 'assignment' and len(node.children) >= 3:
                var_name = parser.get_node_text(node.children[0], code)
                line = node.start_point[0]

                node_id = f"def_{var_name}_{line}"
                self.graph.add_node(node_id)
                var_defs[var_name] = node_id

            elif node.type == 'identifier':
                var_name = node.text.decode('utf8')
                line = node.start_point[0]

                use_id = f"use_{var_name}_{line}"
                self.graph.add_node(use_id)

                if var_name in var_defs:
                    self.graph.add_edge(var_defs[var_name], use_id, label=var_name)

        parser.walk_ast(tree, visit_node)
        return self.graph

    def get_var_name(self, node, source_code):
        """Extract variable name from node"""
        if node.type == 'identifier':
            return node.text.decode('utf8')
        return None
