#!/usr/bin/env python3
"""
Phase 2 Intelligence Engine

Unified interface for advanced vulnerability detection using:
- Taint analysis (source-to-sink tracking)
- Data flow analysis (CFG/DFG)
- Pattern learning and anomaly detection
"""

from .parser import CodeParser
from .taint_analysis import TaintAnalyzer, SimpleTaintAnalyzer
from .data_flow import DataFlowAnalyzer, SimpleDataFlowAnalyzer


class IntelligenceEngine:
    """
    Phase 2 Intelligence Engine

    Provides advanced vulnerability detection beyond static pattern matching.
    Combines multiple analysis techniques for comprehensive security testing.
    """

    def __init__(self, enable_taint=True, enable_dataflow=True, simple_mode=False):
        """
        Initialize intelligence engine

        Args:
            enable_taint: Enable taint analysis
            enable_dataflow: Enable data flow analysis
            simple_mode: Use simplified analyzers (faster but less accurate)
        """
        self.enable_taint = enable_taint
        self.enable_dataflow = enable_dataflow
        self.simple_mode = simple_mode

        # Initialize analyzers
        if simple_mode:
            self.taint_analyzer = SimpleTaintAnalyzer() if enable_taint else None
            self.dataflow_analyzer = SimpleDataFlowAnalyzer() if enable_dataflow else None
        else:
            self.taint_analyzer = TaintAnalyzer() if enable_taint else None
            self.dataflow_analyzer = DataFlowAnalyzer() if enable_dataflow else None

        self.parser = CodeParser()

    def analyze_file(self, file_path):
        """
        Run all Phase 2 analyses on a file

        Args:
            file_path: Path to source file

        Returns:
            Dictionary with analysis results
        """
        # Read file
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                code = f.read()
        except Exception as e:
            return {
                'file': file_path,
                'error': f"Failed to read file: {e}",
                'taint_flows': [],
                'dataflow_graph': None
            }

        # Detect language
        language = self.parser.detect_language(file_path)
        if not language:
            return {
                'file': file_path,
                'error': 'Unsupported file type',
                'taint_flows': [],
                'dataflow_graph': None
            }

        results = {
            'file': file_path,
            'language': language,
            'taint_flows': [],
            'dataflow_graph': None,
            'dataflow_issues': [],
            'stats': {}
        }

        # Taint analysis
        if self.enable_taint and self.taint_analyzer:
            try:
                results['taint_flows'] = self.taint_analyzer.analyze(code, language)
                results['stats']['taint_flows_found'] = len(results['taint_flows'])
            except Exception as e:
                results['taint_error'] = str(e)

        # Data flow analysis
        if self.enable_dataflow and self.dataflow_analyzer:
            try:
                results['dataflow_graph'] = self.dataflow_analyzer.analyze(code, language)
                results['stats']['dataflow_nodes'] = results['dataflow_graph'].number_of_nodes()
                results['stats']['dataflow_edges'] = results['dataflow_graph'].number_of_edges()

                # Detect issues
                if not self.simple_mode:
                    results['dataflow_issues'] = {
                        'unused_variables': self.dataflow_analyzer.detect_unused_variables(),
                        'use_before_def': self.dataflow_analyzer.detect_use_before_def()
                    }

            except Exception as e:
                results['dataflow_error'] = str(e)

        return results

    def analyze_code(self, code, language='python'):
        """
        Run analyses on code string (without file)

        Args:
            code: Source code string
            language: Programming language

        Returns:
            Dictionary with analysis results
        """
        results = {
            'language': language,
            'taint_flows': [],
            'dataflow_graph': None,
            'stats': {}
        }

        # Taint analysis
        if self.enable_taint and self.taint_analyzer:
            try:
                results['taint_flows'] = self.taint_analyzer.analyze(code, language)
                results['stats']['taint_flows_found'] = len(results['taint_flows'])
            except Exception as e:
                results['taint_error'] = str(e)

        # Data flow analysis
        if self.enable_dataflow and self.dataflow_analyzer:
            try:
                results['dataflow_graph'] = self.dataflow_analyzer.analyze(code, language)
                results['stats']['dataflow_nodes'] = results['dataflow_graph'].number_of_nodes()
                results['stats']['dataflow_edges'] = results['dataflow_graph'].number_of_edges()
            except Exception as e:
                results['dataflow_error'] = str(e)

        return results

    def analyze_directory(self, directory_path, max_files=100):
        """
        Analyze all supported files in a directory

        Args:
            directory_path: Path to directory
            max_files: Maximum number of files to analyze

        Returns:
            List of results for each file
        """
        import os

        results = []
        file_count = 0

        for root, dirs, files in os.walk(directory_path):
            # Skip common non-code directories
            dirs[:] = [d for d in dirs if d not in ['node_modules', 'venv', '.git', '__pycache__']]

            for file in files:
                if file_count >= max_files:
                    break

                file_path = os.path.join(root, file)
                language = self.parser.detect_language(file_path)

                if language:
                    result = self.analyze_file(file_path)
                    results.append(result)
                    file_count += 1

            if file_count >= max_files:
                break

        return results

    def get_summary(self, results):
        """
        Generate summary from analysis results

        Args:
            results: Single result dict or list of result dicts

        Returns:
            Summary dictionary
        """
        if isinstance(results, dict):
            results = [results]

        summary = {
            'total_files': len(results),
            'total_taint_flows': 0,
            'total_dataflow_nodes': 0,
            'critical_findings': [],
            'high_findings': [],
            'languages': {}
        }

        for result in results:
            # Count taint flows
            taint_flows = result.get('taint_flows', [])
            summary['total_taint_flows'] += len(taint_flows)

            # Categorize by severity
            for flow in taint_flows:
                if flow.get('severity') == 'Critical':
                    summary['critical_findings'].append({
                        'file': result.get('file', 'unknown'),
                        'type': flow.get('type'),
                        'line': flow.get('sink_line')
                    })
                elif flow.get('severity') == 'High':
                    summary['high_findings'].append({
                        'file': result.get('file', 'unknown'),
                        'type': flow.get('type'),
                        'line': flow.get('sink_line')
                    })

            # Count dataflow nodes
            if result.get('dataflow_graph'):
                summary['total_dataflow_nodes'] += result['dataflow_graph'].number_of_nodes()

            # Track languages
            lang = result.get('language', 'unknown')
            summary['languages'][lang] = summary['languages'].get(lang, 0) + 1

        return summary

    def export_findings(self, results, output_format='json'):
        """
        Export findings in various formats

        Args:
            results: Analysis results
            output_format: 'json', 'text', or 'sarif'

        Returns:
            Formatted output string
        """
        if output_format == 'json':
            import json
            # Convert graph objects to dicts
            exportable = self._make_exportable(results)
            return json.dumps(exportable, indent=2)

        elif output_format == 'text':
            return self._format_text_report(results)

        elif output_format == 'sarif':
            return self._format_sarif(results)

        else:
            raise ValueError(f"Unsupported format: {output_format}")

    def _make_exportable(self, results):
        """Convert results to JSON-serializable format"""
        if isinstance(results, list):
            return [self._make_exportable(r) for r in results]

        exportable = dict(results)

        # Convert graph to dict
        if exportable.get('dataflow_graph'):
            if hasattr(self.dataflow_analyzer, 'export_graph'):
                exportable['dataflow_graph'] = self.dataflow_analyzer.export_graph()
            else:
                exportable['dataflow_graph'] = {
                    'nodes': exportable['dataflow_graph'].number_of_nodes(),
                    'edges': exportable['dataflow_graph'].number_of_edges()
                }

        return exportable

    def _format_text_report(self, results):
        """Format results as text report"""
        if isinstance(results, dict):
            results = [results]

        report = []
        report.append("=" * 60)
        report.append("Phase 2 Intelligence Analysis Report")
        report.append("=" * 60)
        report.append("")

        for result in results:
            report.append(f"File: {result.get('file', 'N/A')}")
            report.append(f"Language: {result.get('language', 'N/A')}")
            report.append("")

            # Taint flows
            taint_flows = result.get('taint_flows', [])
            if taint_flows:
                report.append(f"Taint Flows: {len(taint_flows)}")
                for flow in taint_flows:
                    report.append(f"  - Line {flow.get('sink_line')}: {flow.get('source_var')} � {flow.get('sink')}")
                    report.append(f"    Severity: {flow.get('severity')}")
                    report.append(f"    Details: {flow.get('details')}")
                report.append("")

            # Data flow stats
            stats = result.get('stats', {})
            if 'dataflow_nodes' in stats:
                report.append(f"Data Flow Graph:")
                report.append(f"  Nodes: {stats['dataflow_nodes']}")
                report.append(f"  Edges: {stats['dataflow_edges']}")
                report.append("")

            report.append("-" * 60)
            report.append("")

        return "\n".join(report)

    def _format_sarif(self, results):
        """Format results as SARIF (Static Analysis Results Interchange Format)"""
        # SARIF format for tool integration
        sarif = {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "WebScan Phase 2 Intelligence",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/yourusername/webscan"
                    }
                },
                "results": []
            }]
        }

        if isinstance(results, dict):
            results = [results]

        for result in results:
            for flow in result.get('taint_flows', []):
                sarif['runs'][0]['results'].append({
                    "ruleId": "taint-flow",
                    "level": "error" if flow.get('severity') == 'Critical' else "warning",
                    "message": {
                        "text": flow.get('details', '')
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": result.get('file', 'unknown')
                            },
                            "region": {
                                "startLine": flow.get('sink_line', 0)
                            }
                        }
                    }]
                })

        import json
        return json.dumps(sarif, indent=2)


# Convenience function for quick analysis
def quick_analyze(file_path):
    """
    Quick analysis of a file

    Args:
        file_path: Path to source file

    Returns:
        Analysis results
    """
    engine = IntelligenceEngine(simple_mode=True)
    return engine.analyze_file(file_path)
