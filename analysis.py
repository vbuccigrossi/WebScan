import os
import importlib
import glob
import json
from abc import ABC, abstractmethod

# Import verification pipeline
try:
    from verification.pipeline import VerificationPipeline
    VERIFICATION_AVAILABLE = True
except ImportError:
    VERIFICATION_AVAILABLE = False
    print("Warning: Verification pipeline not available")

# Import Phase 2 intelligence engine
try:
    from intelligence import IntelligenceEngine
    INTELLIGENCE_AVAILABLE = True
except ImportError:
    INTELLIGENCE_AVAILABLE = False
    print("Warning: Phase 2 intelligence engine not available")

class AnalysisPlugin(ABC):
    """Abstract base class for analysis plugins."""
    @abstractmethod
    def analyze(self, file_path, content):
        """Analyze a file and return a list of findings."""
        pass

class AnalysisEngine:
    def __init__(self, enable_verification=True, enable_active_testing=False, enable_intelligence=False):
        """
        Initialize analysis engine.

        Args:
            enable_verification: Enable verification pipeline (Phase 1)
            enable_active_testing: Enable active vulnerability testing (Phase 1)
            enable_intelligence: Enable intelligent analysis (Phase 2)
        """
        self.plugins = []
        self.enable_verification = enable_verification and VERIFICATION_AVAILABLE
        self.enable_intelligence = enable_intelligence and INTELLIGENCE_AVAILABLE
        self.verification_pipeline = None
        self.intelligence_engine = None

        if self.enable_verification:
            self.verification_pipeline = VerificationPipeline(
                enable_active_testing=enable_active_testing
            )
            print(f"Phase 1: Verification pipeline enabled (active testing: {enable_active_testing})")

        if self.enable_intelligence:
            self.intelligence_engine = IntelligenceEngine(
                enable_taint=True,
                enable_dataflow=True,
                simple_mode=False
            )
            print("Phase 2: Intelligence engine enabled (taint analysis, data flow)")

    def load_plugins(self, plugin_dir):
        """Dynamically load all plugins from the specified directory."""
        plugin_dir = os.path.abspath(plugin_dir)
        if not os.path.exists(plugin_dir):
            print(f"Plugin directory {plugin_dir} does not exist.")
            return

        # Add plugin directory to Python path
        import sys
        sys.path.append(plugin_dir)

        # Find all .py files in the plugin directory
        plugin_files = glob.glob(os.path.join(plugin_dir, "*.py"))
        for plugin_file in plugin_files:
            plugin_name = os.path.basename(plugin_file)[:-3]  # Remove .py
            if plugin_name.startswith('__'):
                continue  # Skip __init__.py

            try:
                module = importlib.import_module(plugin_name)
                # Find all classes in the module
                for attr_name in dir(module):
                    attr = getattr(module, attr_name)
                    if isinstance(attr, type) and issubclass(attr, AnalysisPlugin) and attr != AnalysisPlugin:
                        self.plugins.append(attr())
                        print(f"Loaded plugin: {attr_name}")
            except Exception as e:
                print(f"Error loading plugin {plugin_name}: {e}")

    def analyze_files(self, files):
        """Run all registered plugins on the provided files."""
        all_findings = []

        for file_path in files:
            print(f"Analyzing {file_path}...")
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()

                # Phase 0: Static pattern matching (plugins)
                for plugin in self.plugins:
                    findings = plugin.analyze(file_path, content)
                    all_findings.extend(findings)

                # Phase 2: Intelligent analysis
                if self.enable_intelligence and self.intelligence_engine:
                    intel_results = self.intelligence_engine.analyze_file(file_path)

                    # Convert taint flows to findings format
                    for taint_flow in intel_results.get('taint_flows', []):
                        all_findings.append({
                            'type': 'Taint Flow Vulnerability',
                            'file': file_path,
                            'line': taint_flow.get('sink_line'),
                            'details': taint_flow.get('details'),
                            'severity': taint_flow.get('severity'),
                            'confidence': taint_flow.get('confidence', 0.85),
                            'phase': 'intelligence',
                            'source': taint_flow.get('source'),
                            'source_var': taint_flow.get('source_var'),
                            'sink': taint_flow.get('sink'),
                            'recommendation': taint_flow.get('recommendation')
                        })

                    # Add data flow issues as findings
                    dataflow_issues = intel_results.get('dataflow_issues', {})
                    if dataflow_issues:
                        # Unused variables (Info level)
                        for unused_var in dataflow_issues.get('unused_variables', []):
                            all_findings.append({
                                'type': 'Unused Variable',
                                'file': file_path,
                                'line': 0,
                                'details': f"Variable '{unused_var}' is defined but never used",
                                'severity': 'Info',
                                'confidence': 0.9,
                                'phase': 'intelligence'
                            })

                        # Use before definition (Medium level)
                        for ubd in dataflow_issues.get('use_before_def', []):
                            all_findings.append({
                                'type': 'Use Before Definition',
                                'file': file_path,
                                'line': ubd.get('use_line'),
                                'details': f"Variable '{ubd.get('var')}' used before definition",
                                'severity': 'Medium',
                                'confidence': 0.95,
                                'phase': 'intelligence'
                            })

            except Exception as e:
                print(f"Error reading {file_path}: {e}")

        # Phase 1: Apply verification pipeline if enabled
        if self.enable_verification and self.verification_pipeline:
            print(f"\nPhase 1: Verifying {len(all_findings)} findings...")
            verified_findings = self.verification_pipeline.verify_batch(all_findings)

            # Filter out false positives
            filtered_findings = [
                f for f in verified_findings
                if f.get('status') != 'false_positive'
            ]

            print(f"After verification: {len(filtered_findings)} findings (filtered {len(all_findings) - len(filtered_findings)} false positives)")

            all_findings = filtered_findings

        # Deduplicate and sort by confidence
        all_findings = self.deduplicate_findings(all_findings)
        all_findings.sort(key=lambda x: x.get('confidence', 0), reverse=True)

        return all_findings

    def deduplicate_findings(self, findings):
        """
        Remove duplicate findings based on fingerprint.

        Args:
            findings: List of findings

        Returns:
            list: Deduplicated findings
        """
        seen = {}

        for finding in findings:
            # Create fingerprint
            key = (
                finding.get('type'),
                finding.get('file'),
                finding.get('line'),
                finding.get('details', '')[:50]  # First 50 chars of details
            )

            if key not in seen:
                seen[key] = finding
            else:
                # Keep higher confidence version
                if finding.get('confidence', 0) > seen[key].get('confidence', 0):
                    seen[key] = finding

        return list(seen.values())

def save_report(findings, output_file):
    """Save findings to a JSON report."""
    with open(output_file, 'w') as f:
        json.dump(findings, f, indent=4)
    print(f"Report saved to {output_file}")
