"""
Verification Pipeline

Multi-stage verification system to reduce false positives and increase
confidence in findings.

Pipeline stages:
1. Context Verification - Check if finding is in appropriate context
2. Reachability Verification - Check if code is actually executed
3. Active Verification - Test if vulnerability is exploitable
4. Confidence Calculation - Calculate final confidence score
"""

import os
import re
import logging
from typing import Dict, List, Any

# Import active testers
try:
    from detections.active.xss_tester import XSSActiveTester
    from detections.active.sqli_tester import SQLiActiveTester
    ACTIVE_TESTING_AVAILABLE = True
except ImportError:
    ACTIVE_TESTING_AVAILABLE = False
    logging.warning("Active testing modules not available")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class VerificationPipeline:
    """Multi-stage verification pipeline for findings"""

    def __init__(self, enable_active_testing=True):
        """
        Initialize verification pipeline.

        Args:
            enable_active_testing: Whether to run active tests
        """
        self.enable_active_testing = enable_active_testing and ACTIVE_TESTING_AVAILABLE

        self.stages = {
            'context': ContextVerifier(),
            'reachability': ReachabilityVerifier(),
            'active': ActiveVerifier() if self.enable_active_testing else None,
            'confidence': ConfidenceCalculator()
        }

        logger.info(f"Verification pipeline initialized (active testing: {self.enable_active_testing})")

    def verify(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Run finding through complete verification pipeline.

        Args:
            finding: Finding dictionary with type, file, line, etc.

        Returns:
            dict: Verified finding with updated confidence and status
        """
        # Add verification metadata
        finding['verification'] = {
            'stages_passed': [],
            'stages_failed': [],
            'warnings': []
        }

        # Stage 1: Context verification
        if not self.stages['context'].verify(finding):
            finding['status'] = 'false_positive'
            finding['verification']['stages_failed'].append('context')
            finding['confidence'] = 0.0
            logger.debug(f"Finding failed context check: {finding.get('type')} in {finding.get('file')}")
            return finding

        finding['verification']['stages_passed'].append('context')

        # Stage 2: Reachability check
        if not self.stages['reachability'].verify(finding):
            # Doesn't fail, but reduces confidence
            finding['confidence'] = finding.get('confidence', 0.5) * 0.7
            finding['verification']['warnings'].append('Code may not be reachable')
            logger.debug(f"Finding may not be reachable: {finding.get('type')} in {finding.get('file')}")
        else:
            finding['verification']['stages_passed'].append('reachability')

        # Stage 3: Active testing (if URL available and enabled)
        if self.stages['active'] and finding.get('url'):
            active_result = self.stages['active'].verify(finding)

            if active_result.get('verified'):
                finding['verified'] = True
                finding['confidence'] = active_result['confidence']
                finding['proof'] = active_result.get('proof')
                finding['verification']['stages_passed'].append('active')
                logger.info(f"✓ Finding actively verified: {finding.get('type')}")
            elif active_result.get('tested'):
                finding['verified'] = False
                finding['confidence'] = finding.get('confidence', 0.5) * 0.5
                finding['verification']['stages_failed'].append('active')
                finding['status'] = 'unverified'
                logger.info(f"✗ Finding could not be verified: {finding.get('type')}")

        # Stage 4: Calculate final confidence
        finding['confidence'] = self.stages['confidence'].calculate(finding)

        # Determine final status
        if finding.get('verified'):
            finding['status'] = 'verified'
        elif finding.get('confidence', 0) < 0.3:
            finding['status'] = 'low_confidence'
        else:
            finding['status'] = 'unverified'

        return finding

    def verify_batch(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Verify multiple findings efficiently.

        Args:
            findings: List of findings

        Returns:
            list: Verified findings
        """
        verified_findings = []

        for finding in findings:
            try:
                verified = self.verify(finding)
                if verified.get('status') != 'false_positive':
                    verified_findings.append(verified)
            except Exception as e:
                logger.error(f"Error verifying finding: {e}")
                # Keep finding but mark as error
                finding['verification_error'] = str(e)
                verified_findings.append(finding)

        return verified_findings


class ContextVerifier:
    """Verify finding is in appropriate context"""

    def verify(self, finding: Dict[str, Any]) -> bool:
        """
        Check if finding is in valid context.

        Args:
            finding: Finding dictionary

        Returns:
            bool: True if valid context
        """
        file_path = finding.get('file', '')

        # Check if in test file
        if self.is_test_file(file_path):
            logger.debug(f"Filtered: test file {file_path}")
            return False

        # Check if in example/demo file
        if self.is_example_file(file_path):
            logger.debug(f"Filtered: example file {file_path}")
            return False

        # Check if in comment
        if self.is_in_comment(finding):
            logger.debug(f"Filtered: in comment")
            return False

        # Check if in vendor/third-party code
        if self.is_vendor_code(file_path):
            logger.debug(f"Filtered: vendor code {file_path}")
            return False

        # Check if sanitization exists nearby
        if self.has_sanitization(finding):
            logger.debug(f"Filtered: sanitization detected")
            return False

        return True

    def is_test_file(self, file_path: str) -> bool:
        """Check if file is a test file"""
        test_patterns = [
            '/test/', '/_test/', '/tests/', '/testing/',
            'test_', '_test.', '.test.', 'spec.',
            '/fixtures/', '/mocks/', '/examples/',
            '__tests__', '.spec.', '.test.'
        ]
        file_lower = file_path.lower()
        return any(pattern in file_lower for pattern in test_patterns)

    def is_example_file(self, file_path: str) -> bool:
        """Check if file is example/demo code"""
        example_patterns = [
            '/example/', '/examples/', '/demo/', '/demos/',
            '/sample/', '/samples/', '/tutorial/', '/tutorials/',
            'example.', 'demo.', 'sample.'
        ]
        file_lower = file_path.lower()
        return any(pattern in file_lower for pattern in example_patterns)

    def is_in_comment(self, finding: Dict[str, Any]) -> bool:
        """Check if finding is inside a comment"""
        try:
            file_path = finding.get('file')
            line_num = finding.get('line', 0)

            if not file_path or not line_num:
                return False

            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()

                if line_num > len(lines):
                    return False

                line = lines[line_num - 1].strip()

                # Check for comment markers
                if line.startswith('#') or line.startswith('//'):
                    return True

                # Check for inline comments
                if '/*' in line and '*/' in line:
                    return True

                # Check for HTML comments
                if '<!--' in line and '-->' in line:
                    return True

                # Check if inside multi-line comment block
                # Look backwards for /* without closing */
                for i in range(max(0, line_num - 20), line_num):
                    prev_line = lines[i]
                    if '/*' in prev_line:
                        # Check if closed before our line
                        between = ''.join(lines[i:line_num])
                        if '*/' not in between:
                            return True

        except Exception as e:
            logger.debug(f"Error checking comment: {e}")

        return False

    def is_vendor_code(self, file_path: str) -> bool:
        """Check if file is third-party/vendor code"""
        vendor_patterns = [
            '/vendor/', '/node_modules/', '/bower_components/',
            '/third_party/', '/3rd_party/', '/external/',
            '/lib/', '/libs/', '/dist/', '/build/'
        ]
        file_lower = file_path.lower()
        return any(pattern in file_lower for pattern in vendor_patterns)

    def has_sanitization(self, finding: Dict[str, Any]) -> bool:
        """Check if sanitization exists before vulnerable code"""
        sanitization_keywords = [
            'escape', 'sanitize', 'clean', 'filter', 'validate',
            'encode', 'htmlspecialchars', 'htmlentities',
            'mysqli_real_escape_string', 'pg_escape_string',
            'prepare', 'parameterize', 'bind', 'placeholder'
        ]

        try:
            file_path = finding.get('file')
            line_num = finding.get('line', 0)

            if not file_path or not line_num:
                return False

            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()

                # Check 20 lines before the vulnerable line
                start = max(0, line_num - 20)
                search_area = '\n'.join(lines[start:line_num])

                # Look for sanitization keywords
                return any(keyword in search_area.lower() for keyword in sanitization_keywords)

        except Exception as e:
            logger.debug(f"Error checking sanitization: {e}")

        return False


class ReachabilityVerifier:
    """Verify if vulnerable code is actually reachable"""

    def verify(self, finding: Dict[str, Any]) -> bool:
        """
        Check if code is reachable.

        Args:
            finding: Finding dictionary

        Returns:
            bool: True if likely reachable
        """
        # Check if in dead code
        if self.is_dead_code(finding):
            return False

        # Check if in unused function
        if self.is_unused_function(finding):
            return False

        # Assume reachable unless proven otherwise
        return True

    def is_dead_code(self, finding: Dict[str, Any]) -> bool:
        """Check if code is unreachable (basic check)"""
        try:
            file_path = finding.get('file')
            line_num = finding.get('line', 0)

            if not file_path or not line_num:
                return False

            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()

                if line_num > len(lines):
                    return False

                # Check if after unconditional return
                for i in range(max(0, line_num - 10), line_num):
                    line = lines[i].strip()

                    if line.startswith('return '):
                        # Check if there's control flow between return and our line
                        intermediate = ''.join(lines[i:line_num])
                        control_flow = ['if', 'for', 'while', 'try', 'with', 'def', 'class']

                        if not any(kw in intermediate for kw in control_flow):
                            return True

        except Exception as e:
            logger.debug(f"Error checking dead code: {e}")

        return False

    def is_unused_function(self, finding: Dict[str, Any]) -> bool:
        """Check if function is never called (basic check)"""
        # This would require proper call graph analysis
        # For MVP, we'll skip this sophisticated check
        return False


class ActiveVerifier:
    """Actively test findings when possible"""

    def __init__(self):
        """Initialize active testers"""
        self.testers = {}

        if ACTIVE_TESTING_AVAILABLE:
            self.testers = {
                'XSS': XSSActiveTester(),
                'SQL Injection': SQLiActiveTester(),
                'Cross-Site Scripting (XSS)': XSSActiveTester(),
            }

    def verify(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Actively verify finding if possible.

        Args:
            finding: Finding dictionary

        Returns:
            dict: Verification result
        """
        vuln_type = finding.get('type')
        url = finding.get('url')
        param = finding.get('parameter', 'test')

        if not url:
            return {'verified': False, 'tested': False, 'reason': 'No URL available'}

        if vuln_type not in self.testers:
            return {'verified': False, 'tested': False, 'reason': 'No tester available'}

        tester = self.testers[vuln_type]

        try:
            if 'XSS' in vuln_type or 'Cross-Site Scripting' in vuln_type:
                result = tester.test_reflection(url, param)

                if result.get('vulnerable'):
                    return {
                        'verified': True,
                        'tested': True,
                        'confidence': result['confidence'],
                        'proof': result.get('verified_payloads'),
                        'method': 'xss_reflection'
                    }

            elif 'SQL' in vuln_type:
                result = tester.test_all_methods(url, param)

                if result.get('vulnerable'):
                    return {
                        'verified': True,
                        'tested': True,
                        'confidence': result['confidence'],
                        'proof': result.get('findings'),
                        'method': 'sqli_' + result['findings'][0]['method']
                    }

            # Tested but not vulnerable
            return {'verified': False, 'tested': True}

        except Exception as e:
            logger.error(f"Error in active verification: {e}")
            return {'verified': False, 'tested': False, 'error': str(e)}


class ConfidenceCalculator:
    """Calculate final confidence score"""

    def calculate(self, finding: Dict[str, Any]) -> float:
        """
        Multi-factor confidence calculation.

        Args:
            finding: Finding dictionary

        Returns:
            float: Confidence score (0.0 - 1.0)
        """
        # Start with existing confidence or default
        score = finding.get('confidence', 0.5)

        # Boost for active verification
        if finding.get('verified'):
            score = max(score, 0.85)

        # Boost for multiple patterns matched
        if finding.get('pattern_matches', 0) > 2:
            score += 0.05

        # Adjust based on severity (higher severity = more careful)
        severity_multipliers = {
            'Critical': 1.0,   # No change
            'High': 0.95,
            'Medium': 0.9,
            'Low': 0.85,
            'Info': 0.8
        }
        multiplier = severity_multipliers.get(finding.get('severity'), 1.0)
        score *= multiplier

        # Reduce if warnings exist
        warnings = finding.get('verification', {}).get('warnings', [])
        if warnings:
            score *= (0.9 ** len(warnings))  # 10% reduction per warning

        # Boost if similar to known CVE
        if finding.get('cve_match'):
            score *= 1.1

        # Reduce if multiple stages failed
        stages_failed = finding.get('verification', {}).get('stages_failed', [])
        if len(stages_failed) > 1:
            score *= 0.7

        # Cap at 1.0
        return min(score, 1.0)
