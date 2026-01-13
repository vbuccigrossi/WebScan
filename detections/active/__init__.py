"""
Active Vulnerability Testing Framework

This module provides the foundation for active (dynamic) security testing.
Active testing sends safe payloads to verify vulnerabilities are exploitable.
"""

import requests
import time
from urllib.parse import urlparse, urljoin
import logging

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ActiveTester:
    """Base class for active vulnerability testing"""

    def __init__(self, safe_mode=True, timeout=10, max_retries=3):
        """
        Initialize the active tester.

        Args:
            safe_mode: Only send non-destructive payloads
            timeout: Request timeout in seconds
            max_retries: Maximum number of retries on failure
        """
        self.safe_mode = safe_mode
        self.timeout = timeout
        self.max_retries = max_retries
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'WebScan-ActiveTester/2.0 (Security Scanner)'
        })
        self.results = []

    def is_safe_to_test(self, url):
        """
        Check if URL is safe to actively test.

        Args:
            url: Target URL

        Returns:
            bool: True if safe to test
        """
        try:
            parsed = urlparse(url)

            # Must be http or https
            if parsed.scheme not in ['http', 'https']:
                logger.warning(f"Unsupported scheme: {parsed.scheme}")
                return False

            # Check if localhost (be extra careful)
            if parsed.hostname in ['localhost', '127.0.0.1', '::1']:
                logger.warning("Testing localhost - ensure you have permission")
                return True  # Allow but warn

            # Don't test private IPs without explicit permission
            if self._is_private_ip(parsed.hostname):
                logger.warning(f"Private IP detected: {parsed.hostname}")
                return True  # Allow but warn

            return True

        except Exception as e:
            logger.error(f"Error checking URL safety: {e}")
            return False

    def _is_private_ip(self, hostname):
        """Check if hostname is a private IP"""
        try:
            import ipaddress
            import socket

            ip_str = socket.gethostbyname(hostname)
            ip = ipaddress.ip_address(ip_str)
            return ip.is_private
        except:
            return False

    def send_payload(self, url, payload, method='GET', param_name='test', additional_params=None):
        """
        Send a test payload and analyze response.

        Args:
            url: Target URL
            payload: Payload to send
            method: HTTP method (GET, POST, etc.)
            param_name: Parameter name to inject payload
            additional_params: Additional parameters to send

        Returns:
            dict: Response data including status, content, headers, timing
        """
        if not self.is_safe_to_test(url):
            return {'error': 'URL not safe to test'}

        params = {param_name: payload}
        if additional_params:
            params.update(additional_params)

        start_time = time.time()

        for attempt in range(self.max_retries):
            try:
                if method.upper() == 'GET':
                    response = self.session.get(
                        url,
                        params=params,
                        timeout=self.timeout,
                        allow_redirects=True
                    )
                elif method.upper() == 'POST':
                    response = self.session.post(
                        url,
                        data=params,
                        timeout=self.timeout,
                        allow_redirects=True
                    )
                else:
                    return {'error': f'Unsupported method: {method}'}

                elapsed = time.time() - start_time

                return {
                    'status_code': response.status_code,
                    'content': response.text,
                    'headers': dict(response.headers),
                    'time': elapsed,
                    'url': response.url,
                    'redirects': len(response.history)
                }

            except requests.Timeout:
                if attempt == self.max_retries - 1:
                    return {'error': 'Request timeout'}
                time.sleep(1)  # Wait before retry

            except requests.RequestException as e:
                logger.error(f"Request failed: {e}")
                if attempt == self.max_retries - 1:
                    return {'error': str(e)}
                time.sleep(1)

        return {'error': 'Max retries exceeded'}

    def send_payload_batch(self, url, payloads, method='GET', param_name='test'):
        """
        Send multiple payloads efficiently.

        Args:
            url: Target URL
            payloads: List of payloads to test
            method: HTTP method
            param_name: Parameter name

        Returns:
            list: List of responses for each payload
        """
        results = []

        for payload in payloads:
            response = self.send_payload(url, payload, method, param_name)
            results.append({
                'payload': payload,
                'response': response
            })

            # Small delay to be respectful
            time.sleep(0.5)

        return results

    def calculate_baseline(self, url, safe_value='normal', method='GET', param_name='test', samples=3):
        """
        Establish baseline response for comparison.

        Args:
            url: Target URL
            safe_value: Safe/normal parameter value
            method: HTTP method
            param_name: Parameter name
            samples: Number of samples to take

        Returns:
            dict: Baseline metrics (avg time, status code, content length)
        """
        times = []
        status_codes = []
        content_lengths = []

        for _ in range(samples):
            response = self.send_payload(url, safe_value, method, param_name)

            if 'error' not in response:
                times.append(response['time'])
                status_codes.append(response['status_code'])
                content_lengths.append(len(response.get('content', '')))

            time.sleep(0.3)

        if not times:
            return None

        return {
            'avg_time': sum(times) / len(times),
            'min_time': min(times),
            'max_time': max(times),
            'avg_length': sum(content_lengths) / len(content_lengths),
            'status_code': max(set(status_codes), key=status_codes.count)  # Most common
        }

    def extract_evidence(self, content, marker, context_chars=100):
        """
        Extract surrounding context as evidence.

        Args:
            content: Full response content
            marker: String to find
            context_chars: Characters to include before/after

        Returns:
            str: Evidence snippet
        """
        marker_pos = content.find(marker)
        if marker_pos == -1:
            return ""

        start = max(0, marker_pos - context_chars)
        end = min(len(content), marker_pos + len(marker) + context_chars)

        evidence = content[start:end]

        # Add ellipsis if truncated
        if start > 0:
            evidence = "..." + evidence
        if end < len(content):
            evidence = evidence + "..."

        return evidence

    def log_test(self, vuln_type, url, payload, result):
        """Log a test for debugging/auditing"""
        logger.info(f"[{vuln_type}] Testing {url} with payload: {payload[:50]}...")
        logger.debug(f"Result: {result}")
