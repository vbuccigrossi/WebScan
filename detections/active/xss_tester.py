"""
XSS Active Tester

Tests for Cross-Site Scripting (XSS) vulnerabilities by sending payloads
and checking if they are reflected without proper encoding.
"""

import re
from bs4 import BeautifulSoup
from . import ActiveTester, logger


class XSSActiveTester(ActiveTester):
    """Active XSS vulnerability tester with reflection detection"""

    def __init__(self):
        super().__init__(safe_mode=True, timeout=10)

        # Unique marker to identify our payloads
        self.marker = 'XSSTEST' + str(hash(self))[-8:]

        # Safe payloads that don't execute anything dangerous
        # These use comments to make them safe even if executed
        self.safe_payloads = [
            # Basic script tag
            f'<script>/*{self.marker}*/</script>',

            # Breaking out of attributes
            f'"><script>/*{self.marker}*/</script>',
            f"'><script>/*{self.marker}*/</script>",

            # Event handlers
            f'<img src=x onerror="/*{self.marker}*/">',
            f'<body onload="/*{self.marker}*/">',

            # SVG-based
            f'<svg/onload=/*{self.marker}*/>',
            f'<svg><script>/*{self.marker}*/</script></svg>',

            # Breaking out of JavaScript context
            f"';alert('{self.marker}');//",
            f'";alert("{self.marker}");//',

            # HTML entities
            f'&lt;script&gt;/*{self.marker}*/&lt;/script&gt;',

            # Polyglot
            f'javascript:/*{self.marker}*/',
        ]

    def test_reflection(self, url, parameter='test', method='GET'):
        """
        Test if input is reflected in output without proper encoding.

        Args:
            url: Target URL to test
            parameter: Parameter name to inject into
            method: HTTP method (GET or POST)

        Returns:
            dict: Test results with vulnerability status and evidence
        """
        if not self.is_safe_to_test(url):
            return {
                'vulnerable': False,
                'error': 'URL not safe to test'
            }

        logger.info(f"Testing XSS on {url} (parameter: {parameter})")

        verified_payloads = []

        for payload in self.safe_payloads:
            self.log_test('XSS', url, payload, 'testing...')

            response = self.send_payload(url, payload, method, parameter)

            if 'error' in response:
                logger.warning(f"Error testing payload: {response['error']}")
                continue

            # Check if payload is reflected without encoding
            reflection_result = self.is_reflected_unencoded(
                response['content'],
                payload
            )

            if reflection_result['reflected']:
                context = self.determine_context(response['content'], self.marker)
                evidence = self.extract_evidence(response['content'], self.marker)

                verified_payloads.append({
                    'payload': payload,
                    'context': context,
                    'evidence': evidence,
                    'encoding_bypassed': reflection_result['encoding_bypassed'],
                    'url': response.get('url', url)
                })

                logger.info(f"✓ XSS payload reflected in {context} context")

        if verified_payloads:
            confidence = self.calculate_xss_confidence(verified_payloads)

            return {
                'vulnerable': True,
                'confidence': confidence,
                'verified_payloads': verified_payloads,
                'payload_count': len(verified_payloads),
                'method': 'reflection_analysis',
                'recommendation': self.get_xss_fix_recommendation(verified_payloads)
            }

        return {
            'vulnerable': False,
            'confidence': 0.0,
            'tested_payloads': len(self.safe_payloads)
        }

    def is_reflected_unencoded(self, html, payload):
        """
        Check if payload appears unencoded in HTML response.

        Args:
            html: Response HTML content
            payload: Original payload sent

        Returns:
            dict: Reflection status and details
        """
        # Check if marker appears at all
        if self.marker not in html:
            return {'reflected': False, 'encoding_bypassed': False}

        # If exact payload appears, it's definitely unencoded
        if payload in html:
            return {'reflected': True, 'encoding_bypassed': True}

        # Check common encoding patterns
        encoded_variants = [
            # HTML entity encoding
            payload.replace('<', '&lt;').replace('>', '&gt;')
                   .replace('"', '&quot;').replace("'", '&#x27;'),

            # HTML entity encoding (alternative)
            payload.replace('<', '&lt;').replace('>', '&gt;')
                   .replace('"', '&quot;').replace("'", '&#39;'),

            # URL encoding
            payload.replace('<', '%3C').replace('>', '%3E')
                   .replace('"', '%22').replace("'", '%27'),

            # JavaScript string encoding
            payload.replace('<', '\\x3C').replace('>', '\\x3E'),
        ]

        # If any encoded variant appears, it's properly encoded (safe)
        for encoded in encoded_variants:
            if encoded in html:
                return {'reflected': True, 'encoding_bypassed': False}

        # Marker appears but payload doesn't - partial encoding or filtering
        return {'reflected': True, 'encoding_bypassed': 'partial'}

    def determine_context(self, html, marker):
        """
        Determine where the payload appears in the HTML.

        Args:
            html: Response HTML content
            marker: Unique marker to find

        Returns:
            str: Context where marker appears
        """
        try:
            soup = BeautifulSoup(html, 'html.parser')

            # Find all text nodes containing marker
            for text in soup.find_all(string=re.compile(re.escape(marker))):
                parent = text.parent

                if parent.name == 'script':
                    return 'script_tag'
                elif parent.name == 'style':
                    return 'style_tag'
                elif parent.name in ['title', 'textarea']:
                    return f'{parent.name}_content'
                else:
                    # Check if it's in text content
                    return 'html_body'

            # Check if in attributes
            for tag in soup.find_all():
                for attr, value in tag.attrs.items():
                    if isinstance(value, str) and marker in value:
                        # Check specific dangerous attributes
                        if attr in ['onclick', 'onerror', 'onload', 'onmouseover']:
                            return f'event_handler_{attr}'
                        elif attr in ['href', 'src']:
                            return f'url_attribute_{attr}'
                        else:
                            return f'attribute_{attr}'

        except Exception as e:
            logger.warning(f"Error parsing HTML context: {e}")

        return 'unknown'

    def calculate_xss_confidence(self, verified_payloads):
        """
        Calculate confidence score based on verification results.

        Args:
            verified_payloads: List of successfully reflected payloads

        Returns:
            float: Confidence score (0.0 - 1.0)
        """
        if not verified_payloads:
            return 0.0

        score = 0.5  # Base score for reflection

        # Multiple payloads work = higher confidence
        if len(verified_payloads) > 1:
            score += 0.15
        if len(verified_payloads) > 3:
            score += 0.10

        # High-risk contexts increase confidence
        contexts = [p['context'] for p in verified_payloads]

        dangerous_contexts = [
            'script_tag', 'event_handler_onclick', 'event_handler_onerror',
            'event_handler_onload', 'url_attribute_href'
        ]

        if any(ctx in dangerous_contexts for ctx in contexts):
            score += 0.25

        # Full encoding bypass is more serious
        if any(p['encoding_bypassed'] is True for p in verified_payloads):
            score += 0.10

        return min(score, 1.0)

    def get_xss_fix_recommendation(self, verified_payloads):
        """
        Generate specific fix recommendations based on found vulnerabilities.

        Args:
            verified_payloads: List of verified XSS payloads

        Returns:
            dict: Fix recommendations
        """
        contexts = [p['context'] for p in verified_payloads]

        if 'script_tag' in contexts:
            fix = "User input appears in JavaScript context. Use proper JavaScript escaping or JSON encoding."
        elif any('event_handler' in ctx for ctx in contexts):
            fix = "User input appears in event handler attributes. HTML-encode output and use Content Security Policy."
        elif any('url_attribute' in ctx for ctx in contexts):
            fix = "User input appears in URL attributes. Validate URLs and use allowlist of safe protocols."
        else:
            fix = "HTML-encode all user input before output. Use context-aware escaping functions."

        return {
            'fix': fix,
            'code_example': '''
# Python/Flask example
from markupsafe import escape

@app.route('/search')
def search():
    query = request.args.get('q', '')
    # BAD: return f"<p>Results for: {query}</p>"
    # GOOD:
    return f"<p>Results for: {escape(query)}</p>"
''',
            'references': [
                'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
                'https://owasp.org/www-community/attacks/xss/'
            ]
        }

    def test_stored_xss(self, submit_url, view_url, parameter='comment', method='POST'):
        """
        Test for stored/persistent XSS.

        Args:
            submit_url: URL where payload is submitted
            view_url: URL where payload should appear
            parameter: Parameter name for payload
            method: HTTP method for submission

        Returns:
            dict: Test results
        """
        logger.info(f"Testing stored XSS: submit={submit_url}, view={view_url}")

        # Use first payload
        payload = self.safe_payloads[0]

        # Submit payload
        submit_response = self.send_payload(submit_url, payload, method, parameter)

        if 'error' in submit_response:
            return {
                'vulnerable': False,
                'error': f"Failed to submit: {submit_response['error']}"
            }

        # Wait a bit for storage
        import time
        time.sleep(2)

        # Check if it appears on view page
        view_response = self.send_payload(view_url, 'normal', 'GET', 'dummy')

        if 'error' in view_response:
            return {
                'vulnerable': False,
                'error': f"Failed to retrieve: {view_response['error']}"
            }

        # Check if our marker appears
        if self.marker in view_response['content']:
            reflection_result = self.is_reflected_unencoded(
                view_response['content'],
                payload
            )

            if reflection_result['reflected']:
                return {
                    'vulnerable': True,
                    'type': 'stored_xss',
                    'confidence': 0.95,  # High confidence for stored XSS
                    'submit_url': submit_url,
                    'view_url': view_url,
                    'payload': payload,
                    'evidence': self.extract_evidence(view_response['content'], self.marker)
                }

        return {
            'vulnerable': False,
            'confidence': 0.0,
            'note': 'Payload submitted but not reflected on view page'
        }
