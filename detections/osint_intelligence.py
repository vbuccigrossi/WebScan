#!/usr/bin/env python3
"""
OSINT Intelligence Plugin

Extracts OSINT data from scanned files including:
- Email addresses
- Phone numbers (US and international)
- Physical addresses
- IP addresses
- Domain names
- API keys and tokens
- Social media handles
- Person names
- URLs
- Potential credentials
- SSNs, Credit Cards (for compliance checking)
"""

import re
from analysis import AnalysisPlugin


class OSINTIntelligencePlugin(AnalysisPlugin):
    """
    OSINT Intelligence extraction plugin.

    Extracts personally identifiable information (PII), credentials,
    and other intelligence data during security scanning.
    """

    def __init__(self):
        """Initialize OSINT patterns and configuration."""

        # Email addresses
        self.email_pattern = re.compile(
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            re.IGNORECASE
        )

        # Phone numbers (multiple formats)
        self.phone_patterns = {
            'us_standard': re.compile(r'\b(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b'),
            'international': re.compile(r'\+\d{1,3}[-.\s]?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,9}'),
            'us_dashed': re.compile(r'\b\d{3}-\d{3}-\d{4}\b'),
            'us_dotted': re.compile(r'\b\d{3}\.\d{3}\.\d{4}\b'),
        }

        # IP addresses
        self.ipv4_pattern = re.compile(
            r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        )
        self.ipv6_pattern = re.compile(
            r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'
        )

        # Domain names
        self.domain_pattern = re.compile(
            r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
        )

        # URLs
        self.url_pattern = re.compile(
            r'https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&/=]*)',
            re.IGNORECASE
        )

        # Social media handles
        self.social_patterns = {
            'twitter': re.compile(r'@([A-Za-z0-9_]{1,15})\b'),
            'github': re.compile(r'github\.com/([A-Za-z0-9_-]+)'),
            'linkedin': re.compile(r'linkedin\.com/in/([A-Za-z0-9_-]+)'),
            'instagram': re.compile(r'instagram\.com/([A-Za-z0-9_.]+)'),
        }

        # API Keys and Tokens
        self.api_key_patterns = {
            'aws_access_key': re.compile(r'\b(AKIA[0-9A-Z]{16})\b'),
            'aws_secret_key': re.compile(r'\b([A-Za-z0-9/+=]{40})\b'),
            'github_token': re.compile(r'\b(ghp_[A-Za-z0-9]{36})\b'),
            'github_oauth': re.compile(r'\b(gho_[A-Za-z0-9]{36})\b'),
            'slack_token': re.compile(r'\b(xox[pboa]-[0-9]{12}-[0-9]{12}-[A-Za-z0-9]{24,32})\b'),
            'slack_webhook': re.compile(r'https://hooks\.slack\.com/services/T[A-Z0-9]{8}/B[A-Z0-9]{8}/[A-Za-z0-9]{24}'),
            'google_api': re.compile(r'\b(AIza[0-9A-Za-z_-]{35})\b'),
            'stripe_key': re.compile(r'\b(sk_live_[0-9a-zA-Z]{24,})\b'),
            'mailgun_api': re.compile(r'\b(key-[0-9a-zA-Z]{32})\b'),
            'twilio_sid': re.compile(r'\b(AC[a-z0-9]{32})\b'),
            'generic_api_key': re.compile(r'["\']?api[_-]?key["\']?\s*[:=]\s*["\']([A-Za-z0-9_-]{20,})["\']', re.IGNORECASE),
        }

        # Potential credentials
        self.credential_patterns = {
            'basic_auth': re.compile(r'://([^:]+):([^@]+)@'),
            'password_assignment': re.compile(r'password\s*=\s*["\']([^"\']{6,})["\']', re.IGNORECASE),
            'secret_assignment': re.compile(r'secret\s*=\s*["\']([^"\']{6,})["\']', re.IGNORECASE),
        }

        # SSN (for compliance - should be flagged)
        self.ssn_pattern = re.compile(r'\b\d{3}-\d{2}-\d{4}\b')

        # Credit card (basic pattern - for compliance)
        self.credit_card_pattern = re.compile(r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b')

        # Person names (basic pattern - looking for capitalized names)
        self.name_pattern = re.compile(r'\b([A-Z][a-z]+ [A-Z][a-z]+(?:\s[A-Z][a-z]+)?)\b')

        # Physical address patterns (US-centric)
        self.address_pattern = re.compile(
            r'\b\d+\s+[A-Z][a-z]+(?:\s[A-Z][a-z]+)*\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Circle|Cir)\b',
            re.IGNORECASE
        )

        # Zip codes
        self.zipcode_pattern = re.compile(r'\b\d{5}(?:-\d{4})?\b')

        # Bitcoin addresses
        self.bitcoin_pattern = re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b')

        # Ethereum addresses
        self.ethereum_pattern = re.compile(r'\b0x[a-fA-F0-9]{40}\b')

        # Private keys (generic pattern)
        self.private_key_pattern = re.compile(r'-----BEGIN (?:RSA|EC|DSA|OPENSSH) PRIVATE KEY-----')

        # Exclude patterns (to reduce false positives)
        self.exclude_domains = {
            'example.com', 'test.com', 'localhost', 'example.org',
            'example.net', '127.0.0.1', '0.0.0.0', 'sample.com'
        }

        self.exclude_emails = {
            'test@example.com', 'admin@example.com', 'user@example.com',
            'noreply@example.com', 'support@example.com'
        }

    def analyze(self, file_path, content):
        """
        Analyze file for OSINT intelligence.

        Args:
            file_path: Path to file being analyzed
            content: File content as string

        Returns:
            List of OSINT findings
        """
        findings = []

        # Skip binary files
        try:
            content.encode('utf-8')
        except UnicodeEncodeError:
            return findings

        # Extract all intelligence types
        findings.extend(self._extract_emails(file_path, content))
        findings.extend(self._extract_phones(file_path, content))
        findings.extend(self._extract_ips(file_path, content))
        findings.extend(self._extract_domains(file_path, content))
        findings.extend(self._extract_urls(file_path, content))
        findings.extend(self._extract_social_media(file_path, content))
        findings.extend(self._extract_api_keys(file_path, content))
        findings.extend(self._extract_credentials(file_path, content))
        findings.extend(self._extract_pii(file_path, content))
        findings.extend(self._extract_crypto(file_path, content))
        findings.extend(self._extract_private_keys(file_path, content))
        findings.extend(self._extract_names(file_path, content))
        findings.extend(self._extract_addresses(file_path, content))

        return findings

    def _extract_emails(self, file_path, content):
        """Extract email addresses."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            matches = self.email_pattern.findall(line)
            for email in matches:
                # Skip excluded emails
                if email.lower() in self.exclude_emails:
                    continue

                # Skip if domain is in exclude list
                domain = email.split('@')[1].lower()
                if domain in self.exclude_domains:
                    continue

                findings.append({
                    'type': 'Email Address',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': email,
                    'details': f'Email address found: {email}',
                    'severity': 'Info',
                    'confidence': 0.95,
                    'context': line.strip()[:100]
                })

        return findings

    def _extract_phones(self, file_path, content):
        """Extract phone numbers."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            for format_name, pattern in self.phone_patterns.items():
                matches = pattern.findall(line)
                for match in matches:
                    phone = match if isinstance(match, str) else match[0]

                    # Basic validation - skip obviously wrong numbers
                    digits = re.sub(r'\D', '', phone)
                    if len(digits) < 10 or len(digits) > 15:
                        continue

                    findings.append({
                        'type': 'Phone Number',
                        'category': 'OSINT',
                        'file': file_path,
                        'line': line_num,
                        'value': phone,
                        'format': format_name,
                        'details': f'Phone number found: {phone} (format: {format_name})',
                        'severity': 'Info',
                        'confidence': 0.85,
                        'context': line.strip()[:100]
                    })

        return findings

    def _extract_ips(self, file_path, content):
        """Extract IP addresses."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            # IPv4
            ipv4_matches = self.ipv4_pattern.findall(line)
            for ip in ipv4_matches:
                # Skip common excluded IPs
                if ip in ['127.0.0.1', '0.0.0.0', '255.255.255.255']:
                    continue
                if ip.startswith('192.168.') or ip.startswith('10.'):
                    continue  # Skip private IPs in docs

                findings.append({
                    'type': 'IP Address (IPv4)',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': ip,
                    'details': f'IPv4 address found: {ip}',
                    'severity': 'Info',
                    'confidence': 0.90,
                    'context': line.strip()[:100]
                })

            # IPv6
            ipv6_matches = self.ipv6_pattern.findall(line)
            for ip in ipv6_matches:
                findings.append({
                    'type': 'IP Address (IPv6)',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': ip,
                    'details': f'IPv6 address found: {ip}',
                    'severity': 'Info',
                    'confidence': 0.90,
                    'context': line.strip()[:100]
                })

        return findings

    def _extract_domains(self, file_path, content):
        """Extract domain names."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            matches = self.domain_pattern.findall(line)
            for domain in matches:
                domain_lower = domain.lower()

                # Skip excluded domains
                if domain_lower in self.exclude_domains:
                    continue

                # Skip if looks like file extension
                if domain.count('.') == 1 and len(domain.split('.')[1]) <= 4:
                    continue

                findings.append({
                    'type': 'Domain Name',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': domain,
                    'details': f'Domain name found: {domain}',
                    'severity': 'Info',
                    'confidence': 0.80,
                    'context': line.strip()[:100]
                })

        return findings

    def _extract_urls(self, file_path, content):
        """Extract URLs."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            matches = self.url_pattern.findall(line)
            for url in matches:
                findings.append({
                    'type': 'URL',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': url,
                    'details': f'URL found: {url}',
                    'severity': 'Info',
                    'confidence': 0.95,
                    'context': line.strip()[:100]
                })

        return findings

    def _extract_social_media(self, file_path, content):
        """Extract social media handles."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            for platform, pattern in self.social_patterns.items():
                matches = pattern.findall(line)
                for handle in matches:
                    findings.append({
                        'type': f'Social Media Handle ({platform.title()})',
                        'category': 'OSINT',
                        'file': file_path,
                        'line': line_num,
                        'value': handle,
                        'platform': platform,
                        'details': f'{platform.title()} handle found: {handle}',
                        'severity': 'Info',
                        'confidence': 0.90,
                        'context': line.strip()[:100]
                    })

        return findings

    def _extract_api_keys(self, file_path, content):
        """Extract API keys and tokens."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            for key_type, pattern in self.api_key_patterns.items():
                matches = pattern.findall(line)
                for key in matches:
                    # Mask the key for security
                    masked_key = key[:8] + '...' + key[-4:] if len(key) > 12 else key[:4] + '...'

                    findings.append({
                        'type': 'API Key/Token',
                        'category': 'OSINT',
                        'file': file_path,
                        'line': line_num,
                        'value': masked_key,  # Masked value
                        'full_value': key,  # Full value (for reporting only)
                        'key_type': key_type,
                        'details': f'{key_type.replace("_", " ").title()} found (masked for security)',
                        'severity': 'Critical',
                        'confidence': 0.95,
                        'context': line.strip()[:100],
                        'recommendation': 'Rotate this key immediately and never commit credentials to code'
                    })

        return findings

    def _extract_credentials(self, file_path, content):
        """Extract potential credentials."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            for cred_type, pattern in self.credential_patterns.items():
                matches = pattern.findall(line)
                for match in matches:
                    credential = match if isinstance(match, str) else match[0]
                    masked = credential[:2] + '***' if len(credential) > 4 else '***'

                    findings.append({
                        'type': 'Potential Credential',
                        'category': 'OSINT',
                        'file': file_path,
                        'line': line_num,
                        'value': masked,
                        'credential_type': cred_type,
                        'details': f'Potential {cred_type.replace("_", " ")} found (masked)',
                        'severity': 'High',
                        'confidence': 0.80,
                        'context': line.strip()[:100],
                        'recommendation': 'Remove hardcoded credentials from source code'
                    })

        return findings

    def _extract_pii(self, file_path, content):
        """Extract PII (SSN, credit cards)."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            # SSN
            ssn_matches = self.ssn_pattern.findall(line)
            for ssn in ssn_matches:
                findings.append({
                    'type': 'SSN (Potential)',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': 'XXX-XX-' + ssn[-4:],  # Masked
                    'details': 'Potential Social Security Number found (MASKED)',
                    'severity': 'Critical',
                    'confidence': 0.75,
                    'context': 'REDACTED FOR PRIVACY',
                    'recommendation': 'Remove PII from source code - GDPR/CCPA violation'
                })

            # Credit Card
            cc_matches = self.credit_card_pattern.findall(line)
            for cc in cc_matches:
                # Basic Luhn check would go here for higher confidence
                findings.append({
                    'type': 'Credit Card (Potential)',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': 'XXXX-XXXX-XXXX-' + cc[-4:],  # Masked
                    'details': 'Potential credit card number found (MASKED)',
                    'severity': 'Critical',
                    'confidence': 0.70,
                    'context': 'REDACTED FOR PRIVACY',
                    'recommendation': 'Remove PII from source code - PCI-DSS violation'
                })

            # Zip codes
            zip_matches = self.zipcode_pattern.findall(line)
            for zipcode in zip_matches:
                findings.append({
                    'type': 'Zip Code',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': zipcode,
                    'details': f'Zip code found: {zipcode}',
                    'severity': 'Info',
                    'confidence': 0.85,
                    'context': line.strip()[:100]
                })

        return findings

    def _extract_crypto(self, file_path, content):
        """Extract cryptocurrency addresses."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            # Bitcoin
            btc_matches = self.bitcoin_pattern.findall(line)
            for address in btc_matches:
                findings.append({
                    'type': 'Bitcoin Address',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': address,
                    'details': f'Bitcoin address found: {address}',
                    'severity': 'Medium',
                    'confidence': 0.85,
                    'context': line.strip()[:100]
                })

            # Ethereum
            eth_matches = self.ethereum_pattern.findall(line)
            for address in eth_matches:
                findings.append({
                    'type': 'Ethereum Address',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': address,
                    'details': f'Ethereum address found: {address}',
                    'severity': 'Medium',
                    'confidence': 0.90,
                    'context': line.strip()[:100]
                })

        return findings

    def _extract_private_keys(self, file_path, content):
        """Extract private keys."""
        findings = []

        if self.private_key_pattern.search(content):
            # Find line number
            lines = content.split('\n')
            for line_num, line in enumerate(lines, 1):
                if self.private_key_pattern.search(line):
                    findings.append({
                        'type': 'Private Key',
                        'category': 'OSINT',
                        'file': file_path,
                        'line': line_num,
                        'value': 'PRIVATE KEY DETECTED',
                        'details': 'Private key found in source code',
                        'severity': 'Critical',
                        'confidence': 1.0,
                        'context': 'REDACTED FOR SECURITY',
                        'recommendation': 'Remove private key immediately and rotate credentials'
                    })
                    break

        return findings

    def _extract_names(self, file_path, content):
        """Extract person names (basic pattern)."""
        findings = []
        lines = content.split('\n')

        # Only extract from certain file types (HTML, markdown, etc.)
        if not any(file_path.endswith(ext) for ext in ['.html', '.md', '.txt', '.rst']):
            return findings

        for line_num, line in enumerate(lines, 1):
            matches = self.name_pattern.findall(line)
            for name in matches:
                # Skip common false positives
                if any(word in name for word in ['United States', 'New York', 'South Carolina']):
                    continue

                findings.append({
                    'type': 'Person Name (Potential)',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': name,
                    'details': f'Potential person name found: {name}',
                    'severity': 'Info',
                    'confidence': 0.60,  # Lower confidence for names
                    'context': line.strip()[:100]
                })

        return findings

    def _extract_addresses(self, file_path, content):
        """Extract physical addresses."""
        findings = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            matches = self.address_pattern.findall(line)
            for address in matches:
                findings.append({
                    'type': 'Physical Address (Potential)',
                    'category': 'OSINT',
                    'file': file_path,
                    'line': line_num,
                    'value': address,
                    'details': f'Potential physical address found: {address}',
                    'severity': 'Info',
                    'confidence': 0.70,
                    'context': line.strip()[:100]
                })

        return findings
