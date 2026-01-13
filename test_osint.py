#!/usr/bin/env python3
"""
OSINT Intelligence Test Suite

Tests the OSINT extraction capabilities.
"""

import sys
import os
import tempfile

# Add project to path
sys.path.insert(0, os.path.dirname(__file__))

from detections.osint_intelligence import OSINTIntelligencePlugin


# Test data
TEST_CODE_SAMPLES = {
    'emails': '''
    Contact us at: support@company.com
    Admin email: admin@example.org
    Sales: sales@business.net
    ''',

    'phones': '''
    Call us: (555) 123-4567
    International: +1-555-987-6543
    Alternate: 555.111.2222
    Office: 555-444-3333
    ''',

    'api_keys': '''
    # AWS Credentials
    AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
    AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

    # GitHub Token
    GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuv"

    # Slack Webhook
    SLACK_WEBHOOK = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"

    # Google API Key
    GOOGLE_API_KEY = "AIzaSyDdI0hCZtE6vySjMm-WEfRq3CPzqKqqsHI"
    ''',

    'credentials': '''
    # Hardcoded password (bad!)
    password = "SuperSecret123!"

    # API secret
    api_secret = "my-secret-key-value-12345"

    # Database URL with credentials
    db_url = "postgresql://user:pass123@localhost/db"
    ''',

    'ips': '''
    Server IP: 192.168.1.100
    Public IP: 203.0.113.42
    IPv6: 2001:0db8:85a3:0000:0000:8a2e:0370:7334
    ''',

    'social': '''
    Follow us on Twitter: @company_official
    GitHub: github.com/awesome-project
    LinkedIn: linkedin.com/in/john-doe
    Instagram: instagram.com/brand_account
    ''',

    'pii': '''
    SSN: 123-45-6789
    Credit Card: 4532-1234-5678-9010
    Zip Code: 90210
    ''',

    'crypto': '''
    Bitcoin: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
    Ethereum: 0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb
    ''',

    'urls': '''
    Website: https://www.example.com
    API: https://api.service.com/v1/endpoint
    Docs: http://docs.example.org/guide
    ''',

    'names_addresses': '''
    Contact: John Smith
    Team Member: Jane Doe Johnson
    Office: 123 Main Street, Building A
    Address: 456 Oak Avenue, Suite 100
    '''
}


def test_email_extraction():
    """Test email address extraction."""
    print("\n" + "="*60)
    print("TEST: Email Extraction")
    print("="*60)

    plugin = OSINTIntelligencePlugin()
    findings = plugin.analyze('test.py', TEST_CODE_SAMPLES['emails'])

    emails = [f for f in findings if f['type'] == 'Email Address']

    print(f"\nFound {len(emails)} email(s):")
    for email in emails:
        print(f"  • {email['value']} (line {email['line']})")

    assert len(emails) >= 2, f"Expected at least 2 emails, found {len(emails)}"
    print("✓ Email extraction test passed")
    return True


def test_phone_extraction():
    """Test phone number extraction."""
    print("\n" + "="*60)
    print("TEST: Phone Number Extraction")
    print("="*60)

    plugin = OSINTIntelligencePlugin()
    findings = plugin.analyze('test.py', TEST_CODE_SAMPLES['phones'])

    phones = [f for f in findings if f['type'] == 'Phone Number']

    print(f"\nFound {len(phones)} phone number(s):")
    for phone in phones:
        print(f"  • {phone['value']} ({phone['format']})")

    assert len(phones) >= 3, f"Expected at least 3 phones, found {len(phones)}"
    print("✓ Phone number extraction test passed")
    return True


def test_api_key_extraction():
    """Test API key and token extraction."""
    print("\n" + "="*60)
    print("TEST: API Key/Token Extraction")
    print("="*60)

    plugin = OSINTIntelligencePlugin()
    findings = plugin.analyze('test.py', TEST_CODE_SAMPLES['api_keys'])

    api_keys = [f for f in findings if f['type'] == 'API Key/Token']

    print(f"\nFound {len(api_keys)} API key(s)/token(s):")
    for key in api_keys:
        print(f"  • {key['key_type']}: {key['value']} (MASKED)")
        print(f"    Severity: {key['severity']}")

    assert len(api_keys) >= 3, f"Expected at least 3 API keys, found {len(api_keys)}"
    print("✓ API key extraction test passed")
    return True


def test_credential_extraction():
    """Test credential extraction."""
    print("\n" + "="*60)
    print("TEST: Credential Extraction")
    print("="*60)

    plugin = OSINTIntelligencePlugin()
    findings = plugin.analyze('test.py', TEST_CODE_SAMPLES['credentials'])

    creds = [f for f in findings if f['type'] == 'Potential Credential']

    print(f"\nFound {len(creds)} potential credential(s):")
    for cred in creds:
        print(f"  • {cred['credential_type']}: {cred['value']}")
        print(f"    Severity: {cred['severity']}")

    assert len(creds) >= 2, f"Expected at least 2 credentials, found {len(creds)}"
    print("✓ Credential extraction test passed")
    return True


def test_ip_extraction():
    """Test IP address extraction."""
    print("\n" + "="*60)
    print("TEST: IP Address Extraction")
    print("="*60)

    plugin = OSINTIntelligencePlugin()
    findings = plugin.analyze('test.py', TEST_CODE_SAMPLES['ips'])

    ips = [f for f in findings if 'IP Address' in f['type']]

    print(f"\nFound {len(ips)} IP address(es):")
    for ip in ips:
        print(f"  • {ip['value']} ({ip['type']})")

    assert len(ips) >= 1, f"Expected at least 1 IP, found {len(ips)}"
    print("✓ IP address extraction test passed")
    return True


def test_social_media_extraction():
    """Test social media handle extraction."""
    print("\n" + "="*60)
    print("TEST: Social Media Handle Extraction")
    print("="*60)

    plugin = OSINTIntelligencePlugin()
    findings = plugin.analyze('test.html', TEST_CODE_SAMPLES['social'])

    social = [f for f in findings if 'Social Media' in f['type']]

    print(f"\nFound {len(social)} social media handle(s):")
    for handle in social:
        print(f"  • {handle['platform']}: {handle['value']}")

    assert len(social) >= 2, f"Expected at least 2 handles, found {len(social)}"
    print("✓ Social media extraction test passed")
    return True


def test_pii_extraction():
    """Test PII extraction (SSN, credit cards)."""
    print("\n" + "="*60)
    print("TEST: PII Extraction (SSN, Credit Cards)")
    print("="*60)

    plugin = OSINTIntelligencePlugin()
    findings = plugin.analyze('test.py', TEST_CODE_SAMPLES['pii'])

    pii = [f for f in findings if f['type'] in ['SSN (Potential)', 'Credit Card (Potential)', 'Zip Code']]

    print(f"\nFound {len(pii)} PII item(s):")
    for item in pii:
        print(f"  • {item['type']}: {item['value']}")
        print(f"    Severity: {item['severity']}")

    assert len(pii) >= 2, f"Expected at least 2 PII items, found {len(pii)}"
    print("✓ PII extraction test passed")
    return True


def test_crypto_extraction():
    """Test cryptocurrency address extraction."""
    print("\n" + "="*60)
    print("TEST: Cryptocurrency Address Extraction")
    print("="*60)

    plugin = OSINTIntelligencePlugin()
    findings = plugin.analyze('test.py', TEST_CODE_SAMPLES['crypto'])

    crypto = [f for f in findings if 'Address' in f['type'] and ('Bitcoin' in f['type'] or 'Ethereum' in f['type'])]

    print(f"\nFound {len(crypto)} cryptocurrency address(es):")
    for addr in crypto:
        print(f"  • {addr['type']}: {addr['value'][:20]}...")

    assert len(crypto) >= 1, f"Expected at least 1 crypto address, found {len(crypto)}"
    print("✓ Cryptocurrency extraction test passed")
    return True


def test_url_extraction():
    """Test URL extraction."""
    print("\n" + "="*60)
    print("TEST: URL Extraction")
    print("="*60)

    plugin = OSINTIntelligencePlugin()
    findings = plugin.analyze('test.py', TEST_CODE_SAMPLES['urls'])

    urls = [f for f in findings if f['type'] == 'URL']

    print(f"\nFound {len(urls)} URL(s):")
    for url in urls:
        print(f"  • {url['value']}")

    assert len(urls) >= 2, f"Expected at least 2 URLs, found {len(urls)}"
    print("✓ URL extraction test passed")
    return True


def test_comprehensive():
    """Test comprehensive extraction from mixed content."""
    print("\n" + "="*60)
    print("TEST: Comprehensive Extraction")
    print("="*60)

    plugin = OSINTIntelligencePlugin()

    # Create mixed content
    mixed_content = '''
    # Contact Information
    Email: contact@company.com
    Phone: (555) 123-4567
    Website: https://www.company.com

    # API Configuration
    API_KEY = "AKIAIOSFODNN7EXAMPLE"
    password = "secret123"

    # Server Details
    Server IP: 203.0.113.42
    Bitcoin Wallet: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
    '''

    findings = plugin.analyze('config.py', mixed_content)

    # Group by category
    by_type = {}
    for finding in findings:
        ftype = finding['type']
        if ftype not in by_type:
            by_type[ftype] = []
        by_type[ftype].append(finding)

    print(f"\nFound {len(findings)} total items across {len(by_type)} types:")
    for ftype, items in sorted(by_type.items()):
        print(f"  • {ftype}: {len(items)}")

    assert len(findings) >= 5, f"Expected at least 5 findings, found {len(findings)}"
    print("✓ Comprehensive extraction test passed")
    return True


def run_all_tests():
    """Run all OSINT tests."""
    print("\n╔" + "="*58 + "╗")
    print("║" + " "*18 + "OSINT Test Suite" + " "*24 + "║")
    print("╚" + "="*58 + "╝")

    tests = [
        ("Email Extraction", test_email_extraction),
        ("Phone Extraction", test_phone_extraction),
        ("API Key Extraction", test_api_key_extraction),
        ("Credential Extraction", test_credential_extraction),
        ("IP Address Extraction", test_ip_extraction),
        ("Social Media Extraction", test_social_media_extraction),
        ("PII Extraction", test_pii_extraction),
        ("Cryptocurrency Extraction", test_crypto_extraction),
        ("URL Extraction", test_url_extraction),
        ("Comprehensive Extraction", test_comprehensive),
    ]

    passed = 0
    failed = 0
    errors = []

    for test_name, test_func in tests:
        try:
            result = test_func()
            if result:
                passed += 1
            else:
                failed += 1
                errors.append(f"{test_name}: Test returned False")
        except AssertionError as e:
            failed += 1
            errors.append(f"{test_name}: {str(e)}")
            print(f"\n❌ {test_name} FAILED: {e}")
        except Exception as e:
            failed += 1
            errors.append(f"{test_name}: {str(e)}")
            print(f"\n❌ {test_name} ERROR: {e}")
            import traceback
            traceback.print_exc()

    # Final summary
    print("\n╔" + "="*58 + "╗")
    print("║" + " "*21 + "Test Summary" + " "*25 + "║")
    print("╚" + "="*58 + "╝")
    print(f"\nTotal tests: {passed + failed}")
    print(f"✅ Passed: {passed}")
    print(f"❌ Failed: {failed}")

    if errors:
        print("\nErrors:")
        for error in errors:
            print(f"  - {error}")

    if failed == 0:
        print("\n🎉 All OSINT tests passed!")
        return 0
    else:
        print(f"\n⚠️  {failed} test(s) failed")
        return 1


if __name__ == "__main__":
    sys.exit(run_all_tests())
