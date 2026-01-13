"""
Verification Pipeline

Multi-stage pipeline to reduce false positives and verify findings.
"""

__all__ = ['VerificationPipeline', 'ContextVerifier', 'ReachabilityVerifier',
           'ActiveVerifier', 'ConfidenceCalculator']
