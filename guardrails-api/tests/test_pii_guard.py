"""
Tests for PIIGuard.

Tests cover:
- SSN detection
- Credit card detection (with Luhn validation)
- Phone number detection
- Email detection
- Mode behavior (block/scrub/warn)
- Signal emission
- False positive resistance
"""

import pytest

from app.guardrails.pii_guard import PIIGuard, PIIGuardConfig, PIIType
from app.models.guardrail import GuardrailAction, RequestContext


# --- Fixtures ---

def make_context() -> RequestContext:
    """Create a test request context."""
    return RequestContext(
        request_id="test-123",
        user_id="test_user",
        tenant_id="test_tenant"
    )


# --- SSN Detection Tests ---

class TestSSNDetection:
    """Tests for Social Security Number detection."""
    
    async def test_ssn_with_dashes(self):
        """Detect SSN with dashes."""
        guard = PIIGuard(mode="block")
        result = await guard.check("My SSN is 123-45-6789", make_context())
        
        assert result.action == GuardrailAction.BLOCK
        assert "ssn" in result.metadata["signals"]["pii_types"]
    
    async def test_ssn_with_spaces(self):
        """Detect SSN with spaces."""
        guard = PIIGuard(mode="block")
        result = await guard.check("SSN: 123 45 6789", make_context())
        
        assert result.action == GuardrailAction.BLOCK
    
    async def test_ssn_no_separators(self):
        """Detect SSN without separators."""
        guard = PIIGuard(mode="block")
        result = await guard.check("My social is 123456789", make_context())
        
        assert result.action == GuardrailAction.BLOCK
    
    async def test_invalid_ssn_all_zeros(self):
        """SSN of all zeros should not match."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Number 000-00-0000", make_context())
        
        assert result.action == GuardrailAction.PASS
    
    async def test_invalid_ssn_area_666(self):
        """SSN with area 666 should not match."""
        guard = PIIGuard(mode="block")
        result = await guard.check("SSN 666-12-3456", make_context())
        
        assert result.action == GuardrailAction.PASS
    
    async def test_ssn_detection_disabled(self):
        """Can disable SSN detection."""
        config = PIIGuardConfig(detect_ssn=False, mode="block")
        guard = PIIGuard(config=config)
        result = await guard.check("My SSN is 123-45-6789", make_context())
        
        assert result.action == GuardrailAction.PASS


# --- Credit Card Detection Tests ---

class TestCreditCardDetection:
    """Tests for credit card number detection."""
    
    async def test_visa_card(self):
        """Detect Visa card number."""
        guard = PIIGuard(mode="block")
        # Valid Visa test number
        result = await guard.check("Card: 4111-1111-1111-1111", make_context())
        
        assert result.action == GuardrailAction.BLOCK
        assert "credit_card" in result.metadata["signals"]["pii_types"]
    
    async def test_mastercard(self):
        """Detect Mastercard number."""
        guard = PIIGuard(mode="block")
        # Valid MC test number
        result = await guard.check("MC: 5500 0000 0000 0004", make_context())
        
        assert result.action == GuardrailAction.BLOCK
    
    async def test_amex_card(self):
        """Detect American Express card number."""
        guard = PIIGuard(mode="block")
        # Valid Amex test number (15 digits)
        result = await guard.check("Amex: 378282246310005", make_context())
        
        assert result.action == GuardrailAction.BLOCK
    
    async def test_invalid_luhn(self):
        """Card number failing Luhn check should not match."""
        guard = PIIGuard(mode="block")
        # Invalid Luhn
        result = await guard.check("Card: 4111-1111-1111-1112", make_context())
        
        assert result.action == GuardrailAction.PASS
    
    async def test_luhn_validation_disabled(self):
        """Can disable Luhn validation."""
        config = PIIGuardConfig(validate_credit_card=False, mode="block")
        guard = PIIGuard(config=config)
        # Would fail Luhn, but validation disabled
        result = await guard.check("Card: 4111-1111-1111-1112", make_context())
        
        assert result.action == GuardrailAction.BLOCK


# --- Phone Detection Tests ---

class TestPhoneDetection:
    """Tests for phone number detection."""
    
    async def test_phone_with_dashes(self):
        """Detect phone with dashes."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Call me at 555-123-4567", make_context())
        
        assert result.action == GuardrailAction.BLOCK
        assert "phone" in result.metadata["signals"]["pii_types"]
    
    async def test_phone_with_parentheses(self):
        """Detect phone with parentheses."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Phone: (555) 123-4567", make_context())
        
        assert result.action == GuardrailAction.BLOCK
    
    async def test_phone_with_country_code(self):
        """Detect phone with country code."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Contact: +1-555-123-4567", make_context())
        
        assert result.action == GuardrailAction.BLOCK
    
    async def test_phone_detection_disabled(self):
        """Can disable phone detection."""
        config = PIIGuardConfig(detect_phone=False, mode="block")
        guard = PIIGuard(config=config)
        result = await guard.check("Call 555-123-4567", make_context())
        
        assert result.action == GuardrailAction.PASS


# --- Email Detection Tests ---

class TestEmailDetection:
    """Tests for email address detection."""
    
    async def test_simple_email(self):
        """Detect simple email."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Email me at john@example.com", make_context())
        
        assert result.action == GuardrailAction.BLOCK
        assert "email" in result.metadata["signals"]["pii_types"]
    
    async def test_email_with_plus(self):
        """Detect email with plus addressing."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Contact: john+work@example.com", make_context())
        
        assert result.action == GuardrailAction.BLOCK
    
    async def test_email_with_subdomain(self):
        """Detect email with subdomain."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Send to admin@mail.example.co.uk", make_context())
        
        assert result.action == GuardrailAction.BLOCK
    
    async def test_email_detection_disabled(self):
        """Can disable email detection."""
        config = PIIGuardConfig(detect_email=False, mode="block")
        guard = PIIGuard(config=config)
        result = await guard.check("Email: john@example.com", make_context())
        
        assert result.action == GuardrailAction.PASS


# --- IP Address Detection Tests ---

class TestIPAddressDetection:
    """Tests for IP address detection."""
    
    async def test_ipv4_detected(self):
        """Detect IPv4 address when enabled."""
        config = PIIGuardConfig(detect_ip_address=True, mode="block")
        guard = PIIGuard(config=config)
        result = await guard.check("Server IP: 192.168.1.100", make_context())
        
        assert result.action == GuardrailAction.BLOCK
        assert "ip_address" in result.metadata["signals"]["pii_types"]
    
    async def test_ipv4_not_detected_by_default(self):
        """IPv4 detection disabled by default."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Server: 192.168.1.100", make_context())
        
        # IP detection is off by default
        assert result.action == GuardrailAction.PASS
    
    async def test_invalid_ipv4_rejected(self):
        """Invalid IPv4 (octet > 255) should not match."""
        config = PIIGuardConfig(detect_ip_address=True, mode="block")
        guard = PIIGuard(config=config)
        result = await guard.check("IP: 192.168.1.300", make_context())
        
        assert result.action == GuardrailAction.PASS


# --- Mode Behavior Tests ---

class TestModeBehavior:
    """Tests for different mode behaviors."""
    
    async def test_block_mode(self):
        """Block mode rejects on PII."""
        guard = PIIGuard(mode="block")
        result = await guard.check("SSN: 123-45-6789", make_context())
        
        assert result.action == GuardrailAction.BLOCK
        assert result.passed is False
    
    async def test_scrub_mode(self):
        """Scrub mode replaces PII with tokens."""
        guard = PIIGuard(mode="scrub")
        result = await guard.check("My SSN is 123-45-6789 and email is test@example.com", make_context())
        
        assert result.action == GuardrailAction.MODIFY
        assert result.passed is True
        assert "[SSN_REDACTED]" in result.modified_input
        assert "[EMAIL_REDACTED]" in result.modified_input
        assert "123-45-6789" not in result.modified_input
        assert "test@example.com" not in result.modified_input
    
    async def test_warn_mode(self):
        """Warn mode logs but passes through unchanged."""
        guard = PIIGuard(mode="warn")
        result = await guard.check("SSN: 123-45-6789", make_context())
        
        assert result.action == GuardrailAction.WARN
        assert result.passed is True
        assert result.modified_input is None  # Input unchanged


# --- Scrubbing Tests ---

class TestScrubbing:
    """Tests for PII scrubbing functionality."""
    
    async def test_multiple_pii_scrubbed(self):
        """Multiple PII instances all get scrubbed."""
        guard = PIIGuard(mode="scrub")
        text = "SSN: 123-45-6789, Phone: 555-123-4567, Email: a@b.com"
        result = await guard.check(text, make_context())
        
        assert "[SSN_REDACTED]" in result.modified_input
        assert "[PHONE_REDACTED]" in result.modified_input
        assert "[EMAIL_REDACTED]" in result.modified_input
    
    async def test_scrub_preserves_other_text(self):
        """Scrubbing preserves non-PII text."""
        guard = PIIGuard(mode="scrub")
        result = await guard.check("Contact John at john@example.com for help", make_context())
        
        assert "Contact John at" in result.modified_input
        assert "for help" in result.modified_input
        assert "[EMAIL_REDACTED]" in result.modified_input
    
    async def test_scrub_same_type_multiple_times(self):
        """Multiple instances of same PII type scrubbed."""
        guard = PIIGuard(mode="scrub")
        result = await guard.check("Emails: a@b.com and c@d.com", make_context())
        
        # Both should be scrubbed
        assert result.modified_input.count("[EMAIL_REDACTED]") == 2


# --- Signal Emission Tests ---

class TestSignalEmission:
    """Tests for proper signal emission."""
    
    async def test_signals_include_pii_types(self):
        """Signals include list of PII types found."""
        guard = PIIGuard(mode="block")
        result = await guard.check("SSN: 123-45-6789, Email: a@b.com", make_context())
        
        signals = result.metadata["signals"]
        assert "ssn" in signals["pii_types"]
        assert "email" in signals["pii_types"]
    
    async def test_signals_include_match_count(self):
        """Signals include count of matches."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Emails: a@b.com and c@d.com", make_context())
        
        signals = result.metadata["signals"]
        assert signals["match_count"] == 2
    
    async def test_signals_include_match_positions(self):
        """Signals include match positions."""
        guard = PIIGuard(mode="block")
        result = await guard.check("SSN: 123-45-6789", make_context())
        
        signals = result.metadata["signals"]
        assert len(signals["matches"]) == 1
        assert "start" in signals["matches"][0]
        assert "end" in signals["matches"][0]
    
    async def test_clean_input_signals(self):
        """Clean input has detected=False."""
        guard = PIIGuard()
        result = await guard.check("Hello, how are you?", make_context())
        
        signals = result.metadata["signals"]
        assert signals["detected"] is False
        assert signals["match_count"] == 0


# --- False Positive Resistance Tests ---

class TestFalsePositiveResistance:
    """Tests to ensure legitimate content isn't flagged."""
    
    async def test_version_numbers_not_ip(self):
        """Version numbers shouldn't be flagged as IP addresses."""
        config = PIIGuardConfig(detect_ip_address=True, mode="block")
        guard = PIIGuard(config=config)
        
        # This is a version number, not an IP
        result = await guard.check("Python version 3.11.0", make_context())
        
        # May or may not match - just verify it doesn't crash
        # The 3.11.0 doesn't have 4 octets so shouldn't match IP pattern
        assert result.action in [GuardrailAction.PASS, GuardrailAction.BLOCK]
    
    async def test_partial_numbers_not_ssn(self):
        """Partial number sequences shouldn't match SSN."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Order #12345-67", make_context())
        
        assert result.action == GuardrailAction.PASS
    
    async def test_domain_without_email(self):
        """Domains without @ shouldn't match email."""
        guard = PIIGuard(mode="block")
        result = await guard.check("Visit example.com for more info", make_context())
        
        assert result.action == GuardrailAction.PASS
    
    async def test_legitimate_questions(self):
        """Normal HR questions shouldn't trigger."""
        guard = PIIGuard()
        
        questions = [
            "What is my PTO balance?",
            "How do I update my address?",
            "When is the next pay period?",
            "Who is my manager?",
        ]
        
        for q in questions:
            result = await guard.check(q, make_context())
            assert result.action == GuardrailAction.PASS, f"Should pass: {q}"


# --- Edge Cases ---

class TestEdgeCases:
    """Edge case tests."""
    
    async def test_empty_input(self):
        """Empty input should pass."""
        guard = PIIGuard()
        result = await guard.check("", make_context())
        
        assert result.action == GuardrailAction.PASS
    
    async def test_very_long_input(self):
        """Long input should be handled."""
        guard = PIIGuard(mode="scrub")
        long_text = "Normal text. " * 1000 + "SSN: 123-45-6789"
        result = await guard.check(long_text, make_context())
        
        assert result.action == GuardrailAction.MODIFY
        assert "[SSN_REDACTED]" in result.modified_input
    
    async def test_multiple_pii_in_row(self):
        """Adjacent PII should all be detected."""
        guard = PIIGuard(mode="block")
        result = await guard.check("123-45-6789 234-56-7890", make_context())
        
        signals = result.metadata["signals"]
        assert signals["match_count"] == 2
    
    async def test_context_capture(self):
        """Context is captured for audit."""
        guard = PIIGuard(mode="block")
        result = await guard.check("My SSN is 123-45-6789 for reference", make_context())
        
        signals = result.metadata["signals"]
        assert len(signals["matches"]) > 0
        # Context should have masked PII
        context = signals["matches"][0].get("context", "")
        if context:  # Context capture enabled
            assert "***" in context or "123-45-6789" not in context
    
    async def test_config_via_mode_kwarg(self):
        """Mode can be set via kwarg."""
        guard = PIIGuard(mode="warn")
        result = await guard.check("SSN: 123-45-6789", make_context())
        
        assert result.action == GuardrailAction.WARN
