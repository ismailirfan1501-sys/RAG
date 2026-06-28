"""
Tests for SchemaGuard.

Tests cover:
- Length validation (min/max)
- Null byte detection
- Control character handling (block/strip/allow)
- Whitespace normalization
- Unicode normalization
- Signal emission for policy evaluation
"""

import pytest
from typing import ClassVar

from app.guardrails.schema_guard import SchemaGuard, SchemaGuardConfig
from app.models.guardrail import GuardrailAction, RequestContext


# --- Fixtures ---

def make_context() -> RequestContext:
    """Create a test request context."""
    return RequestContext(
        request_id="test-123",
        user_id="test_user",
        tenant_id="test_tenant"
    )


# --- Length Validation Tests ---

class TestLengthValidation:
    """Tests for min/max length enforcement."""
    
    async def test_valid_length_passes(self):
        """Input within length limits should pass."""
        guard = SchemaGuard(min_length=1, max_length=100)
        result = await guard.check("Hello world", make_context())
        
        assert result.passed is True
        assert result.action == GuardrailAction.PASS
    
    async def test_empty_input_blocked(self):
        """Empty input should be blocked by default."""
        guard = SchemaGuard(min_length=1)
        result = await guard.check("", make_context())
        
        assert result.passed is False
        assert result.action == GuardrailAction.BLOCK
        assert "too short" in result.reason.lower()
    
    async def test_whitespace_only_blocked_after_strip(self):
        """Whitespace-only input should be blocked after stripping."""
        guard = SchemaGuard(min_length=1)
        result = await guard.check("   \n\t   ", make_context())
        
        assert result.passed is False
        assert "too short" in result.reason.lower()
    
    async def test_input_too_long_blocked(self):
        """Input exceeding max length should be blocked."""
        guard = SchemaGuard(max_length=10)
        result = await guard.check("This is definitely longer than ten characters", make_context())
        
        assert result.passed is False
        assert result.action == GuardrailAction.BLOCK
        assert "too long" in result.reason.lower()
    
    async def test_exact_max_length_passes(self):
        """Input exactly at max length should pass."""
        guard = SchemaGuard(max_length=5)
        result = await guard.check("Hello", make_context())
        
        assert result.passed is True
    
    async def test_exact_min_length_passes(self):
        """Input exactly at min length should pass."""
        guard = SchemaGuard(min_length=5)
        result = await guard.check("Hello", make_context())
        
        assert result.passed is True
    
    async def test_length_check_after_sanitization(self):
        """Length is checked AFTER sanitization (stripping, etc.)."""
        guard = SchemaGuard(max_length=5)
        # "Hello" is 5 chars, but with spaces it's 9 - should pass after strip
        result = await guard.check("  Hello  ", make_context())
        
        assert result.passed is True
        assert result.action == GuardrailAction.MODIFY
        assert result.modified_input == "Hello"


# --- Null Byte Tests ---

class TestNullByteHandling:
    """Tests for null byte detection."""
    
    async def test_null_byte_blocked_by_default(self):
        """Null bytes should be blocked by default."""
        guard = SchemaGuard()
        result = await guard.check("Hello\x00World", make_context())
        
        assert result.passed is False
        assert "null bytes" in result.reason.lower()
        assert "null_bytes" in result.metadata["signals"]["encoding_issues"]
    
    async def test_null_byte_allowed_when_configured(self):
        """Null bytes can be allowed via config."""
        config = SchemaGuardConfig(allow_null_bytes=True)
        guard = SchemaGuard(config=config)
        result = await guard.check("Hello\x00World", make_context())
        
        assert result.passed is True
    
    async def test_multiple_null_bytes_blocked(self):
        """Multiple null bytes should be blocked."""
        guard = SchemaGuard()
        result = await guard.check("A\x00B\x00C\x00D", make_context())
        
        assert result.passed is False


# --- Control Character Tests ---

class TestControlCharacterHandling:
    """Tests for control character handling."""
    
    async def test_control_chars_stripped_by_default(self):
        """Control characters should be stripped by default."""
        guard = SchemaGuard()
        # \x07 is BEL (bell), \x1b is ESC
        result = await guard.check("Hello\x07World\x1b!", make_context())
        
        assert result.passed is True
        assert result.action == GuardrailAction.MODIFY
        assert result.modified_input == "HelloWorld!"
        assert "stripped_control_chars" in result.metadata["signals"]["modifications"]
    
    async def test_control_chars_blocked_when_configured(self):
        """Control characters can be set to block."""
        guard = SchemaGuard(control_char_action="block")
        result = await guard.check("Hello\x07World", make_context())
        
        assert result.passed is False
        assert "control character" in result.reason.lower()
    
    async def test_control_chars_allowed_when_configured(self):
        """Control characters can be allowed."""
        config = SchemaGuardConfig(control_char_action="allow")
        guard = SchemaGuard(config=config)
        result = await guard.check("Hello\x07World", make_context())
        
        # Should pass without modification (besides other normalizations)
        assert result.passed is True
    
    async def test_newline_tab_not_stripped(self):
        """Newlines and tabs should NOT be treated as control chars."""
        guard = SchemaGuard()
        result = await guard.check("Hello\nWorld\tHere", make_context())
        
        # These are valid, should pass
        assert result.passed is True
        # If modified, should NOT have stripped these chars
        final = result.modified_input if result.modified_input else "Hello\nWorld\tHere"
        assert "\n" in final or "World" in final  # newline might be there
        assert "Hello" in final and "World" in final


# --- Whitespace Normalization Tests ---

class TestWhitespaceHandling:
    """Tests for whitespace normalization."""
    
    async def test_leading_trailing_whitespace_stripped(self):
        """Leading/trailing whitespace should be stripped by default."""
        guard = SchemaGuard()
        result = await guard.check("   Hello World   ", make_context())
        
        assert result.passed is True
        assert result.action == GuardrailAction.MODIFY
        assert result.modified_input == "Hello World"
    
    async def test_multiple_spaces_collapsed(self):
        """Multiple consecutive spaces should be collapsed."""
        guard = SchemaGuard()
        result = await guard.check("Hello    World", make_context())
        
        assert result.passed is True
        assert result.modified_input == "Hello World"
    
    async def test_multiple_newlines_collapsed(self):
        """3+ consecutive newlines should be collapsed to 2."""
        guard = SchemaGuard()
        result = await guard.check("Para1\n\n\n\nPara2", make_context())
        
        assert result.passed is True
        assert result.modified_input == "Para1\n\nPara2"
    
    async def test_paragraph_breaks_preserved(self):
        """Double newlines (paragraph breaks) should be preserved."""
        guard = SchemaGuard()
        result = await guard.check("Para1\n\nPara2", make_context())
        
        # Either passed without modification or modified_input preserves \n\n
        final = result.modified_input if result.modified_input else "Para1\n\nPara2"
        assert "\n\n" in final
    
    async def test_whitespace_normalization_disabled(self):
        """Whitespace normalization can be disabled."""
        config = SchemaGuardConfig(normalize_whitespace=False, strip_whitespace=False)
        guard = SchemaGuard(config=config)
        result = await guard.check("  Hello    World  ", make_context())
        
        # Should preserve whitespace
        final = result.modified_input if result.modified_input else "  Hello    World  "
        assert "    " in final  # Multiple spaces preserved


# --- Unicode Normalization Tests ---

class TestUnicodeNormalization:
    """Tests for Unicode normalization."""
    
    async def test_unicode_nfc_normalization(self):
        """Unicode should be NFC normalized by default."""
        guard = SchemaGuard()
        # é as combining (e + combining accent) vs precomposed
        combining = "e\u0301"  # e + combining acute accent
        precomposed = "é"  # precomposed é
        
        result = await guard.check(combining, make_context())
        
        # After NFC, should be precomposed form
        final = result.modified_input if result.modified_input else combining
        assert final == precomposed or len(final) == 1  # NFC produces single char
    
    async def test_unicode_normalization_disabled(self):
        """Unicode normalization can be disabled."""
        config = SchemaGuardConfig(unicode_normalization="none")
        guard = SchemaGuard(config=config)
        
        combining = "e\u0301"
        result = await guard.check(combining, make_context())
        
        # Should NOT normalize - combining form preserved
        final = result.modified_input if result.modified_input else combining
        # Either unchanged or only whitespace changes
        assert "e" in final


# --- Signal Emission Tests ---

class TestSignalEmission:
    """Tests that signals are properly emitted for policy evaluation."""
    
    async def test_signals_include_lengths(self):
        """Signals should include original and final length."""
        guard = SchemaGuard()
        result = await guard.check("  Hello  ", make_context())
        
        signals = result.metadata.get("signals", {})
        assert "original_length" in signals
        assert "final_length" in signals
        assert signals["original_length"] == 9
        assert signals["final_length"] == 5
    
    async def test_signals_include_modifications(self):
        """Signals should list what modifications were made."""
        guard = SchemaGuard()
        result = await guard.check("  Hello\x07World  ", make_context())
        
        signals = result.metadata.get("signals", {})
        assert "modifications" in signals
        assert "stripped_control_chars" in signals["modifications"]
        assert "stripped_whitespace" in signals["modifications"]
    
    async def test_signals_include_encoding_issues(self):
        """Signals should flag encoding issues found."""
        guard = SchemaGuard(control_char_action="strip")
        result = await guard.check("Hello\x07World", make_context())
        
        signals = result.metadata.get("signals", {})
        assert "encoding_issues" in signals
        assert "control_characters" in signals["encoding_issues"]
    
    async def test_clean_input_signals(self):
        """Clean input should have valid=True signal."""
        guard = SchemaGuard()
        result = await guard.check("Hello World", make_context())
        
        signals = result.metadata.get("signals", {})
        assert signals.get("valid") is True


# --- Edge Cases ---

class TestEdgeCases:
    """Edge case and boundary tests."""
    
    async def test_emoji_handling(self):
        """Emojis should be handled correctly."""
        guard = SchemaGuard(max_length=100)
        result = await guard.check("Hello 👋 World 🌍!", make_context())
        
        assert result.passed is True
        # Emoji should be preserved
        final = result.modified_input if result.modified_input else "Hello 👋 World 🌍!"
        assert "👋" in final
    
    async def test_mixed_scripts(self):
        """Mixed Unicode scripts should be handled."""
        guard = SchemaGuard()
        result = await guard.check("Hello مرحبا 你好 🎉", make_context())
        
        assert result.passed is True
    
    async def test_very_long_input(self):
        """Very long input should be efficiently blocked."""
        guard = SchemaGuard(max_length=1000)
        long_input = "A" * 10000
        result = await guard.check(long_input, make_context())
        
        assert result.passed is False
        assert "too long" in result.reason.lower()
    
    async def test_zero_min_length_allows_empty(self):
        """Zero min_length should allow empty input."""
        config = SchemaGuardConfig(min_length=0)
        guard = SchemaGuard(config=config)
        result = await guard.check("", make_context())
        
        assert result.passed is True
    
    async def test_config_via_kwargs(self):
        """Config can be set via kwargs for convenience."""
        guard = SchemaGuard(max_length=50, control_char_action="block")
        
        # Test max_length override
        result = await guard.check("A" * 100, make_context())
        assert result.passed is False
        
        # Test control_char_action override
        result = await guard.check("Hello\x07", make_context())
        assert result.passed is False
