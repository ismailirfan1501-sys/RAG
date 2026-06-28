"""
Schema Guard - Input structure and format validation.

This is the first guardrail in the pipeline. It handles:
- Length validation (min/max)
- Encoding validation (UTF-8, no null bytes)
- Control character detection/stripping
- Whitespace normalization

Design: Fast, deterministic, no external dependencies.
All checks are O(n) where n = input length.

This guard can BLOCK (invalid input) or MODIFY (sanitized input).
"""

import re
import unicodedata
from typing import ClassVar, Literal

from pydantic import BaseModel, Field

from app.guardrails.base import SyncGuardrail
from app.models.guardrail import GuardrailResult, RequestContext


class SchemaGuardConfig(BaseModel):
    """Configuration for SchemaGuard."""
    
    # Length limits
    min_length: int = Field(default=1, ge=0, description="Minimum input length")
    max_length: int = Field(default=4000, ge=1, description="Maximum input length")
    
    # Encoding settings
    allow_null_bytes: bool = Field(default=False, description="Allow null bytes in input")
    
    # Control character handling
    control_char_action: Literal["block", "strip", "allow"] = Field(
        default="strip",
        description="Action for control characters (except newline, tab)"
    )
    
    # Whitespace handling
    normalize_whitespace: bool = Field(
        default=True,
        description="Collapse multiple spaces/newlines into single"
    )
    strip_whitespace: bool = Field(
        default=True,
        description="Strip leading/trailing whitespace"
    )
    
    # Unicode normalization
    unicode_normalization: Literal["NFC", "NFD", "NFKC", "NFKD", "none"] = Field(
        default="NFC",
        description="Unicode normalization form (NFC recommended for consistency)"
    )


class SchemaGuard(SyncGuardrail):
    """
    Validates input structure and format.
    
    This guard is intentionally simple and fast. It catches:
    - Oversized inputs (token bombing, cost attacks)
    - Empty inputs (waste of resources)
    - Encoding attacks (null bytes, control chars)
    - Inconsistent whitespace
    
    Example:
        guard = SchemaGuard(max_length=4000)
        result = await guard.check("user input", context)
        
        # With custom config
        guard = SchemaGuard(config=SchemaGuardConfig(
            max_length=8000,
            control_char_action="block"
        ))
    """
    
    name: ClassVar[str] = "schema_guard"
    description: ClassVar[str] = "Validates input length, encoding, and structure"
    can_modify: ClassVar[bool] = True
    default_timeout_ms: ClassVar[float] = 50.0  # Very fast, pure CPU
    
    # Regex for control characters (excluding tab, newline, carriage return)
    # Control chars: U+0000-U+001F and U+007F-U+009F, except \t \n \r
    _CONTROL_CHAR_PATTERN = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]')
    
    # Regex for collapsing whitespace
    _MULTI_SPACE_PATTERN = re.compile(r'[ \t]+')
    _MULTI_NEWLINE_PATTERN = re.compile(r'\n{3,}')
    
    def __init__(
        self,
        config: SchemaGuardConfig | None = None,
        *,
        # Convenience kwargs for common settings
        min_length: int | None = None,
        max_length: int | None = None,
        control_char_action: Literal["block", "strip", "allow"] | None = None,
    ):
        """
        Initialize SchemaGuard.
        
        Args:
            config: Full configuration object
            min_length: Override config.min_length
            max_length: Override config.max_length
            control_char_action: Override config.control_char_action
        """
        self.config = config or SchemaGuardConfig()
        
        # Apply convenience overrides
        if min_length is not None or max_length is not None or control_char_action is not None:
            self.config = SchemaGuardConfig(
                min_length=min_length if min_length is not None else self.config.min_length,
                max_length=max_length if max_length is not None else self.config.max_length,
                control_char_action=control_char_action if control_char_action is not None else self.config.control_char_action,
                allow_null_bytes=self.config.allow_null_bytes,
                normalize_whitespace=self.config.normalize_whitespace,
                strip_whitespace=self.config.strip_whitespace,
                unicode_normalization=self.config.unicode_normalization,
            )
    
    def check_sync(
        self,
        input_text: str,
        context: RequestContext
    ) -> GuardrailResult:
        """
        Validate input against schema rules.
        
        Checks are run in order of:
        1. Null byte check (security)
        2. Control character check (security)
        3. Length check (resource protection)
        4. Sanitization if needed (normalization)
        """
        original_input = input_text
        modified = False
        modifications: list[str] = []
        signals: dict = {
            "original_length": len(input_text),
            "encoding_issues": [],
            "modifications": [],
        }
        
        # --- Check 1: Null bytes ---
        if not self.config.allow_null_bytes and '\x00' in input_text:
            signals["encoding_issues"].append("null_bytes")
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason="Input contains null bytes",
                metadata={"signals": signals}
            )
        
        # --- Check 2: Control characters ---
        control_chars_found = self._CONTROL_CHAR_PATTERN.findall(input_text)
        if control_chars_found:
            signals["encoding_issues"].append("control_characters")
            signals["control_chars_count"] = len(control_chars_found)
            
            if self.config.control_char_action == "block":
                return GuardrailResult.blocked_result(
                    guardrail_name=self.name,
                    reason=f"Input contains {len(control_chars_found)} control character(s)",
                    metadata={"signals": signals}
                )
            elif self.config.control_char_action == "strip":
                input_text = self._CONTROL_CHAR_PATTERN.sub('', input_text)
                modified = True
                modifications.append("stripped_control_chars")
        
        # --- Check 3: Unicode normalization ---
        if self.config.unicode_normalization != "none":
            normalized = unicodedata.normalize(self.config.unicode_normalization, input_text)
            if normalized != input_text:
                input_text = normalized
                modified = True
                modifications.append(f"unicode_{self.config.unicode_normalization.lower()}")
        
        # --- Check 4: Whitespace handling ---
        if self.config.strip_whitespace:
            stripped = input_text.strip()
            if stripped != input_text:
                input_text = stripped
                modified = True
                modifications.append("stripped_whitespace")
        
        if self.config.normalize_whitespace:
            # Collapse multiple spaces/tabs into single space
            normalized = self._MULTI_SPACE_PATTERN.sub(' ', input_text)
            # Collapse 3+ newlines into 2 (preserve paragraph breaks)
            normalized = self._MULTI_NEWLINE_PATTERN.sub('\n\n', normalized)
            if normalized != input_text:
                input_text = normalized
                modified = True
                modifications.append("normalized_whitespace")
        
        # --- Check 5: Length validation (after sanitization) ---
        final_length = len(input_text)
        signals["final_length"] = final_length
        
        if final_length < self.config.min_length:
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason=f"Input too short: {final_length} < {self.config.min_length} characters",
                metadata={"signals": signals}
            )
        
        if final_length > self.config.max_length:
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason=f"Input too long: {final_length} > {self.config.max_length} characters",
                metadata={"signals": signals}
            )
        
        # --- Build result ---
        signals["modifications"] = modifications
        signals["valid"] = True
        
        if modified:
            return GuardrailResult.modified_result(
                guardrail_name=self.name,
                modified_input=input_text,
                reason=f"Input sanitized: {', '.join(modifications)}",
                metadata={"signals": signals}
            )
        
        return GuardrailResult.passed_result(
            guardrail_name=self.name,
            metadata={"signals": signals}
        )
