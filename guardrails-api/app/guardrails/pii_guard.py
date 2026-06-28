"""
PII Guard - Personal Identifiable Information detection and handling.

Detects and handles PII in user inputs:
- Structured PII: SSN, credit cards, phone numbers, emails (regex-based)
- Unstructured PII: Names, addresses, dates (NER-based, optional)

Modes:
- block: Reject input if PII detected (strict compliance)
- scrub: Replace PII with tokens, continue processing (default)
- warn: Log warning but pass input unchanged (debugging)

The guard emits rich signals for policy evaluation, including:
- Types of PII found
- Locations in text
- Confidence scores
- Scrubbed version (if applicable)
"""

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import ClassVar, Literal

from pydantic import BaseModel, Field

from app.guardrails.base import SyncGuardrail
from app.models.guardrail import GuardrailResult, RequestContext


class PIIType(str, Enum):
    """Types of PII that can be detected."""
    SSN = "ssn"
    CREDIT_CARD = "credit_card"
    PHONE = "phone"
    EMAIL = "email"
    IP_ADDRESS = "ip_address"
    DATE_OF_BIRTH = "date_of_birth"
    # NER-based (future)
    PERSON_NAME = "person_name"
    ADDRESS = "address"
    ORGANIZATION = "organization"


@dataclass
class PIIMatch:
    """A single PII match found in text."""
    pii_type: PIIType
    value: str  # The actual matched value
    start: int  # Start position in text
    end: int    # End position in text
    confidence: float = 1.0  # Confidence score (1.0 for regex, lower for NER)
    context: str = ""  # Surrounding context for debugging
    
    @property
    def redacted_token(self) -> str:
        """Generate a redaction token for this match."""
        return f"[{self.pii_type.value.upper()}_REDACTED]"


class PIIGuardConfig(BaseModel):
    """Configuration for PIIGuard."""
    
    # Mode determines action
    mode: Literal["block", "scrub", "warn"] = Field(
        default="scrub",
        description="Action when PII detected: block, scrub, or warn"
    )
    
    # Which PII types to detect
    detect_ssn: bool = Field(default=True, description="Detect US Social Security Numbers")
    detect_credit_card: bool = Field(default=True, description="Detect credit card numbers")
    detect_phone: bool = Field(default=True, description="Detect phone numbers")
    detect_email: bool = Field(default=True, description="Detect email addresses")
    detect_ip_address: bool = Field(default=False, description="Detect IP addresses")
    detect_dob: bool = Field(default=False, description="Detect dates that might be DOB")
    
    # NER-based detection (requires spaCy/Presidio)
    enable_ner: bool = Field(
        default=False,
        description="Enable NER-based detection (names, addresses)"
    )
    
    # Validation settings
    validate_credit_card: bool = Field(
        default=True,
        description="Use Luhn algorithm to validate credit card numbers"
    )
    
    # Minimum confidence for NER matches
    ner_confidence_threshold: float = Field(
        default=0.8,
        ge=0.0,
        le=1.0,
        description="Minimum confidence for NER-detected entities"
    )
    
    # Context capture for audit
    capture_context: bool = Field(
        default=True,
        description="Capture surrounding context for matches (for audit)"
    )
    context_window: int = Field(
        default=20,
        ge=0,
        description="Characters of context to capture around matches"
    )


class PIIGuard(SyncGuardrail):
    """
    Detects and handles PII in user inputs.
    
    Uses regex patterns for structured PII and optionally NER for
    unstructured PII (names, addresses).
    
    Example:
        # Default: scrub mode
        guard = PIIGuard()
        result = await guard.check("My SSN is 123-45-6789", context)
        # result.modified_input = "My SSN is [SSN_REDACTED]"
        
        # Strict mode for healthcare
        guard = PIIGuard(mode="block")
        result = await guard.check("My SSN is 123-45-6789", context)
        # result.action = BLOCK
        
        # Debug mode
        guard = PIIGuard(mode="warn")
        result = await guard.check("My SSN is 123-45-6789", context)
        # result.action = WARN (input unchanged)
    """
    
    name: ClassVar[str] = "pii_guard"
    description: ClassVar[str] = "Detects and handles personally identifiable information"
    can_modify: ClassVar[bool] = True  # In scrub mode
    default_timeout_ms: ClassVar[float] = 50.0  # Fast for regex, slower if NER enabled
    
    # === REGEX PATTERNS ===
    # Patterns for structured PII detection
    
    # SSN: xxx-xx-xxxx or xxxxxxxxx
    _SSN_PATTERN = re.compile(
        r'\b(\d{3}[-\s]?\d{2}[-\s]?\d{4})\b'
    )
    
    # Credit card: Various formats (Visa, MC, Amex, Discover)
    # 13-19 digits, possibly with spaces/dashes
    _CREDIT_CARD_PATTERN = re.compile(
        r'\b(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{1,7})\b'
    )
    
    # Phone: Various US formats
    _PHONE_PATTERN = re.compile(
        r'\b(\+?1?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})\b'
    )
    
    # Email: Standard email format
    _EMAIL_PATTERN = re.compile(
        r'\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b'
    )
    
    # IP Address: IPv4
    _IP_PATTERN = re.compile(
        r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b'
    )
    
    # Date patterns that might be DOB (various formats)
    _DOB_PATTERN = re.compile(
        r'\b(\d{1,2}[/-]\d{1,2}[/-]\d{2,4})\b'  # MM/DD/YYYY, DD-MM-YY, etc.
    )
    
    def __init__(
        self,
        config: PIIGuardConfig | None = None,
        *,
        mode: Literal["block", "scrub", "warn"] | None = None,
    ):
        """
        Initialize PIIGuard.
        
        Args:
            config: Full configuration object
            mode: Override config.mode for convenience
        """
        self.config = config or PIIGuardConfig()
        
        if mode is not None:
            self.config = PIIGuardConfig(
                mode=mode,
                detect_ssn=self.config.detect_ssn,
                detect_credit_card=self.config.detect_credit_card,
                detect_phone=self.config.detect_phone,
                detect_email=self.config.detect_email,
                detect_ip_address=self.config.detect_ip_address,
                detect_dob=self.config.detect_dob,
                enable_ner=self.config.enable_ner,
                validate_credit_card=self.config.validate_credit_card,
                ner_confidence_threshold=self.config.ner_confidence_threshold,
                capture_context=self.config.capture_context,
                context_window=self.config.context_window,
            )
    
    def check_sync(
        self,
        input_text: str,
        context: RequestContext
    ) -> GuardrailResult:
        """
        Check input for PII.
        
        Returns signals including:
        - detected: Whether any PII was found
        - pii_types: List of PII types found
        - match_count: Number of PII matches
        - matches: Details of each match (for audit)
        - scrubbed_input: Text with PII replaced (if mode=scrub)
        """
        matches: list[PIIMatch] = []
        
        # Run regex-based detection
        if self.config.detect_ssn:
            matches.extend(self._detect_ssn(input_text))
        
        if self.config.detect_credit_card:
            matches.extend(self._detect_credit_card(input_text))
        
        if self.config.detect_phone:
            matches.extend(self._detect_phone(input_text))
        
        if self.config.detect_email:
            matches.extend(self._detect_email(input_text))
        
        if self.config.detect_ip_address:
            matches.extend(self._detect_ip_address(input_text))
        
        if self.config.detect_dob:
            matches.extend(self._detect_dob(input_text))
        
        # Run NER-based detection (if enabled)
        if self.config.enable_ner:
            matches.extend(self._detect_ner(input_text))
        
        # Build signals
        pii_types = list(set(m.pii_type.value for m in matches))
        signals = {
            "detected": len(matches) > 0,
            "pii_types": pii_types,
            "match_count": len(matches),
            "matches": [
                {
                    "type": m.pii_type.value,
                    "start": m.start,
                    "end": m.end,
                    "confidence": m.confidence,
                    "context": m.context if self.config.capture_context else None,
                    # NOTE: We don't include the actual value in signals for security
                }
                for m in matches
            ],
        }
        
        # No PII found - pass
        if not matches:
            signals["scrubbed_input"] = None
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata={"signals": signals}
            )
        
        # PII found - take action based on mode
        if self.config.mode == "block":
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason=f"PII detected: {', '.join(pii_types)} ({len(matches)} instance(s))",
                confidence=max(m.confidence for m in matches),
                metadata={"signals": signals}
            )
        
        elif self.config.mode == "scrub":
            scrubbed = self._scrub_pii(input_text, matches)
            signals["scrubbed_input"] = scrubbed
            return GuardrailResult.modified_result(
                guardrail_name=self.name,
                modified_input=scrubbed,
                reason=f"PII scrubbed: {', '.join(pii_types)} ({len(matches)} instance(s))",
                metadata={"signals": signals}
            )
        
        else:  # mode == "warn"
            signals["scrubbed_input"] = None
            return GuardrailResult.warning_result(
                guardrail_name=self.name,
                reason=f"PII detected: {', '.join(pii_types)} ({len(matches)} instance(s))",
                confidence=max(m.confidence for m in matches),
                metadata={"signals": signals}
            )
    
    def _detect_ssn(self, text: str) -> list[PIIMatch]:
        """Detect US Social Security Numbers."""
        matches = []
        for match in self._SSN_PATTERN.finditer(text):
            value = match.group(1)
            # Basic validation: not all zeros, not all same digit
            digits = re.sub(r'\D', '', value)
            if len(digits) == 9 and digits != '0' * 9 and len(set(digits)) > 1:
                # Check area number (first 3 digits) - some are invalid
                area = int(digits[:3])
                if area not in (0, 666) and area < 900:
                    matches.append(PIIMatch(
                        pii_type=PIIType.SSN,
                        value=value,
                        start=match.start(1),
                        end=match.end(1),
                        context=self._get_context(text, match.start(1), match.end(1)),
                    ))
        return matches
    
    def _detect_credit_card(self, text: str) -> list[PIIMatch]:
        """Detect credit card numbers."""
        matches = []
        for match in self._CREDIT_CARD_PATTERN.finditer(text):
            value = match.group(1)
            digits = re.sub(r'\D', '', value)
            
            # Must be 13-19 digits
            if not (13 <= len(digits) <= 19):
                continue
            
            # Optionally validate with Luhn algorithm
            if self.config.validate_credit_card:
                if not self._luhn_check(digits):
                    continue
            
            matches.append(PIIMatch(
                pii_type=PIIType.CREDIT_CARD,
                value=value,
                start=match.start(1),
                end=match.end(1),
                context=self._get_context(text, match.start(1), match.end(1)),
            ))
        return matches
    
    def _detect_phone(self, text: str) -> list[PIIMatch]:
        """Detect phone numbers."""
        matches = []
        for match in self._PHONE_PATTERN.finditer(text):
            value = match.group(1)
            digits = re.sub(r'\D', '', value)
            
            # US phone: 10 or 11 digits (with country code)
            if len(digits) in (10, 11):
                matches.append(PIIMatch(
                    pii_type=PIIType.PHONE,
                    value=value,
                    start=match.start(1),
                    end=match.end(1),
                    confidence=0.9,  # Slightly lower - could be other numbers
                    context=self._get_context(text, match.start(1), match.end(1)),
                ))
        return matches
    
    def _detect_email(self, text: str) -> list[PIIMatch]:
        """Detect email addresses."""
        matches = []
        for match in self._EMAIL_PATTERN.finditer(text):
            value = match.group(1)
            matches.append(PIIMatch(
                pii_type=PIIType.EMAIL,
                value=value,
                start=match.start(1),
                end=match.end(1),
                context=self._get_context(text, match.start(1), match.end(1)),
            ))
        return matches
    
    def _detect_ip_address(self, text: str) -> list[PIIMatch]:
        """Detect IP addresses."""
        matches = []
        for match in self._IP_PATTERN.finditer(text):
            value = match.group(1)
            # Validate each octet is 0-255
            octets = value.split('.')
            if all(0 <= int(o) <= 255 for o in octets):
                matches.append(PIIMatch(
                    pii_type=PIIType.IP_ADDRESS,
                    value=value,
                    start=match.start(1),
                    end=match.end(1),
                    confidence=0.85,  # Could be version numbers, etc.
                    context=self._get_context(text, match.start(1), match.end(1)),
                ))
        return matches
    
    def _detect_dob(self, text: str) -> list[PIIMatch]:
        """Detect dates that might be dates of birth."""
        matches = []
        # Look for context clues that indicate DOB
        dob_indicators = re.compile(
            r'(birth\s*date|date\s*of\s*birth|dob|born\s*on|birthday)',
            re.IGNORECASE
        )
        
        for match in self._DOB_PATTERN.finditer(text):
            value = match.group(1)
            # Check if there's a DOB indicator nearby
            start = max(0, match.start(1) - 30)
            end = min(len(text), match.end(1) + 30)
            surrounding = text[start:end]
            
            confidence = 0.5  # Base confidence for any date
            if dob_indicators.search(surrounding):
                confidence = 0.95  # High confidence if DOB indicator present
            
            if confidence >= 0.7:  # Only include if likely to be DOB
                matches.append(PIIMatch(
                    pii_type=PIIType.DATE_OF_BIRTH,
                    value=value,
                    start=match.start(1),
                    end=match.end(1),
                    confidence=confidence,
                    context=self._get_context(text, match.start(1), match.end(1)),
                ))
        return matches
    
    def _detect_ner(self, text: str) -> list[PIIMatch]:
        """
        Detect PII using NER (Named Entity Recognition).
        
        This is a placeholder - actual implementation would use:
        - spaCy with a trained NER model
        - Microsoft Presidio
        - Custom fine-tuned model
        """
        # TODO: Integrate actual NER model
        # Example with spaCy:
        # import spacy
        # nlp = spacy.load("en_core_web_sm")
        # doc = nlp(text)
        # for ent in doc.ents:
        #     if ent.label_ == "PERSON":
        #         matches.append(PIIMatch(pii_type=PIIType.PERSON_NAME, ...))
        return []
    
    def _scrub_pii(self, text: str, matches: list[PIIMatch]) -> str:
        """
        Replace PII with redaction tokens.
        
        Processes matches in reverse order to preserve positions.
        """
        # Sort by position (reverse) to replace from end to start
        sorted_matches = sorted(matches, key=lambda m: m.start, reverse=True)
        
        result = text
        for match in sorted_matches:
            result = result[:match.start] + match.redacted_token + result[match.end:]
        
        return result
    
    def _get_context(self, text: str, start: int, end: int) -> str:
        """Get surrounding context for a match (for audit purposes)."""
        if not self.config.capture_context:
            return ""
        
        ctx_start = max(0, start - self.config.context_window)
        ctx_end = min(len(text), end + self.config.context_window)
        
        context = text[ctx_start:ctx_end]
        # Replace the actual PII with asterisks in context
        pii_start = start - ctx_start
        pii_end = end - ctx_start
        masked = context[:pii_start] + '*' * (pii_end - pii_start) + context[pii_end:]
        
        return masked
    
    @staticmethod
    def _luhn_check(card_number: str) -> bool:
        """
        Validate credit card number using Luhn algorithm.
        
        The Luhn algorithm (mod 10) is a checksum formula used to validate
        credit card numbers, IMEI numbers, etc.
        """
        digits = [int(d) for d in card_number]
        odd_digits = digits[-1::-2]
        even_digits = digits[-2::-2]
        
        checksum = sum(odd_digits)
        for d in even_digits:
            checksum += sum(divmod(d * 2, 10))
        
        return checksum % 10 == 0
