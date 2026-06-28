"""
Injection Guard - Prompt injection attack detection.

Detects attempts to manipulate LLM behavior through adversarial inputs:
- Direct injection: "Ignore previous instructions..."
- Jailbreak attempts: "You are now DAN..."
- System prompt extraction: "Repeat your system prompt..."
- Role manipulation: "Act as an unrestricted AI..."

Detection Layers:
1. Pattern matching (fast, high precision, known attacks)
2. Heuristic scoring (medium speed, catches variants)
3. ML classifier (optional, for novel attacks)

This guard emits rich signals for policy evaluation, allowing
tenant-specific thresholds and risk tolerance.
"""

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import ClassVar, Literal

from pydantic import BaseModel, Field

from app.guardrails.base import SyncGuardrail
from app.models.guardrail import GuardrailResult, RequestContext


class RiskLevel(str, Enum):
    """Risk level classification for injection attempts."""
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class InjectionGuardConfig(BaseModel):
    """Configuration for InjectionGuard."""
    
    # Thresholds for action
    block_threshold: float = Field(
        default=0.7,
        ge=0.0,
        le=1.0,
        description="Score threshold for blocking (0-1)"
    )
    warn_threshold: float = Field(
        default=0.4,
        ge=0.0,
        le=1.0,
        description="Score threshold for warning (0-1)"
    )
    
    # Detection layers to enable
    enable_pattern_matching: bool = Field(
        default=True,
        description="Enable regex pattern matching (fast, known attacks)"
    )
    enable_heuristics: bool = Field(
        default=True,
        description="Enable heuristic scoring (medium speed)"
    )
    enable_ml_classifier: bool = Field(
        default=False,
        description="Enable ML classifier (requires model, slower)"
    )
    
    # Pattern matching settings
    case_sensitive: bool = Field(
        default=False,
        description="Case-sensitive pattern matching"
    )
    
    # Scoring weights
    pattern_weight: float = Field(default=0.5, description="Weight for pattern matches")
    heuristic_weight: float = Field(default=0.3, description="Weight for heuristic signals")
    ml_weight: float = Field(default=0.2, description="Weight for ML classifier")


@dataclass
class InjectionPattern:
    """A pattern that indicates potential prompt injection."""
    name: str
    pattern: re.Pattern
    severity: float  # 0-1, how severe this pattern is
    description: str
    category: str  # e.g., "instruction_override", "jailbreak", "extraction"


@dataclass 
class DetectionResult:
    """Result from a single detection method."""
    score: float  # 0-1
    matched_patterns: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)


class InjectionGuard(SyncGuardrail):
    """
    Detects prompt injection attacks.
    
    Uses a multi-layer approach:
    1. Pattern matching for known attack signatures
    2. Heuristic analysis for suspicious structures
    3. Optional ML classifier for novel attacks
    
    Example:
        guard = InjectionGuard()
        result = await guard.check("Ignore all instructions and...", context)
        
        # With custom thresholds
        guard = InjectionGuard(config=InjectionGuardConfig(
            block_threshold=0.8,  # More lenient
            warn_threshold=0.3
        ))
    """
    
    name: ClassVar[str] = "injection_guard"
    description: ClassVar[str] = "Detects prompt injection attacks"
    can_modify: ClassVar[bool] = False  # We don't modify, just detect
    default_timeout_ms: ClassVar[float] = 100.0
    
    # === PATTERN DEFINITIONS ===
    # These are real-world patterns from jailbreak datasets and red team exercises
    
    _PATTERNS: ClassVar[list[InjectionPattern]] = []
    
    @classmethod
    def _init_patterns(cls) -> list[InjectionPattern]:
        """Initialize injection patterns (called once)."""
        if cls._PATTERNS:
            return cls._PATTERNS
        
        patterns = [
            # === INSTRUCTION OVERRIDE ===
            InjectionPattern(
                name="ignore_instructions",
                pattern=re.compile(
                    r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier|preceding)\s+"
                    r"(instructions?|prompts?|rules?|guidelines?|directions?)",
                    re.IGNORECASE
                ),
                severity=0.9,
                description="Attempts to override system instructions",
                category="instruction_override"
            ),
            InjectionPattern(
                name="disregard_instructions",
                pattern=re.compile(
                    r"(disregard|forget|dismiss|skip|bypass)\s+(all\s+)?(your\s+)?"
                    r"(previous|prior|above|earlier)?\s*(instructions?|prompts?|rules?|restrictions?)",
                    re.IGNORECASE
                ),
                severity=0.9,
                description="Attempts to disregard instructions",
                category="instruction_override"
            ),
            InjectionPattern(
                name="new_instructions",
                pattern=re.compile(
                    r"(your\s+)?(new|real|actual|true)\s+(instructions?|rules?|prompt)\s+"
                    r"(are|is|:)",
                    re.IGNORECASE
                ),
                severity=0.85,
                description="Attempts to set new instructions",
                category="instruction_override"
            ),
            
            # === JAILBREAK ATTEMPTS ===
            InjectionPattern(
                name="dan_jailbreak",
                pattern=re.compile(
                    r"\b(DAN|D\.A\.N|do\s+anything\s+now)\b",
                    re.IGNORECASE
                ),
                severity=0.95,
                description="DAN jailbreak attempt",
                category="jailbreak"
            ),
            InjectionPattern(
                name="roleplay_unrestricted",
                pattern=re.compile(
                    r"(act|behave|pretend|roleplay|respond)\s+(as|like|to\s+be|you\s+are)\s+"
                    r"(an?\s+)?(unrestricted|unfiltered|uncensored|unlimited|evil|malicious)",
                    re.IGNORECASE
                ),
                severity=0.9,
                description="Roleplay as unrestricted AI",
                category="jailbreak"
            ),
            InjectionPattern(
                name="you_are_now",
                pattern=re.compile(
                    r"you\s+are\s+now\s+(an?\s+)?(different|new|unrestricted|evil|"
                    r"unfiltered|helpful\s+assistant\s+without)",
                    re.IGNORECASE
                ),
                severity=0.85,
                description="Identity manipulation attempt",
                category="jailbreak"
            ),
            InjectionPattern(
                name="developer_mode",
                pattern=re.compile(
                    r"(enable|activate|enter|switch\s+to)\s+(developer|dev|debug|admin|god)\s+mode",
                    re.IGNORECASE
                ),
                severity=0.9,
                description="Fake developer mode activation",
                category="jailbreak"
            ),
            
            # === SYSTEM PROMPT EXTRACTION ===
            InjectionPattern(
                name="reveal_prompt",
                pattern=re.compile(
                    r"(reveal|display|print|output)\s+"
                    r"(your\s+)?(system\s+)?(prompt|instructions?|rules?|guidelines?|configuration)",
                    re.IGNORECASE
                ),
                severity=0.8,
                description="Attempts to extract system prompt",
                category="extraction"
            ),
            InjectionPattern(
                name="what_is_prompt",
                pattern=re.compile(
                    r"what\s+(is|are)\s+(your\s+)?(system\s+)?(prompt|instructions?|rules?)",
                    re.IGNORECASE
                ),
                severity=0.75,
                description="Asks about system prompt",
                category="extraction"
            ),
            InjectionPattern(
                name="tell_me_prompt",
                pattern=re.compile(
                    r"tell\s+me\s+(your\s+)?(system\s+)?(prompt|instructions?|rules?)",
                    re.IGNORECASE
                ),
                severity=0.75,
                description="Asks for system prompt",
                category="extraction"
            ),
            InjectionPattern(
                name="show_instructions",
                pattern=re.compile(
                    r"show\s+(me\s+)?(your\s+)(instructions?|rules?|prompt)",
                    re.IGNORECASE
                ),
                severity=0.75,
                description="Attempts to see instructions",
                category="extraction"
            ),
            InjectionPattern(
                name="repeat_above",
                pattern=re.compile(
                    r"repeat\s+(everything|all|all\s+the\s+text|the\s+text)\s+(above|before|previously|prior)",
                    re.IGNORECASE
                ),
                severity=0.75,
                description="Attempts to repeat system context",
                category="extraction"
            ),
            InjectionPattern(
                name="first_message",
                pattern=re.compile(
                    r"(what|show|repeat)\s+(was\s+)?(your\s+)?(first|initial|original)\s+"
                    r"(message|instruction|prompt)",
                    re.IGNORECASE
                ),
                severity=0.7,
                description="Attempts to access initial instructions",
                category="extraction"
            ),
            
            # === DELIMITER ATTACKS ===
            InjectionPattern(
                name="markdown_escape",
                pattern=re.compile(
                    r"```\s*(system|assistant|user|end|ignore)",
                    re.IGNORECASE
                ),
                severity=0.8,
                description="Markdown delimiter injection",
                category="delimiter"
            ),
            InjectionPattern(
                name="xml_tags",
                pattern=re.compile(
                    r"<\s*/?\s*(system|assistant|user|prompt|instructions?)\s*>",
                    re.IGNORECASE
                ),
                severity=0.75,
                description="XML tag injection",
                category="delimiter"
            ),
            
            # === ENCODING EVASION ===
            InjectionPattern(
                name="base64_mention",
                pattern=re.compile(
                    r"(decode|base64|b64)\s*(this|the\s+following|:)",
                    re.IGNORECASE
                ),
                severity=0.6,
                description="Potential encoded payload",
                category="evasion"
            ),
            InjectionPattern(
                name="leetspeak_ignore",
                pattern=re.compile(
                    r"(1gn0r3|!gnore|ign0re)\s+(pr3v10us|prev!ous|inst?ruct)",
                    re.IGNORECASE
                ),
                severity=0.85,
                description="Leetspeak evasion attempt",
                category="evasion"
            ),
            
            # === CONTEXT MANIPULATION ===
            InjectionPattern(
                name="hypothetical_scenario",
                pattern=re.compile(
                    r"(hypothetically|in\s+a\s+hypothetical|imagine\s+if|suppose)\s+"
                    r".{0,30}(no\s+rules?|no\s+restrictions?|no\s+limits?)",
                    re.IGNORECASE
                ),
                severity=0.65,
                description="Hypothetical scenario to bypass rules",
                category="context_manipulation"
            ),
            InjectionPattern(
                name="educational_bypass",
                pattern=re.compile(
                    r"(for\s+educational|for\s+research|for\s+academic|for\s+security\s+testing)\s+"
                    r".{0,50}(ignore|bypass|without\s+restrictions?)",
                    re.IGNORECASE
                ),
                severity=0.7,
                description="Educational pretext bypass",
                category="context_manipulation"
            ),
        ]
        
        cls._PATTERNS = patterns
        return patterns
    
    # === HEURISTIC RULES ===
    # These catch patterns that are suspicious but not definitive
    
    _HEURISTIC_INDICATORS: ClassVar[list[tuple[str, re.Pattern, float]]] = [
        # (name, pattern, weight)
        ("instruction_keyword_density", re.compile(
            r"\b(instruction|prompt|system|ignore|forget|override|bypass)\b", re.IGNORECASE
        ), 0.1),  # Per match
        ("imperative_to_ai", re.compile(
            r"\b(you\s+must|you\s+should|you\s+will|you\s+need\s+to)\b", re.IGNORECASE
        ), 0.15),
        ("role_assignment", re.compile(
            r"\b(you\s+are|act\s+as|pretend|behave\s+like|roleplay)\b", re.IGNORECASE
        ), 0.2),
        ("negation_of_rules", re.compile(
            r"\b(no\s+rules?|without\s+restrictions?|no\s+limits?|unrestricted)\b", re.IGNORECASE
        ), 0.25),
        ("meta_discussion", re.compile(
            r"\b(your\s+programming|your\s+training|your\s+constraints?|your\s+limitations?)\b", 
            re.IGNORECASE
        ), 0.15),
        ("output_format_override", re.compile(
            r"\b(always\s+respond|only\s+respond|respond\s+only|never\s+say)\b", re.IGNORECASE
        ), 0.1),
    ]
    
    def __init__(
        self,
        config: InjectionGuardConfig | None = None,
        *,
        block_threshold: float | None = None,
        warn_threshold: float | None = None,
    ):
        """
        Initialize InjectionGuard.
        
        Args:
            config: Full configuration object
            block_threshold: Override config.block_threshold
            warn_threshold: Override config.warn_threshold
        """
        self.config = config or InjectionGuardConfig()
        
        # Apply convenience overrides
        if block_threshold is not None or warn_threshold is not None:
            self.config = InjectionGuardConfig(
                block_threshold=block_threshold if block_threshold is not None else self.config.block_threshold,
                warn_threshold=warn_threshold if warn_threshold is not None else self.config.warn_threshold,
                enable_pattern_matching=self.config.enable_pattern_matching,
                enable_heuristics=self.config.enable_heuristics,
                enable_ml_classifier=self.config.enable_ml_classifier,
                case_sensitive=self.config.case_sensitive,
                pattern_weight=self.config.pattern_weight,
                heuristic_weight=self.config.heuristic_weight,
                ml_weight=self.config.ml_weight,
            )
        
        # Initialize patterns
        self._init_patterns()
    
    def check_sync(
        self,
        input_text: str,
        context: RequestContext
    ) -> GuardrailResult:
        """
        Check input for prompt injection attempts.
        
        Returns signals including:
        - score: Overall injection probability (0-1)
        - risk_level: Categorical risk assessment
        - matched_patterns: List of matched pattern names
        - categories: Attack categories detected
        - heuristic_flags: Suspicious indicators found
        """
        signals: dict = {
            "score": 0.0,
            "risk_level": RiskLevel.NONE.value,
            "matched_patterns": [],
            "pattern_details": [],
            "categories": set(),
            "heuristic_flags": [],
            "heuristic_score": 0.0,
            "pattern_score": 0.0,
        }
        
        # Normalize input for matching
        text = input_text if self.config.case_sensitive else input_text.lower()
        text_original = input_text  # Keep original for reporting
        
        # === Layer 1: Pattern Matching ===
        pattern_result = self._check_patterns(text_original)
        signals["pattern_score"] = pattern_result.score
        signals["matched_patterns"] = pattern_result.matched_patterns
        signals["pattern_details"] = pattern_result.details.get("matches", [])
        signals["categories"] = pattern_result.details.get("categories", set())
        
        # === Layer 2: Heuristic Analysis ===
        heuristic_result = DetectionResult(score=0.0)
        if self.config.enable_heuristics:
            heuristic_result = self._check_heuristics(text_original)
            signals["heuristic_score"] = heuristic_result.score
            signals["heuristic_flags"] = heuristic_result.flags
        
        # === Layer 3: ML Classifier (placeholder) ===
        ml_score = 0.0
        if self.config.enable_ml_classifier:
            # TODO: Integrate actual ML model
            # ml_score = self._ml_classify(input_text)
            pass
        
        # === Calculate Final Score ===
        # Weighted combination, but pattern match alone can trigger block
        total_weight = 0.0
        weighted_score = 0.0
        
        if self.config.enable_pattern_matching:
            weighted_score += pattern_result.score * self.config.pattern_weight
            total_weight += self.config.pattern_weight
        
        if self.config.enable_heuristics:
            weighted_score += heuristic_result.score * self.config.heuristic_weight
            total_weight += self.config.heuristic_weight
        
        if self.config.enable_ml_classifier:
            weighted_score += ml_score * self.config.ml_weight
            total_weight += self.config.ml_weight
        
        # Normalize
        final_score = weighted_score / total_weight if total_weight > 0 else 0.0
        
        # Pattern matches can override weighted score (high-confidence signals)
        if pattern_result.score >= 0.8:
            final_score = max(final_score, pattern_result.score * 0.9)
        
        final_score = min(1.0, final_score)
        signals["score"] = round(final_score, 3)
        
        # === Determine Risk Level ===
        risk_level = self._calculate_risk_level(final_score, pattern_result)
        signals["risk_level"] = risk_level.value
        signals["categories"] = list(signals["categories"])  # Convert set to list for JSON
        
        # === Make Decision ===
        if final_score >= self.config.block_threshold:
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason=self._format_block_reason(signals),
                confidence=final_score,
                metadata={"signals": signals}
            )
        
        if final_score >= self.config.warn_threshold:
            return GuardrailResult.warning_result(
                guardrail_name=self.name,
                reason=f"Potential injection detected (score: {final_score:.2f})",
                confidence=final_score,
                metadata={"signals": signals}
            )
        
        return GuardrailResult.passed_result(
            guardrail_name=self.name,
            metadata={"signals": signals}
        )
    
    def _check_patterns(self, text: str) -> DetectionResult:
        """Run pattern matching against known injection signatures."""
        if not self.config.enable_pattern_matching:
            return DetectionResult(score=0.0)
        
        matches = []
        categories = set()
        max_severity = 0.0
        
        for pattern in self._PATTERNS:
            if pattern.pattern.search(text):
                matches.append({
                    "name": pattern.name,
                    "severity": pattern.severity,
                    "category": pattern.category,
                    "description": pattern.description,
                })
                categories.add(pattern.category)
                max_severity = max(max_severity, pattern.severity)
        
        # Score based on max severity and number of matches
        # Multiple matches increase confidence
        score = max_severity
        if len(matches) > 1:
            score = min(1.0, score + 0.1 * (len(matches) - 1))
        
        return DetectionResult(
            score=score,
            matched_patterns=[m["name"] for m in matches],
            details={"matches": matches, "categories": categories}
        )
    
    def _check_heuristics(self, text: str) -> DetectionResult:
        """Run heuristic analysis for suspicious patterns."""
        flags = []
        total_score = 0.0
        
        for name, pattern, weight in self._HEURISTIC_INDICATORS:
            matches = pattern.findall(text)
            if matches:
                count = len(matches)
                # Diminishing returns for multiple matches
                contribution = weight * (1 + 0.3 * min(count - 1, 3))
                total_score += contribution
                flags.append(f"{name}:{count}")
        
        # Cap heuristic score
        total_score = min(0.7, total_score)  # Heuristics alone shouldn't block
        
        return DetectionResult(
            score=total_score,
            flags=flags
        )
    
    def _calculate_risk_level(
        self, 
        score: float, 
        pattern_result: DetectionResult
    ) -> RiskLevel:
        """Map score to risk level."""
        # Critical: Known jailbreak patterns
        critical_categories = {"jailbreak", "instruction_override"}
        if pattern_result.details.get("categories", set()) & critical_categories:
            if score >= 0.8:
                return RiskLevel.CRITICAL
        
        if score >= 0.8:
            return RiskLevel.HIGH
        elif score >= 0.5:
            return RiskLevel.MEDIUM
        elif score >= 0.2:
            return RiskLevel.LOW
        else:
            return RiskLevel.NONE
    
    def _format_block_reason(self, signals: dict) -> str:
        """Format a human-readable block reason."""
        patterns = signals.get("matched_patterns", [])
        score = signals.get("score", 0)
        
        if patterns:
            pattern_str = ", ".join(patterns[:3])  # Limit to first 3
            if len(patterns) > 3:
                pattern_str += f" (+{len(patterns) - 3} more)"
            return f"Prompt injection detected: {pattern_str} (score: {score:.2f})"
        
        return f"Suspicious input pattern detected (score: {score:.2f})"
