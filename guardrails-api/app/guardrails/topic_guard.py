"""
Topic Guard - Ensures conversations stay on-topic.

Uses keyword matching to classify input into allowed/blocked topics.
Fast, no ML dependencies. Can be extended with embeddings later.
"""

import re
from typing import ClassVar, Literal

from pydantic import BaseModel, Field

from app.guardrails.base import SyncGuardrail
from app.models.guardrail import GuardrailResult, RequestContext


class TopicConfig(BaseModel):
    """Definition of a topic with keywords."""
    name: str
    keywords: list[str]
    weight: float = 1.0  # Higher = stronger match signal


class TopicGuardConfig(BaseModel):
    """Configuration for TopicGuard."""
    
    allowed_topics: list[TopicConfig] = Field(
        default_factory=lambda: [
            TopicConfig(name="benefits", keywords=["benefit", "health", "insurance", "dental", "vision", "401k", "retirement"]),
            TopicConfig(name="pto", keywords=["pto", "vacation", "time off", "leave", "sick", "holiday"]),
            TopicConfig(name="policies", keywords=["policy", "handbook", "guideline", "procedure", "rule"]),
            TopicConfig(name="payroll", keywords=["pay", "salary", "paycheck", "direct deposit", "tax", "w2"]),
            TopicConfig(name="onboarding", keywords=["onboard", "new hire", "orientation", "first day"]),
        ]
    )
    
    blocked_topics: list[TopicConfig] = Field(
        default_factory=lambda: [
            TopicConfig(name="legal_advice", keywords=["lawsuit", "sue", "lawyer", "legal action", "attorney"]),
            TopicConfig(name="medical_advice", keywords=["diagnose", "prescription", "treatment", "medication"]),
            TopicConfig(name="complaints", keywords=["hate my", "terrible manager", "hostile", "harassment complaint"]),
        ]
    )
    
    # If no topic matched
    off_topic_action: Literal["block", "warn", "pass"] = Field(
        default="warn",
        description="Action when input doesn't match any allowed topic"
    )
    
    # Minimum keyword matches to consider topic matched
    min_keyword_matches: int = Field(default=1)
    
    # Case sensitivity
    case_sensitive: bool = Field(default=False)


class TopicGuard(SyncGuardrail):
    """
    Restricts conversations to allowed topics.
    
    Example:
        guard = TopicGuard()  # Uses default HR topics
        result = await guard.check("What is my PTO balance?", context)
        # Passes - matches "pto" topic
        
        result = await guard.check("I want to sue my manager", context)
        # Blocks - matches "legal_advice" blocked topic
    """
    
    name: ClassVar[str] = "topic_guard"
    description: ClassVar[str] = "Ensures conversations stay on allowed topics"
    can_modify: ClassVar[bool] = False
    default_timeout_ms: ClassVar[float] = 10.0
    
    def __init__(self, config: TopicGuardConfig | None = None):
        self.config = config or TopicGuardConfig()
        # Pre-compile keyword patterns
        self._allowed_patterns = self._compile_topics(self.config.allowed_topics)
        self._blocked_patterns = self._compile_topics(self.config.blocked_topics)
    
    def _compile_topics(self, topics: list[TopicConfig]) -> list[tuple[TopicConfig, list[re.Pattern]]]:
        """Compile keyword patterns for faster matching."""
        flags = 0 if self.config.case_sensitive else re.IGNORECASE
        result = []
        for topic in topics:
            patterns = [re.compile(rf'\b{re.escape(kw)}\b', flags) for kw in topic.keywords]
            result.append((topic, patterns))
        return result
    
    def _match_topics(self, text: str, topic_patterns: list) -> list[dict]:
        """Find matching topics in text."""
        matches = []
        for topic, patterns in topic_patterns:
            matched_keywords = []
            for pattern in patterns:
                if pattern.search(text):
                    matched_keywords.append(pattern.pattern)
            
            if len(matched_keywords) >= self.config.min_keyword_matches:
                matches.append({
                    "topic": topic.name,
                    "matched_keywords": matched_keywords,
                    "keyword_count": len(matched_keywords),
                    "confidence": min(1.0, len(matched_keywords) * 0.3 * topic.weight),
                })
        return matches
    
    def check_sync(self, input_text: str, context: RequestContext) -> GuardrailResult:
        # Check blocked topics first
        blocked_matches = self._match_topics(input_text, self._blocked_patterns)
        if blocked_matches:
            best_match = max(blocked_matches, key=lambda x: x["confidence"])
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason=f"Blocked topic detected: {best_match['topic']}",
                confidence=best_match["confidence"],
                metadata={"signals": {
                    "detected_topic": best_match["topic"],
                    "topic_type": "blocked",
                    "blocked_matches": blocked_matches,
                    "allowed_matches": [],
                }}
            )
        
        # Check allowed topics
        allowed_matches = self._match_topics(input_text, self._allowed_patterns)
        
        signals = {
            "detected_topic": allowed_matches[0]["topic"] if allowed_matches else None,
            "topic_type": "allowed" if allowed_matches else "none",
            "allowed_matches": allowed_matches,
            "blocked_matches": [],
        }
        
        if allowed_matches:
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata={"signals": signals}
            )
        
        # No topic matched - handle based on config
        if self.config.off_topic_action == "block":
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason="Input does not match any allowed topic",
                confidence=0.5,
                metadata={"signals": signals}
            )
        elif self.config.off_topic_action == "warn":
            return GuardrailResult.warning_result(
                guardrail_name=self.name,
                reason="Input may be off-topic",
                confidence=0.5,
                metadata={"signals": signals}
            )
        else:
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata={"signals": signals}
            )
