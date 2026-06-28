"""
Core data models for the guardrail system.

These models define the contract between guardrails and the pipeline.
Design principles:
- Immutable where possible (frozen=True)
- Type-safe with strict validation
- Serializable for logging/audit
"""

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime, timezone


class GuardrailAction(str, Enum):
    """
    Actions a guardrail can take on an input.
    
    PASS: Input is safe, continue to next guardrail
    BLOCK: Input is unsafe, reject immediately (fail-fast)
    MODIFY: Input needed sanitization, use modified version
    WARN: Input is suspicious but allowed, log for review
    """
    PASS = "pass"
    BLOCK = "block"
    MODIFY = "modify"
    WARN = "warn"


class GuardrailResult(BaseModel):
    """
    Result of a single guardrail check.
    
    This is returned by each guardrail after processing an input.
    The pipeline aggregates these into a PipelineResult.
    """
    model_config = ConfigDict(frozen=True)
    
    guardrail_name: str = Field(
        ...,
        description="Name of the guardrail that produced this result"
    )
    action: GuardrailAction = Field(
        ...,
        description="Action taken by this guardrail"
    )
    passed: bool = Field(
        ...,
        description="Whether the input passed this guardrail (action != BLOCK)"
    )
    modified_input: str | None = Field(
        default=None,
        description="Sanitized input if action=MODIFY, else None"
    )
    reason: str | None = Field(
        default=None,
        description="Human-readable explanation for BLOCK/WARN/MODIFY actions"
    )
    confidence: float = Field(
        default=1.0,
        ge=0.0,
        le=1.0,
        description="Confidence score (0-1). 1.0 for deterministic checks, lower for ML-based"
    )
    latency_ms: float = Field(
        default=0.0,
        ge=0.0,
        description="Time taken by this guardrail in milliseconds"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Additional context for logging/debugging (patterns matched, scores, etc.)"
    )
    
    @classmethod
    def passed_result(
        cls,
        guardrail_name: str,
        latency_ms: float = 0.0,
        metadata: dict[str, Any] | None = None
    ) -> "GuardrailResult":
        """Factory for a simple pass result."""
        return cls(
            guardrail_name=guardrail_name,
            action=GuardrailAction.PASS,
            passed=True,
            latency_ms=latency_ms,
            metadata=metadata or {}
        )
    
    @classmethod
    def blocked_result(
        cls,
        guardrail_name: str,
        reason: str,
        confidence: float = 1.0,
        latency_ms: float = 0.0,
        metadata: dict[str, Any] | None = None
    ) -> "GuardrailResult":
        """Factory for a block result."""
        return cls(
            guardrail_name=guardrail_name,
            action=GuardrailAction.BLOCK,
            passed=False,
            reason=reason,
            confidence=confidence,
            latency_ms=latency_ms,
            metadata=metadata or {}
        )
    
    @classmethod
    def modified_result(
        cls,
        guardrail_name: str,
        modified_input: str,
        reason: str,
        latency_ms: float = 0.0,
        metadata: dict[str, Any] | None = None
    ) -> "GuardrailResult":
        """Factory for a modify result (input was sanitized)."""
        return cls(
            guardrail_name=guardrail_name,
            action=GuardrailAction.MODIFY,
            passed=True,  # Modified inputs still pass through
            modified_input=modified_input,
            reason=reason,
            latency_ms=latency_ms,
            metadata=metadata or {}
        )
    
    @classmethod
    def warning_result(
        cls,
        guardrail_name: str,
        reason: str,
        confidence: float = 1.0,
        latency_ms: float = 0.0,
        metadata: dict[str, Any] | None = None
    ) -> "GuardrailResult":
        """Factory for a warning result (suspicious but allowed)."""
        return cls(
            guardrail_name=guardrail_name,
            action=GuardrailAction.WARN,
            passed=True,  # Warnings still pass through
            reason=reason,
            confidence=confidence,
            latency_ms=latency_ms,
            metadata=metadata or {}
        )


class RequestContext(BaseModel):
    """
    Context about the request for guardrail decision-making.
    
    This allows guardrails to make context-aware decisions:
    - Different policies per tenant
    - Role-based topic restrictions
    - User-specific rate limits
    """
    model_config = ConfigDict(frozen=True)
    
    request_id: str = Field(
        ...,
        description="Unique identifier for this request (for tracing)"
    )
    user_id: str = Field(
        ...,
        description="Identifier of the user making the request"
    )
    tenant_id: str = Field(
        ...,
        description="Tenant/organization identifier for multi-tenant systems"
    )
    session_id: str | None = Field(
        default=None,
        description="Conversation session ID if applicable"
    )
    user_roles: list[str] = Field(
        default_factory=list,
        description="User's roles for permission-based filtering"
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Request timestamp"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Additional context (source app, device info, etc.)"
    )


class PipelineResult(BaseModel):
    """
    Aggregated result from the full guardrail pipeline.
    
    Contains:
    - Final decision (passed/blocked)
    - Final input to use (original or modified)
    - Results from each individual guardrail
    - Timing information
    """
    model_config = ConfigDict(frozen=True)
    
    passed: bool = Field(
        ...,
        description="Whether the input passed all guardrails"
    )
    final_input: str = Field(
        ...,
        description="The input to use (original or sanitized)"
    )
    original_input: str = Field(
        ...,
        description="The original unmodified input"
    )
    blocked_by: str | None = Field(
        default=None,
        description="Name of the guardrail that blocked (if any)"
    )
    block_reason: str | None = Field(
        default=None,
        description="Reason for blocking (if any)"
    )
    guardrail_results: list[GuardrailResult] = Field(
        default_factory=list,
        description="Results from each guardrail that ran"
    )
    warnings: list[GuardrailResult] = Field(
        default_factory=list,
        description="All warning results for logging"
    )
    total_latency_ms: float = Field(
        default=0.0,
        ge=0.0,
        description="Total time spent in guardrails"
    )
    request_context: RequestContext | None = Field(
        default=None,
        description="The request context used for processing"
    )
