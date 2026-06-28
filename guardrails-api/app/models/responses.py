"""API response models."""

from typing import Any
from pydantic import BaseModel, Field


class GuardrailCheckResult(BaseModel):
    """Individual guardrail result."""
    name: str
    action: str
    passed: bool
    reason: str | None = None
    confidence: float
    latency_ms: float


class GuardrailResponse(BaseModel):
    """Response from guardrail check."""
    
    passed: bool = Field(..., description="Whether input passed all guardrails")
    safe_input: str = Field(..., description="Safe input to use (original or sanitized)")
    blocked: bool = Field(..., description="Whether input was blocked")
    block_reason: str | None = Field(default=None, description="Reason for blocking")
    
    guardrail_results: list[GuardrailCheckResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    
    total_latency_ms: float = Field(..., description="Total processing time")
    request_id: str = Field(..., description="Request trace ID")
    
    model_config = {"json_schema_extra": {
        "example": {
            "passed": True,
            "safe_input": "What is my PTO balance?",
            "blocked": False,
            "block_reason": None,
            "guardrail_results": [],
            "warnings": [],
            "total_latency_ms": 5.2,
            "request_id": "req-abc123"
        }
    }}


class BatchGuardrailResponse(BaseModel):
    """Response from batch guardrail check."""
    
    results: list[GuardrailResponse] = Field(..., description="Results for each input message")
    total_processed: int = Field(..., description="Number of messages processed")
    total_passed: int = Field(..., description="Number of messages that passed")
    total_blocked: int = Field(..., description="Number of messages that were blocked")
    total_latency_ms: float = Field(..., description="Total processing time for all messages")
    batch_id: str = Field(..., description="Batch trace ID")
    
    model_config = {"json_schema_extra": {
        "example": {
            "results": [
                {
                    "passed": True,
                    "safe_input": "What is my PTO balance?",
                    "blocked": False,
                    "block_reason": None,
                    "guardrail_results": [],
                    "warnings": [],
                    "total_latency_ms": 0.5,
                    "request_id": "req-001"
                }
            ],
            "total_processed": 3,
            "total_passed": 2,
            "total_blocked": 1,
            "total_latency_ms": 2.1,
            "batch_id": "batch-abc123"
        }
    }}
