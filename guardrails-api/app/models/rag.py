"""RAG-specific data models for the guardrail system.

These models define the request/response contract for RAG (Retrieval-Augmented Generation)
guardrail checks, including document validation, access control levels, and pipeline responses.
"""

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from .responses import GuardrailCheckResult


class AccessLevel(str, Enum):
    """
    Hierarchical access levels for document access control.

    Ranked in ascending order of restriction:
    - PUBLIC (rank 1): Available to all users
    - INTERNAL (rank 2): Available to internal users
    - CONFIDENTIAL (rank 3): Available to users with confidential clearance
    - RESTRICTED (rank 4): Available only to users with highest clearance
    """

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


ACCESS_RANK: dict[str, int] = {
    "public": 1,
    "internal": 2,
    "confidential": 3,
    "restricted": 4,
}


class RAGDocument(BaseModel):
    """A single retrieved document in a RAG request."""

    content: str = Field(
        ...,
        min_length=1,
        max_length=50_000,
        description="Document content (1 to 50,000 characters)",
    )
    source_id: str = Field(
        ...,
        description="Source identifier for citation verification",
    )
    access_level: str = Field(
        ...,
        description="One of: public, internal, confidential, restricted",
    )
    content_hash: str | None = Field(
        default=None,
        description="SHA-256 hash of content for integrity verification",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Additional document metadata",
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "content": "Employee handbook section on PTO policies...",
                "source_id": "kb-001",
                "access_level": "internal",
                "content_hash": None,
                "metadata": {"title": "PTO Policy"},
            }
        }
    }


class RAGCheckRequest(BaseModel):
    """Request to check a RAG interaction through guardrails."""

    query: str = Field(
        ...,
        min_length=1,
        max_length=10_000,
        description="User query (1 to 10,000 characters)",
    )
    documents: list[RAGDocument] = Field(
        ...,
        max_length=50,
        description="List of retrieved documents (max 50)",
    )
    user_id: str = Field(
        ...,
        description="User identifier",
    )
    tenant_id: str = Field(
        default="default",
        description="Tenant identifier",
    )
    session_id: str | None = Field(
        default=None,
        description="Conversation session ID",
    )
    user_access_level: str = Field(
        default="public",
        description="User's highest role-derived access level",
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "query": "What is the company PTO policy?",
                "documents": [
                    {
                        "content": "Employee handbook section on PTO policies...",
                        "source_id": "kb-001",
                        "access_level": "internal",
                        "content_hash": None,
                        "metadata": {},
                    }
                ],
                "user_id": "user-123",
                "tenant_id": "acme-corp",
                "session_id": None,
                "user_access_level": "internal",
            }
        }
    }


class RAGGuardrailResponse(BaseModel):
    """Response from RAG guardrail check."""

    passed: bool = Field(
        ...,
        description="Whether the RAG request passed all guardrails",
    )
    safe_input: str = Field(
        ...,
        description="Safe input to use (original or sanitized)",
    )
    safe_documents: list[RAGDocument] = Field(
        default_factory=list,
        description="Filtered/scrubbed document set after guardrail processing",
    )
    blocked: bool = Field(
        ...,
        description="Whether the request was blocked",
    )
    block_reason: str | None = Field(
        default=None,
        description="Reason for blocking",
    )
    documents_removed: int = Field(
        default=0,
        description="Number of documents removed by access control or poisoning guards",
    )
    documents_modified: int = Field(
        default=0,
        description="Number of documents modified (e.g., PII scrubbed)",
    )
    guardrail_results: list[GuardrailCheckResult] = Field(
        default_factory=list,
        description="Results from each guardrail that ran",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Warning messages from guards",
    )
    total_latency_ms: float = Field(
        ...,
        description="Total processing time in milliseconds",
    )
    request_id: str = Field(
        ...,
        description="Request trace ID",
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "passed": True,
                "safe_input": "What is the company PTO policy?",
                "safe_documents": [],
                "blocked": False,
                "block_reason": None,
                "documents_removed": 0,
                "documents_modified": 0,
                "guardrail_results": [],
                "warnings": [],
                "total_latency_ms": 3.5,
                "request_id": "req-rag-abc123",
            }
        }
    }
