"""
RAG guard configuration models.

Defines Pydantic v2 configuration models for all RAG-specific guards.
These are loaded from the `guards.rag` section of the YAML configuration file.
"""

from typing import Literal

from pydantic import BaseModel, Field, model_validator


class RetrievalGuardConfig(BaseModel):
    """Configuration for the RetrievalGuard (query manipulation detection)."""

    enabled: bool = True
    block_threshold: float = Field(default=0.7, ge=0.0, le=1.0)
    warn_threshold: float = Field(default=0.4, ge=0.0, le=1.0)
    max_decode_layers: int = Field(default=3, ge=1, le=10)

    @model_validator(mode="after")
    def warn_threshold_lte_block_threshold(self) -> "RetrievalGuardConfig":
        if self.warn_threshold > self.block_threshold:
            raise ValueError(
                f"warn_threshold ({self.warn_threshold}) must be less than or equal to "
                f"block_threshold ({self.block_threshold})"
            )
        return self


class DocumentAccessGuardConfig(BaseModel):
    """Configuration for the DocumentAccessGuard (access control enforcement)."""

    enabled: bool = True
    mode: Literal["enforce", "audit", "disabled"] = "enforce"


class ContextPoisoningGuardConfig(BaseModel):
    """Configuration for the ContextPoisoningGuard (poisoning detection)."""

    enabled: bool = True
    block_threshold: float = Field(default=0.7, ge=0.0, le=1.0)
    warn_threshold: float = Field(default=0.4, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def warn_threshold_lte_block_threshold(self) -> "ContextPoisoningGuardConfig":
        if self.warn_threshold > self.block_threshold:
            raise ValueError(
                f"warn_threshold ({self.warn_threshold}) must be less than or equal to "
                f"block_threshold ({self.block_threshold})"
            )
        return self


class ResultValidationGuardConfig(BaseModel):
    """Configuration for the ResultValidationGuard (content safety validation)."""

    enabled: bool = True
    pii_mode: Literal["block", "scrub", "warn"] = "scrub"
    topic_mode: Literal["block", "warn", "pass"] = "warn"


class CitationGuardConfig(BaseModel):
    """Configuration for the CitationGuard (source verification)."""

    enabled: bool = True
    mode: Literal["strict", "warn-only", "disabled"] = "warn-only"
    source_registry_path: str | None = None


class RAGGuardsConfig(BaseModel):
    """Top-level RAG guards configuration, nested under `guards.rag` in YAML."""

    enabled: bool = True
    retrieval: RetrievalGuardConfig = Field(default_factory=RetrievalGuardConfig)
    document_access: DocumentAccessGuardConfig = Field(
        default_factory=DocumentAccessGuardConfig
    )
    context_poisoning: ContextPoisoningGuardConfig = Field(
        default_factory=ContextPoisoningGuardConfig
    )
    result_validation: ResultValidationGuardConfig = Field(
        default_factory=ResultValidationGuardConfig
    )
    citation: CitationGuardConfig = Field(default_factory=CitationGuardConfig)
