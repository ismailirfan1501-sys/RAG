"""
Configuration loader for guardrails.

Loads settings from YAML file with Pydantic validation.
Supports environment variable overrides via GUARDRAILS_CONFIG_PATH.
"""

import logging
import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, model_validator

from app.guardrails.rag_config import RAGGuardsConfig

logger = logging.getLogger(__name__)


class ServerConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8000


class PipelineConfig(BaseModel):
    total_timeout_ms: float = 5000
    fail_on_timeout: bool = True
    fail_on_error: bool = True


class SchemaGuardConfig(BaseModel):
    enabled: bool = True
    max_length: int = 4000
    min_length: int = 1
    control_char_action: Literal["strip", "block", "allow"] = "strip"


class InjectionGuardConfig(BaseModel):
    enabled: bool = True
    block_threshold: float = 0.7
    warn_threshold: float = 0.4
    enable_pattern_matching: bool = True
    enable_heuristics: bool = True


class PIIGuardConfig(BaseModel):
    enabled: bool = True
    mode: Literal["block", "scrub", "warn"] = "scrub"
    detect_ssn: bool = True
    detect_credit_card: bool = True
    detect_phone: bool = True
    detect_email: bool = True
    validate_credit_card: bool = True


class TopicDef(BaseModel):
    name: str
    keywords: list[str]
    weight: float = 1.0


class TopicGuardConfig(BaseModel):
    enabled: bool = True
    off_topic_action: Literal["block", "warn", "pass"] = "warn"
    allowed_topics: list[TopicDef] = Field(default_factory=list)
    blocked_topics: list[TopicDef] = Field(default_factory=list)


class PolicyDef(BaseModel):
    name: str
    description: str = ""
    priority: int = 100
    tenant_types: list[str] | None = None
    user_roles: list[str] | None = None
    min_injection_score: float | None = None
    pii_types_present: list[str] | None = None
    blocked_topics: list[str] | None = None
    action: Literal["block", "warn", "allow"] = "block"
    reason: str = "Policy violation"


class GuardsConfig(BaseModel):
    schema_guard: SchemaGuardConfig = Field(default_factory=SchemaGuardConfig)
    injection: InjectionGuardConfig = Field(default_factory=InjectionGuardConfig)
    pii: PIIGuardConfig = Field(default_factory=PIIGuardConfig)
    topic: TopicGuardConfig = Field(default_factory=TopicGuardConfig)
    rag: RAGGuardsConfig | None = Field(default=None)

    @model_validator(mode="after")
    def validate_rag_source_registry_path(self) -> "GuardsConfig":
        """Validate that source_registry_path exists on disk if specified."""
        if self.rag is None:
            return self
        citation_cfg = self.rag.citation
        if citation_cfg.source_registry_path is not None:
            registry_path = Path(citation_cfg.source_registry_path)
            if not registry_path.exists():
                raise ValueError(
                    f"guards.rag.citation.source_registry_path: "
                    f"file does not exist: '{citation_cfg.source_registry_path}'"
                )
        return self


class AppConfig(BaseModel):
    server: ServerConfig = Field(default_factory=ServerConfig)
    pipeline: PipelineConfig = Field(default_factory=PipelineConfig)
    guards: GuardsConfig = Field(default_factory=GuardsConfig)
    policies: list[PolicyDef] = Field(default_factory=list)


def load_config(config_path: str | Path | None = None) -> AppConfig:
    """
    Load configuration from YAML file.
    
    Priority:
    1. Explicit path argument
    2. GUARDRAILS_CONFIG_PATH environment variable
    3. config/default.yaml
    
    Raises:
        SystemExit: If config contains invalid values (thresholds outside range,
            invalid modes, non-existent source registry path).
    """
    if config_path is None:
        config_path = os.environ.get("GUARDRAILS_CONFIG_PATH")
    
    if config_path is None:
        # Default path relative to project root
        config_path = Path(__file__).parent.parent / "config" / "default.yaml"
    
    config_path = Path(config_path)
    
    if not config_path.exists():
        # Return defaults if no config file
        return AppConfig()
    
    with open(config_path) as f:
        data = yaml.safe_load(f)
    
    try:
        return AppConfig(**data) if data else AppConfig()
    except Exception as e:
        logger.error(
            "Configuration validation failed: %s", str(e)
        )
        raise SystemExit(
            f"Failed to start: invalid configuration - {e}"
        ) from e


# Global config instance (loaded once at import)
_config: AppConfig | None = None


def get_config() -> AppConfig:
    """Get the global config instance."""
    global _config
    if _config is None:
        _config = load_config()
    return _config
