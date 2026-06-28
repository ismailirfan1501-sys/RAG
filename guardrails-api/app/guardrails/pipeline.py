"""
Guardrail pipeline orchestrator.

Executes guardrails in sequence with fail-fast behavior.
Handles input propagation, result aggregation, and timing.
"""

import asyncio
import time
from typing import Literal
from pydantic import BaseModel, Field, ConfigDict

from app.guardrails.base import Guardrail
from app.models.guardrail import (
    GuardrailAction,
    GuardrailResult,
    RequestContext,
    PipelineResult,
)


class PipelineConfig(BaseModel):
    """Configuration for the guardrail pipeline."""
    
    model_config = ConfigDict(frozen=True)
    
    # Execution mode
    execution_mode: Literal["sequential", "parallel_then_sequential"] = Field(
        default="sequential",
        description=(
            "sequential: Run guards one by one, fail-fast on block. "
            "parallel_then_sequential: Run independent guards in parallel, "
            "then aggregate (future optimization)."
        )
    )
    
    # Timeout settings
    total_timeout_ms: float = Field(
        default=5000.0,
        gt=0,
        description="Maximum time for entire pipeline in milliseconds"
    )
    per_guardrail_timeout_ms: float = Field(
        default=1000.0,
        gt=0,
        description="Default timeout per guardrail (can be overridden per guard)"
    )
    
    # Failure behavior
    fail_on_timeout: bool = Field(
        default=True,
        description="If True, treat timeout as BLOCK. If False, treat as WARN."
    )
    fail_on_error: bool = Field(
        default=True,
        description="If True, treat exceptions as BLOCK. If False, treat as WARN."
    )
    
    # Feature flags
    collect_all_warnings: bool = Field(
        default=True,
        description="If True, continue collecting warnings even after a block"
    )


class GuardrailPipeline:
    """
    Orchestrates execution of multiple guardrails.
    
    The pipeline:
    1. Runs guardrails in order
    2. Stops immediately on BLOCK (fail-fast)
    3. Propagates modified input through the chain
    4. Aggregates results for logging/observability
    
    Example:
        pipeline = GuardrailPipeline(
            guardrails=[
                SchemaGuard(max_length=4000),
                InjectionGuard(),
                PIIGuard(mode="scrub"),
            ],
            config=PipelineConfig(total_timeout_ms=3000)
        )
        
        result = await pipeline.process(user_input, context)
        if result.passed:
            # Safe to send to LLM
            llm_input = result.final_input
        else:
            # Return error to user
            return ErrorResponse(reason=result.block_reason)
    """
    
    def __init__(
        self,
        guardrails: list[Guardrail],
        config: PipelineConfig | None = None
    ):
        """
        Initialize the pipeline.
        
        Args:
            guardrails: Ordered list of guardrails to execute
            config: Pipeline configuration (uses defaults if None)
        """
        self._guardrails = guardrails
        self._config = config or PipelineConfig()
        self._initialized = False
    
    @property
    def guardrails(self) -> list[Guardrail]:
        """Read-only access to guardrails."""
        return list(self._guardrails)
    
    @property
    def config(self) -> PipelineConfig:
        """Read-only access to config."""
        return self._config
    
    async def initialize(self) -> None:
        """
        Initialize all guardrails.
        
        Call this once before processing requests.
        Initializes guardrails in parallel for faster startup.
        """
        if self._initialized:
            return
        
        await asyncio.gather(
            *(guard.initialize() for guard in self._guardrails),
            return_exceptions=True  # Don't fail if one guard fails to init
        )
        self._initialized = True
    
    async def shutdown(self) -> None:
        """Shutdown all guardrails gracefully."""
        await asyncio.gather(
            *(guard.shutdown() for guard in self._guardrails),
            return_exceptions=True
        )
        self._initialized = False
    
    async def process(
        self,
        input_text: str,
        context: RequestContext
    ) -> PipelineResult:
        """
        Process input through all guardrails.
        
        Args:
            input_text: The user input to validate
            context: Request context for guardrail decisions
        
        Returns:
            PipelineResult with aggregated results
        """
        # Ensure initialized
        if not self._initialized:
            await self.initialize()
        
        start_time = time.perf_counter()
        
        # Track state through pipeline
        current_input = input_text
        results: list[GuardrailResult] = []
        warnings: list[GuardrailResult] = []
        blocked_by: str | None = None
        block_reason: str | None = None
        
        for guard in self._guardrails:
            guard_start = time.perf_counter()
            
            try:
                # Run the guardrail with timeout
                result = await asyncio.wait_for(
                    guard.check(current_input, context),
                    timeout=self._config.per_guardrail_timeout_ms / 1000.0
                )
                
                # Calculate latency
                latency_ms = (time.perf_counter() - guard_start) * 1000
                
                # Update result with accurate latency if not set
                if result.latency_ms == 0:
                    result = GuardrailResult(
                        guardrail_name=result.guardrail_name,
                        action=result.action,
                        passed=result.passed,
                        modified_input=result.modified_input,
                        reason=result.reason,
                        confidence=result.confidence,
                        latency_ms=latency_ms,
                        metadata=result.metadata
                    )
                
            except asyncio.TimeoutError:
                latency_ms = (time.perf_counter() - guard_start) * 1000
                
                if self._config.fail_on_timeout:
                    result = GuardrailResult.blocked_result(
                        guardrail_name=guard.name,
                        reason=f"Guardrail timed out after {latency_ms:.1f}ms",
                        confidence=1.0,
                        latency_ms=latency_ms,
                        metadata={"error": "timeout"}
                    )
                else:
                    result = GuardrailResult.warning_result(
                        guardrail_name=guard.name,
                        reason=f"Guardrail timed out after {latency_ms:.1f}ms",
                        latency_ms=latency_ms,
                        metadata={"error": "timeout"}
                    )
                    
            except Exception as e:
                latency_ms = (time.perf_counter() - guard_start) * 1000
                
                if self._config.fail_on_error:
                    result = GuardrailResult.blocked_result(
                        guardrail_name=guard.name,
                        reason=f"Guardrail error: {type(e).__name__}",
                        confidence=1.0,
                        latency_ms=latency_ms,
                        metadata={"error": str(e), "error_type": type(e).__name__}
                    )
                else:
                    result = GuardrailResult.warning_result(
                        guardrail_name=guard.name,
                        reason=f"Guardrail error: {type(e).__name__}",
                        latency_ms=latency_ms,
                        metadata={"error": str(e), "error_type": type(e).__name__}
                    )
            
            # Record result
            results.append(result)
            
            # Collect warnings
            if result.action == GuardrailAction.WARN:
                warnings.append(result)
            
            # Handle actions
            if result.action == GuardrailAction.BLOCK:
                blocked_by = result.guardrail_name
                block_reason = result.reason
                break  # Fail-fast
            
            elif result.action == GuardrailAction.MODIFY:
                # Propagate modified input to next guardrail
                if result.modified_input is not None:
                    current_input = result.modified_input

                # Propagate filtered/scrubbed RAG documents to the next guard.
                # RAG guards (e.g. document_access_guard, context_poisoning_guard,
                # result_validation_guard) place the surviving document list in
                # result.metadata["filtered_documents"] when they remove or modify
                # documents. RequestContext is frozen, but its metadata dict can be
                # mutated in place, so we update the shared "rag_documents" entry the
                # downstream RAG guards read from.
                filtered_documents = result.metadata.get("filtered_documents")
                if filtered_documents is not None:
                    context.metadata["rag_documents"] = filtered_documents
            
            # Check total timeout
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            if elapsed_ms > self._config.total_timeout_ms:
                blocked_by = "pipeline"
                block_reason = f"Pipeline timeout exceeded ({elapsed_ms:.1f}ms)"
                break
        
        total_latency_ms = (time.perf_counter() - start_time) * 1000
        
        return PipelineResult(
            passed=blocked_by is None,
            final_input=current_input,
            original_input=input_text,
            blocked_by=blocked_by,
            block_reason=block_reason,
            guardrail_results=results,
            warnings=warnings,
            total_latency_ms=total_latency_ms,
            request_context=context
        )
    
    def __repr__(self) -> str:
        guard_names = [g.name for g in self._guardrails]
        return f"GuardrailPipeline(guards={guard_names})"


# Convenience function for simple use cases
async def run_guardrails(
    input_text: str,
    guardrails: list[Guardrail],
    context: RequestContext,
    config: PipelineConfig | None = None
) -> PipelineResult:
    """
    One-shot guardrail execution without managing a pipeline instance.
    
    Use this for simple cases. For production, create a pipeline once
    and reuse it (to avoid repeated initialization).
    """
    pipeline = GuardrailPipeline(guardrails, config)
    return await pipeline.process(input_text, context)
