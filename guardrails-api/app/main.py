"""
FastAPI application for AI Guardrails.

Production-ready endpoint for validating LLM inputs.
"""

import uuid
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_config
from app.observability import StructuredLogger, MetricsCollector, get_prometheus_metrics
from app.models.guardrail import RequestContext
from app.models.requests import GuardrailRequest, BatchGuardrailRequest
from app.models.responses import GuardrailResponse, GuardrailCheckResult, BatchGuardrailResponse
from app.models.rag import RAGCheckRequest, RAGGuardrailResponse, RAGDocument
from app.guardrails import (
    GuardrailPipeline,
    PipelineConfig,
    SchemaGuard,
    SchemaGuardConfig as SchemaGuardCfg,
    InjectionGuard,
    InjectionGuardConfig as InjectionGuardCfg,
    PIIGuard,
    PIIGuardConfig as PIIGuardCfg,
    TopicGuard,
    TopicGuardConfig as TopicGuardCfg,
    TopicConfig,
    RetrievalGuard,
    DocumentAccessGuard,
    ContextPoisoningGuard,
    ResultValidationGuard,
    CitationGuard,
)
from app.policies import PolicyEngine, Policy


# Global instances
pipeline: GuardrailPipeline | None = None
policy_engine: PolicyEngine | None = None


def build_pipeline_from_config() -> GuardrailPipeline:
    """Build pipeline from YAML config."""
    cfg = get_config()
    guards = []
    
    if cfg.guards.schema_guard.enabled:
        guards.append(SchemaGuard(config=SchemaGuardCfg(
            max_length=cfg.guards.schema_guard.max_length,
            min_length=cfg.guards.schema_guard.min_length,
            control_char_action=cfg.guards.schema_guard.control_char_action,
        )))
    
    if cfg.guards.injection.enabled:
        guards.append(InjectionGuard(config=InjectionGuardCfg(
            block_threshold=cfg.guards.injection.block_threshold,
            warn_threshold=cfg.guards.injection.warn_threshold,
            enable_pattern_matching=cfg.guards.injection.enable_pattern_matching,
            enable_heuristics=cfg.guards.injection.enable_heuristics,
        )))
    
    if cfg.guards.pii.enabled:
        guards.append(PIIGuard(config=PIIGuardCfg(
            mode=cfg.guards.pii.mode,
            detect_ssn=cfg.guards.pii.detect_ssn,
            detect_credit_card=cfg.guards.pii.detect_credit_card,
            detect_phone=cfg.guards.pii.detect_phone,
            detect_email=cfg.guards.pii.detect_email,
            validate_credit_card=cfg.guards.pii.validate_credit_card,
        )))
    
    if cfg.guards.topic.enabled:
        guards.append(TopicGuard(config=TopicGuardCfg(
            off_topic_action=cfg.guards.topic.off_topic_action,
            allowed_topics=[
                TopicConfig(name=t.name, keywords=t.keywords, weight=t.weight)
                for t in cfg.guards.topic.allowed_topics
            ],
            blocked_topics=[
                TopicConfig(name=t.name, keywords=t.keywords, weight=t.weight)
                for t in cfg.guards.topic.blocked_topics
            ],
        )))
    
    # RAG guards (appended after standard guards, in fixed order).
    # Only added when the RAG section is present and enabled. Each guard
    # additionally respects its own per-guard `enabled` flag.
    rag_cfg = cfg.guards.rag
    if rag_cfg is not None and rag_cfg.enabled:
        if rag_cfg.retrieval.enabled:
            guards.append(RetrievalGuard(config=rag_cfg.retrieval))

        if rag_cfg.document_access.enabled:
            guards.append(DocumentAccessGuard(config=rag_cfg.document_access))

        if rag_cfg.context_poisoning.enabled:
            guards.append(ContextPoisoningGuard(config=rag_cfg.context_poisoning))

        if rag_cfg.result_validation.enabled:
            guards.append(ResultValidationGuard(config=rag_cfg.result_validation))

        if rag_cfg.citation.enabled:
            guards.append(CitationGuard(config=rag_cfg.citation))

    return GuardrailPipeline(
        guardrails=guards,
        config=PipelineConfig(
            total_timeout_ms=cfg.pipeline.total_timeout_ms,
            fail_on_timeout=cfg.pipeline.fail_on_timeout,
            fail_on_error=cfg.pipeline.fail_on_error,
        )
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize and cleanup pipeline."""
    global pipeline, policy_engine
    
    cfg = get_config()
    pipeline = build_pipeline_from_config()
    await pipeline.initialize()
    
    # Build policy engine
    policy_engine = PolicyEngine(policies=[
        Policy(
            name=p.name,
            description=p.description,
            priority=p.priority,
            tenant_types=p.tenant_types,
            user_roles=p.user_roles,
            min_injection_score=p.min_injection_score,
            pii_types_present=p.pii_types_present,
            blocked_topics=p.blocked_topics,
            action=p.action,
            reason=p.reason,
        )
        for p in cfg.policies
    ])
    
    yield
    await pipeline.shutdown()


app = FastAPI(
    title="AI Guardrails API",
    description="Production-grade input validation for LLM systems",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {"status": "healthy", "guards_loaded": pipeline is not None}


@app.get("/api/v1/guards")
async def list_guards():
    """List all available guards and their configuration."""
    if pipeline is None:
        raise HTTPException(status_code=503, detail="Pipeline not initialized")
    
    cfg = get_config()
    guards_info = []
    
    for guard in pipeline.guardrails:
        guard_config = getattr(cfg.guards, guard.name.replace("_guard", ""), {})
        guards_info.append({
            "name": guard.name,
            "description": guard.description,
            "enabled": getattr(guard_config, "enabled", True),
            "version": getattr(guard, "version", "1.0.0"),
        })
    
    return {
        "guards": guards_info,
        "total_count": len(guards_info),
        "pipeline_timeout_ms": cfg.pipeline.total_timeout_ms
    }


@app.get("/api/v1/config")
async def get_config_info():
    """Get current configuration summary (without sensitive details)."""
    cfg = get_config()
    
    return {
        "server": {
            "host": cfg.server.host,
            "port": cfg.server.port
        },
        "pipeline": {
            "total_timeout_ms": cfg.pipeline.total_timeout_ms,
            "fail_on_timeout": cfg.pipeline.fail_on_timeout,
            "fail_on_error": cfg.pipeline.fail_on_error
        },
        "guards": {
            "schema_guard": {"enabled": cfg.guards.schema_guard.enabled},
            "injection": {"enabled": cfg.guards.injection.enabled},
            "pii": {"enabled": cfg.guards.pii.enabled},  
            "topic": {"enabled": cfg.guards.topic.enabled}
        },
        "policies_count": len(cfg.policies)
    }


@app.get("/api/v1/metrics")
async def get_metrics():
    """Get basic system metrics."""
    if pipeline is None:
        raise HTTPException(status_code=503, detail="Pipeline not initialized")
    
    return MetricsCollector.get_all_metrics()


@app.get("/metrics")
async def prometheus_metrics():
    """Prometheus metrics endpoint."""
    return Response(
        content=get_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8"
    )


@app.post("/api/v1/validate", response_model=GuardrailResponse)
async def validate_input(request: GuardrailRequest) -> GuardrailResponse:
    """
    Validate input without applying modifications (dry-run mode).
    
    Similar to /check but doesn't apply PII scrubbing or modifications.
    Useful for testing and policy validation.
    """
    if pipeline is None or policy_engine is None:
        raise HTTPException(status_code=503, detail="Pipeline not initialized")
    
    request_id = str(uuid.uuid4())[:8]
    
    context = RequestContext(
        request_id=request_id,
        user_id=request.user_id,
        tenant_id=request.tenant_id,
        session_id=request.session_id,
        metadata={"tenant_type": getattr(request, "tenant_type", "default"), "dry_run": True},
    )
    
    # Run guards in validation mode (no modifications)
    result = await pipeline.process(request.message, context)
    
    # Don't modify input in validation mode
    safe_input = request.message
    
    # Still run policy evaluation
    signals = {r.guardrail_name: r.metadata.get("signals", {}) for r in result.guardrail_results}
    policy_block = None
    if result.passed:
        policy_decision = policy_engine.evaluate(signals, context)
        if policy_decision.action == "block":
            policy_block = policy_decision
    
    is_blocked = not result.passed or policy_block is not None
    block_reason = result.block_reason if not result.passed else (
        policy_block.reason if policy_block else None
    )
    
    return GuardrailResponse(
        passed=not is_blocked,
        safe_input=safe_input,  # Original input, unmodified
        blocked=is_blocked,
        block_reason=block_reason,
        guardrail_results=[
            GuardrailCheckResult(
                name=r.guardrail_name,
                action=r.action.value,
                passed=r.passed,
                reason=r.reason,
                confidence=r.confidence,
                latency_ms=r.latency_ms,
            )
            for r in result.guardrail_results
        ],
        warnings=[w.reason for w in result.warnings if w.reason],
        total_latency_ms=result.total_latency_ms,
        request_id=request_id,
    )


@app.post("/api/v1/check", response_model=GuardrailResponse)
async def check_input(request: GuardrailRequest) -> GuardrailResponse:
    """
    Check user input through all guardrails and policies.
    
    Returns safe input if passed, or rejection details if blocked.
    """
    if pipeline is None or policy_engine is None:
        raise HTTPException(status_code=503, detail="Pipeline not initialized")
    
    request_id = str(uuid.uuid4())[:8]
    start_time = time.time()
    
    try:
        context = RequestContext(
            request_id=request_id,
            user_id=request.user_id,
            tenant_id=request.tenant_id,
            session_id=request.session_id,
            metadata={"tenant_type": getattr(request, "tenant_type", "default")},
        )
        
        # Run guards
        result = await pipeline.process(request.message, context)
        
        # Log individual guard executions
        for guard_result in result.guardrail_results:
            StructuredLogger.log_guard_execution(
                request_id=request_id,
                guard_name=guard_result.guardrail_name,
                action=guard_result.action.value,
                latency_ms=guard_result.latency_ms,
                confidence=guard_result.confidence,
                reason=guard_result.reason,
            )
            
            # Record metrics
            MetricsCollector.record_guard_latency(guard_result.guardrail_name, guard_result.latency_ms)
            
            if guard_result.action.value == "block":
                MetricsCollector.increment_guard_blocks(guard_result.guardrail_name)
            elif guard_result.action.value == "warn":
                MetricsCollector.increment_guard_warnings(guard_result.guardrail_name)
            
            # Track specific detections
            if guard_result.guardrail_name == "injection_guard" and guard_result.action.value == "block":
                MetricsCollector.increment_injection_detection()
            elif guard_result.guardrail_name == "topic_guard" and guard_result.action.value == "block":
                MetricsCollector.increment_topic_violation()
        
        # Aggregate signals from all guards
        signals = {r.guardrail_name: r.metadata.get("signals", {}) for r in result.guardrail_results}
        
        # If guards passed, evaluate policies
        policy_block = None
        if result.passed:
            policy_decision = policy_engine.evaluate(signals, context)
            if policy_decision.action == "block":
                policy_block = policy_decision
                MetricsCollector.increment_policy_blocks()
                StructuredLogger.log_policy_decision(
                    request_id=request_id,
                    policy_name=policy_decision.policy_name or "unknown",
                    action=policy_decision.action,
                    reason=policy_decision.reason,
                    signals=signals,
                )
        
        # Determine final result
        is_blocked = not result.passed or policy_block is not None
        block_reason = result.block_reason if not result.passed else (
            policy_block.reason if policy_block else None
        )
        
        # Determine result type for metrics
        if is_blocked:
            result_type = "blocked"
        elif result.final_input != request.message:
            result_type = "modified"
        else:
            result_type = "passed"
        
        # Record metrics
        MetricsCollector.increment_requests(result_type)
        
        # Log the request
        StructuredLogger.log_request(
            request_id=request_id,
            user_id=request.user_id,
            tenant_id=request.tenant_id,
            message_length=len(request.message),
            result=result_type,
            latency_ms=result.total_latency_ms,
            guard_results=[r.guardrail_name for r in result.guardrail_results],
            block_reason=block_reason,
        )
        
        response = GuardrailResponse(
            passed=not is_blocked,
            safe_input=result.final_input,
            blocked=is_blocked,
            block_reason=block_reason,
            guardrail_results=[
                GuardrailCheckResult(
                    name=r.guardrail_name,
                    action=r.action.value,
                    passed=r.passed,
                    reason=r.reason,
                    confidence=r.confidence,
                    latency_ms=r.latency_ms,
                )
                for r in result.guardrail_results
            ],
            warnings=[w.reason for w in result.warnings if w.reason],
            total_latency_ms=result.total_latency_ms,
            request_id=request_id,
        )
        
        return response
        
    except Exception as e:
        # Log error
        import traceback
        MetricsCollector.increment_errors()
        StructuredLogger.log_error(
            request_id=request_id,
            error_type=type(e).__name__,
            error_message=str(e),
            stack_trace=traceback.format_exc(),
        )
        raise HTTPException(status_code=500, detail="Internal server error")


@app.post("/api/v1/batch-check", response_model=BatchGuardrailResponse)
async def batch_check_inputs(request: BatchGuardrailRequest) -> BatchGuardrailResponse:
    """
    Check multiple inputs through guardrails in a single request.
    
    Processes up to 100 messages efficiently. Can fail-fast on first block
    or process all messages and return comprehensive results.
    """
    if pipeline is None or policy_engine is None:
        raise HTTPException(status_code=503, detail="Pipeline not initialized")
    
    batch_id = str(uuid.uuid4())[:8]
    results = []
    total_latency = 0.0
    
    for i, message in enumerate(request.messages):
        request_id = f"{batch_id}-{i:03d}"
        
        context = RequestContext(
            request_id=request_id,
            user_id=request.user_id,
            tenant_id=request.tenant_id,
            session_id=request.session_id,
            metadata={"tenant_type": getattr(request, "tenant_type", "default"), "batch_index": i},
        )
        
        # Run guards for this message
        result = await pipeline.process(message, context)
        
        # Aggregate signals
        signals = {r.guardrail_name: r.metadata.get("signals", {}) for r in result.guardrail_results}
        
        # Evaluate policies
        policy_block = None
        if result.passed:
            policy_decision = policy_engine.evaluate(signals, context)
            if policy_decision.action == "block":
                policy_block = policy_decision
        
        # Determine final result for this message
        is_blocked = not result.passed or policy_block is not None
        block_reason = result.block_reason if not result.passed else (
            policy_block.reason if policy_block else None
        )
        
        message_response = GuardrailResponse(
            passed=not is_blocked,
            safe_input=result.final_input,
            blocked=is_blocked,
            block_reason=block_reason,
            guardrail_results=[
                GuardrailCheckResult(
                    name=r.guardrail_name,
                    action=r.action.value,
                    passed=r.passed,
                    reason=r.reason,
                    confidence=r.confidence,
                    latency_ms=r.latency_ms,
                )
                for r in result.guardrail_results
            ],
            warnings=[w.reason for w in result.warnings if w.reason],
            total_latency_ms=result.total_latency_ms,
            request_id=request_id,
        )
        
        results.append(message_response)
        total_latency += result.total_latency_ms
        
        # Fail-fast if requested and message was blocked
        if request.fail_fast and is_blocked:
            break
    
    return BatchGuardrailResponse(
        results=results,
        total_processed=len(results),
        total_passed=sum(1 for r in results if r.passed),
        total_blocked=sum(1 for r in results if r.blocked),
        total_latency_ms=total_latency,
        batch_id=batch_id,
    )


@app.post("/api/v1/rag-check", response_model=RAGGuardrailResponse)
async def rag_check_input(request: RAGCheckRequest) -> RAGGuardrailResponse:
    """
    Check a RAG query + retrieved documents through all guardrails.

    Runs the standard guards (schema, injection, PII, topic) followed by the
    RAG-specific guards (retrieval, document access, context poisoning, result
    validation, citation). RAG guards read the document set from
    ``context.metadata["rag_documents"]`` and may filter or scrub it in place.

    Returns the safe input, the surviving/scrubbed document set, and per-guard
    results. When the request contains zero documents the RAG guards skip
    naturally and ``safe_documents`` is an empty list.
    """
    if pipeline is None or policy_engine is None:
        raise HTTPException(status_code=503, detail="Pipeline not initialized")

    request_id = str(uuid.uuid4())[:8]

    try:
        # Snapshot the original documents as dicts so RAG guards can read/mutate
        # them and so the response can reconstruct the final safe set. Also keep
        # a source_id -> original content map for change detection.
        original_docs = [doc.model_dump() for doc in request.documents]
        original_count = len(original_docs)
        original_content_by_source: dict[str, str] = {
            d["source_id"]: d["content"] for d in original_docs
        }

        context = RequestContext(
            request_id=request_id,
            user_id=request.user_id,
            tenant_id=request.tenant_id,
            session_id=request.session_id,
            metadata={
                "tenant_type": getattr(request, "tenant_type", "default"),
                "rag_documents": [dict(d) for d in original_docs],
                "user_access_level": request.user_access_level,
            },
        )

        # Run guards (standard + RAG). RAG guards propagate filtered/scrubbed
        # docs through context.metadata["rag_documents"] (see task 9.1).
        result = await pipeline.process(request.query, context)

        # Log individual guard executions and record metrics.
        for guard_result in result.guardrail_results:
            StructuredLogger.log_guard_execution(
                request_id=request_id,
                guard_name=guard_result.guardrail_name,
                action=guard_result.action.value,
                latency_ms=guard_result.latency_ms,
                confidence=guard_result.confidence,
                reason=guard_result.reason,
            )
            MetricsCollector.record_guard_latency(guard_result.guardrail_name, guard_result.latency_ms)
            if guard_result.action.value == "block":
                MetricsCollector.increment_guard_blocks(guard_result.guardrail_name)
            elif guard_result.action.value == "warn":
                MetricsCollector.increment_guard_warnings(guard_result.guardrail_name)

        # Reconstruct the final safe document set from context metadata. Each
        # item is a dict; rebuild RAGDocument objects. Be defensive about items
        # that may already be RAGDocument instances.
        final_docs_raw = context.metadata.get("rag_documents", [])
        safe_documents: list[RAGDocument] = []
        for d in final_docs_raw:
            if isinstance(d, RAGDocument):
                safe_documents.append(d)
            else:
                safe_documents.append(RAGDocument(**d))

        # Compute removed/modified counts.
        documents_removed = original_count - len(safe_documents)
        documents_modified = 0
        for doc in safe_documents:
            original_content = original_content_by_source.get(doc.source_id)
            if original_content is not None and doc.content != original_content:
                documents_modified += 1

        # Aggregate signals from all guards for policy evaluation.
        signals = {r.guardrail_name: r.metadata.get("signals", {}) for r in result.guardrail_results}

        # If guards passed, evaluate policies.
        policy_block = None
        if result.passed:
            policy_decision = policy_engine.evaluate(signals, context)
            if policy_decision.action == "block":
                policy_block = policy_decision
                MetricsCollector.increment_policy_blocks()
                StructuredLogger.log_policy_decision(
                    request_id=request_id,
                    policy_name=policy_decision.policy_name or "unknown",
                    action=policy_decision.action,
                    reason=policy_decision.reason,
                    signals=signals,
                )

        # Determine final result.
        is_blocked = not result.passed or policy_block is not None
        block_reason = result.block_reason if not result.passed else (
            policy_block.reason if policy_block else None
        )

        # If blocked, the document set is not considered safe to forward.
        if is_blocked:
            safe_documents = []
            documents_removed = original_count
            documents_modified = 0

        # Result type for metrics.
        if is_blocked:
            result_type = "blocked"
        elif result.final_input != request.query or documents_removed > 0 or documents_modified > 0:
            result_type = "modified"
        else:
            result_type = "passed"
        MetricsCollector.increment_requests(result_type)

        # Log the request.
        StructuredLogger.log_request(
            request_id=request_id,
            user_id=request.user_id,
            tenant_id=request.tenant_id,
            message_length=len(request.query),
            result=result_type,
            latency_ms=result.total_latency_ms,
            guard_results=[r.guardrail_name for r in result.guardrail_results],
            block_reason=block_reason,
        )

        return RAGGuardrailResponse(
            passed=not is_blocked,
            safe_input=result.final_input,
            safe_documents=safe_documents,
            blocked=is_blocked,
            block_reason=block_reason,
            documents_removed=documents_removed,
            documents_modified=documents_modified,
            guardrail_results=[
                GuardrailCheckResult(
                    name=r.guardrail_name,
                    action=r.action.value,
                    passed=r.passed,
                    reason=r.reason,
                    confidence=r.confidence,
                    latency_ms=r.latency_ms,
                )
                for r in result.guardrail_results
            ],
            warnings=[w.reason for w in result.warnings if w.reason],
            total_latency_ms=result.total_latency_ms,
            request_id=request_id,
        )

    except Exception as e:
        import traceback
        MetricsCollector.increment_errors()
        StructuredLogger.log_error(
            request_id=request_id,
            error_type=type(e).__name__,
            error_message=str(e),
            stack_trace=traceback.format_exc(),
        )
        raise HTTPException(status_code=500, detail="Internal server error")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
