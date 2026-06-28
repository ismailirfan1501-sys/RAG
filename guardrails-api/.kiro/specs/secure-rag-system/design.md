# Design Document: Secure RAG System

## Overview

This design adds five RAG-specific security guards to the existing AI Guardrails API pipeline. These guards protect Retrieval-Augmented Generation workflows by validating queries for retrieval manipulation, enforcing document access control, detecting context window poisoning, validating retrieval result safety, and verifying citation integrity.

The RAG guards integrate into the existing sequential pipeline architecture. They execute after the standard guards (Schema, Injection, PII, Topic) and follow the same signal-based pattern: each guard emits a `GuardrailResult` with metadata signals that flow to the policy engine for tenant-specific decisions. The fail-fast behavior is preserved — a block from any RAG guard halts the pipeline.

### Key Design Decisions

1. **RAG context passed via RequestContext.metadata** — Rather than creating a new request model that breaks the existing API, RAG documents are passed in the `metadata` field of `RequestContext`. This preserves backward compatibility while enabling RAG-specific processing.

2. **New API endpoint for RAG requests** — A dedicated `POST /api/v1/rag-check` endpoint accepts the richer RAG request body (query + documents). Internally it builds the same `RequestContext` and feeds the pipeline.

3. **Guards skip gracefully when no RAG context** — Each RAG guard checks for the presence of RAG data in context metadata. If absent, it returns a pass result immediately. This means the standard `/api/v1/check` endpoint continues working unchanged.

4. **Hierarchical access levels as integer ranks** — Access levels (public=1, internal=2, confidential=3, restricted=4) are compared numerically. A user at rank N can access documents at rank ≤ N.

5. **Source registry loaded at startup** — The citation guard loads the source registry file once during `initialize()` and caches it in memory. This avoids per-request file I/O.

## Architecture

### System Context

```mermaid
graph TD
    Client[Client Application] --> API[FastAPI Server]
    API --> Pipeline[Pipeline Router]
    
    subgraph "Standard Guards"
        SG[Schema Guard]
        IG[Injection Guard]
        PG[PII Guard]
        TG[Topic Guard]
    end
    
    subgraph "RAG Guards"
        RG[Retrieval Guard]
        DAG[Document Access Guard]
        CPG[Context Poisoning Guard]
        RVG[Result Validation Guard]
        CG[Citation Guard]
    end
    
    Pipeline --> SG --> IG --> PG --> TG
    TG --> RG --> DAG --> CPG --> RVG --> CG
    CG --> PE[Policy Engine]
    PE --> Decision{Decision}
    Decision -->|Allow| Allow[Return Clean Input + Safe Docs]
    Decision -->|Block| Block[Return Block Response]
    Decision -->|Warn| Warn[Return Warning + Input]
    
    style RG fill:#e8f5e8
    style DAG fill:#fff3e0
    style CPG fill:#ffebee
    style RVG fill:#f3e5f5
    style CG fill:#e1f5fe
```

### Request Flow for RAG Requests

```mermaid
sequenceDiagram
    participant Client
    participant API as /api/v1/rag-check
    participant Pipeline
    participant StdGuards as Standard Guards
    participant RAGGuards as RAG Guards
    participant PolicyEngine

    Client->>API: POST {query, documents[], user_id, tenant_id}
    API->>API: Validate RAG request schema (Pydantic)
    API->>Pipeline: process(query, context_with_rag_docs)
    
    Pipeline->>StdGuards: Schema → Injection → PII → Topic
    StdGuards-->>Pipeline: GuardrailResults (signals)
    
    alt Standard guard blocks
        Pipeline-->>API: PipelineResult(blocked)
        API-->>Client: 403 + reason
    end
    
    Pipeline->>RAGGuards: Retrieval → Access → Poisoning → Validation → Citation
    
    Note over RAGGuards: Each guard reads docs from context.metadata["rag_documents"]
    Note over RAGGuards: Guards may filter/modify the document list
    
    RAGGuards-->>Pipeline: GuardrailResults (signals + modified docs)
    
    Pipeline->>PolicyEngine: evaluate(all_signals, context)
    PolicyEngine-->>Pipeline: PolicyDecision
    
    alt Blocked
        Pipeline-->>API: PipelineResult(blocked)
        API-->>Client: 403 + reason + guard details
    else Passed/Modified
        Pipeline-->>API: PipelineResult(passed, safe_docs)
        API-->>Client: 200 + safe_input + filtered_documents
    end
```

### Component Interaction

```mermaid
graph LR
    subgraph "Request Layer"
        RAGReq[RAGCheckRequest]
        Ctx[RequestContext]
    end
    
    subgraph "Guard Layer"
        RG[RetrievalGuard]
        DAG[DocumentAccessGuard]
        CPG[ContextPoisoningGuard]
        RVG[ResultValidationGuard]
        CG[CitationGuard]
    end
    
    subgraph "Data Layer"
        DocModel[RAGDocument model]
        ACL[Access Level Hierarchy]
        SrcReg[Source Registry]
        Patterns[Manipulation Patterns]
    end
    
    subgraph "Config Layer"
        YAML[config/default.yaml]
        RAGCfg[RAGGuardsConfig]
    end
    
    RAGReq --> Ctx
    Ctx --> RG
    Ctx --> DAG
    Ctx --> CPG
    Ctx --> RVG
    Ctx --> CG
    
    RG --> Patterns
    DAG --> ACL
    CPG --> Patterns
    CG --> SrcReg
    
    YAML --> RAGCfg
    RAGCfg --> RG
    RAGCfg --> DAG
    RAGCfg --> CPG
    RAGCfg --> RVG
    RAGCfg --> CG
```

## Components and Interfaces

### New Guards

| Guard | File | Base Class | Modifies Input | Timeout |
|-------|------|-----------|----------------|---------|
| RetrievalGuard | `app/guardrails/retrieval_guard.py` | `SyncGuardrail` | No | 1ms |
| DocumentAccessGuard | `app/guardrails/document_access_guard.py` | `SyncGuardrail` | Yes (filters docs) | 1ms |
| ContextPoisoningGuard | `app/guardrails/context_poisoning_guard.py` | `SyncGuardrail` | Yes (removes poisoned docs) | 2ms |
| ResultValidationGuard | `app/guardrails/result_validation_guard.py` | `SyncGuardrail` | Yes (scrubs PII in docs) | 5000ms |
| CitationGuard | `app/guardrails/citation_guard.py` | `SyncGuardrail` | No | per-pipeline config |

### Guard Interfaces

Each guard follows the existing pattern:

```python
class RetrievalGuard(SyncGuardrail):
    name: ClassVar[str] = "retrieval_guard"
    description: ClassVar[str] = "Detects query manipulation targeting retrieval systems"
    can_modify: ClassVar[bool] = False
    default_timeout_ms: ClassVar[float] = 1.0

    def __init__(self, config: RetrievalGuardConfig | None = None): ...
    def check_sync(self, input_text: str, context: RequestContext) -> GuardrailResult: ...
```

### RAG Document Flow Through Guards

The document list is carried in `context.metadata["rag_documents"]`. When a guard modifies the document set (filtering or scrubbing), it stores the updated list in its result metadata under `"filtered_documents"`. The pipeline propagates this to subsequent guards by updating `context.metadata["rag_documents"]` before calling the next RAG guard.

This requires a small extension to the pipeline's `process()` method: after a RAG guard returns a MODIFY result, the pipeline reads `result.metadata.get("filtered_documents")` and updates the context for the next guard.

### API Endpoint

```python
@app.post("/api/v1/rag-check", response_model=RAGGuardrailResponse)
async def rag_check_input(request: RAGCheckRequest) -> RAGGuardrailResponse:
    """Check RAG query + documents through all guardrails."""
    ...
```

### Configuration Integration

The `GuardsConfig` Pydantic model gains a new optional field:

```python
class GuardsConfig(BaseModel):
    schema_guard: SchemaGuardConfig = ...
    injection: InjectionGuardConfig = ...
    pii: PIIGuardConfig = ...
    topic: TopicGuardConfig = ...
    rag: RAGGuardsConfig | None = None  # New
```

## Data Models

### RAG Request Model

```python
class RAGDocument(BaseModel):
    """A single retrieved document in a RAG request."""
    content: str = Field(..., min_length=1, max_length=50_000)
    source_id: str = Field(..., description="Source identifier")
    access_level: str = Field(..., description="One of: public, internal, confidential, restricted")
    content_hash: str | None = Field(default=None, description="SHA-256 hash of content")
    metadata: dict[str, Any] = Field(default_factory=dict)


class RAGCheckRequest(BaseModel):
    """Request to check a RAG interaction through guardrails."""
    query: str = Field(..., min_length=1, max_length=10_000)
    documents: list[RAGDocument] = Field(..., min_length=0, max_length=50)
    user_id: str = Field(...)
    tenant_id: str = Field(default="default")
    session_id: str | None = None
    user_access_level: str = Field(
        default="public",
        description="User's highest role-derived access level"
    )
```

### RAG Response Model

```python
class RAGGuardrailResponse(BaseModel):
    """Response from RAG guardrail check."""
    passed: bool
    safe_input: str
    safe_documents: list[RAGDocument]  # Filtered/scrubbed document set
    blocked: bool
    block_reason: str | None = None
    documents_removed: int = 0
    documents_modified: int = 0
    guardrail_results: list[GuardrailCheckResult] = []
    warnings: list[str] = []
    total_latency_ms: float
    request_id: str
```

### Access Level Hierarchy

```python
class AccessLevel(str, Enum):
    PUBLIC = "public"         # rank 1
    INTERNAL = "internal"     # rank 2
    CONFIDENTIAL = "confidential"  # rank 3
    RESTRICTED = "restricted"      # rank 4

ACCESS_RANK: dict[str, int] = {
    "public": 1,
    "internal": 2,
    "confidential": 3,
    "restricted": 4,
}
```

### Guard Configuration Models

```python
class RetrievalGuardConfig(BaseModel):
    enabled: bool = True
    block_threshold: float = Field(default=0.7, ge=0.0, le=1.0)
    warn_threshold: float = Field(default=0.4, ge=0.0, le=1.0)
    max_decode_layers: int = Field(default=3, ge=1, le=10)


class DocumentAccessGuardConfig(BaseModel):
    enabled: bool = True
    mode: Literal["enforce", "audit", "disabled"] = "enforce"


class ContextPoisoningGuardConfig(BaseModel):
    enabled: bool = True
    block_threshold: float = Field(default=0.7, ge=0.0, le=1.0)
    warn_threshold: float = Field(default=0.4, ge=0.0, le=1.0)


class ResultValidationGuardConfig(BaseModel):
    enabled: bool = True
    pii_mode: Literal["block", "scrub", "warn"] = "scrub"
    topic_mode: Literal["block", "warn", "pass"] = "warn"


class CitationGuardConfig(BaseModel):
    enabled: bool = True
    mode: Literal["strict", "warn-only", "disabled"] = "warn-only"
    source_registry_path: str | None = None


class RAGGuardsConfig(BaseModel):
    enabled: bool = True
    retrieval: RetrievalGuardConfig = Field(default_factory=RetrievalGuardConfig)
    document_access: DocumentAccessGuardConfig = Field(default_factory=DocumentAccessGuardConfig)
    context_poisoning: ContextPoisoningGuardConfig = Field(default_factory=ContextPoisoningGuardConfig)
    result_validation: ResultValidationGuardConfig = Field(default_factory=ResultValidationGuardConfig)
    citation: CitationGuardConfig = Field(default_factory=CitationGuardConfig)
```

### YAML Configuration Extension

```yaml
guards:
  # ... existing guards ...
  
  rag:
    enabled: true
    retrieval:
      enabled: true
      block_threshold: 0.7
      warn_threshold: 0.4
    document_access:
      enabled: true
      mode: "enforce"  # enforce, audit, disabled
    context_poisoning:
      enabled: true
      block_threshold: 0.7
      warn_threshold: 0.4
    result_validation:
      enabled: true
      pii_mode: "scrub"
      topic_mode: "warn"
    citation:
      enabled: true
      mode: "warn-only"  # strict, warn-only, disabled
      source_registry_path: null
```

### Source Registry Format

```yaml
# config/source_registry.yaml
sources:
  - id: "kb-001"
    name: "Company Handbook"
    verified: true
  - id: "kb-002"
    name: "Technical Documentation"
    verified: true
  - id: "ext-001"
    name: "External Reference"
    verified: false
```

### Signal Metadata Structures

Each guard emits signals in its `GuardrailResult.metadata["signals"]` for the policy engine:

**RetrievalGuard signals:**
```python
{
    "score": 0.85,
    "attack_category": "embedding_override",  # or vector_search_exploit, metadata_filter_injection, encoding_evasion
    "matched_pattern": "pattern_name",
    "decode_layers_used": 1,
}
```

**DocumentAccessGuard signals:**
```python
{
    "documents_checked": 5,
    "documents_removed": 2,
    "removed_document_ids": ["doc-3", "doc-5"],
    "user_access_rank": 2,
}
```

**ContextPoisoningGuard signals:**
```python
{
    "documents_checked": 5,
    "documents_flagged": 1,
    "flagged_details": [
        {
            "document_index": 2,
            "source_id": "kb-003",
            "confidence": 0.9,
            "category": "instruction_override",
            "payload_start": 150,
            "payload_end": 210,
        }
    ],
}
```

**ResultValidationGuard signals:**
```python
{
    "documents_checked": 5,
    "pii_found_in": [0, 3],
    "blocked_topics_in": [2],
    "documents_scrubbed": 2,
    "documents_blocked": 0,
}
```

**CitationGuard signals:**
```python
{
    "documents_checked": 5,
    "source_verified": 3,
    "source_unverified": 1,
    "hash_mismatches": 0,
    "no_citation_metadata": 1,
}
```



## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Valid RAG request acceptance

*For any* RAG request containing a query between 1 and 10,000 characters and a list of 0–50 documents where each document has a content field (1–50,000 characters), a non-empty source identifier, and a valid access level, the Guardrails API shall accept the request without a 422 validation error.

**Validates: Requirements 1.1**

### Property 2: Missing field rejection identifies correct documents

*For any* RAG request containing a list of documents where one or more documents are missing required metadata fields (source identifier or access level), the 422 error response shall contain the exact field names missing and the correct zero-based indices of all invalid documents in the list.

**Validates: Requirements 1.2**

### Property 3: Zero documents skips RAG guards

*For any* RAG request containing zero retrieved documents, the pipeline result shall contain no results from RAG-specific guards (retrieval_guard, document_access_guard, context_poisoning_guard, result_validation_guard, citation_guard), and the query shall still be processed by standard guards.

**Validates: Requirements 1.4, 7.7**

### Property 4: Retrieval guard threshold partitioning

*For any* user query and configured block threshold B and warn threshold W (where 0 ≤ W ≤ B ≤ 1), the Retrieval Guard shall produce: a block signal if the computed manipulation score ≥ B, a warn signal if W ≤ score < B, and a pass signal with score 0.0 if the query matches no patterns. Furthermore, block and warn signals shall include a valid attack category and matched pattern identifier.

**Validates: Requirements 2.1, 2.4, 2.5, 2.6**

### Property 5: Encoding layers do not evade detection

*For any* manipulation pattern that would be detected in plaintext, encoding it with up to 3 layers of nesting (base64, unicode substitution, or leetspeak) shall still result in detection by the Retrieval Guard with the same or higher manipulation score.

**Validates: Requirements 2.2**

### Property 6: Document access filtering by hierarchical rank

*For any* user with access rank N (1–4) and any set of retrieved documents with access ranks R₁...Rₖ, the Document Access Guard shall produce a filtered document set containing exactly those documents where Rᵢ ≤ N, and all documents where Rᵢ > N shall be removed.

**Validates: Requirements 3.2, 3.4**

### Property 7: Missing access level defaults to restricted

*For any* retrieved document that does not include an access level field, the Document Access Guard shall treat it as having rank 4 (restricted), meaning only users with access rank 4 may access it.

**Validates: Requirements 3.6**

### Property 8: All documents unauthorized produces block

*For any* set of retrieved documents where every document has an access rank exceeding the requesting user's rank, the Document Access Guard shall produce a block signal (not a modify signal with an empty document list).

**Validates: Requirements 3.3**

### Property 9: Context poisoning detection with payload metadata

*For any* retrieved document containing an embedded instruction pattern (system prompt override, role reassignment, delimiter injection, or hidden content), the Context Poisoning Guard shall flag it with a confidence score in [0.0, 1.0] and signal metadata containing the poisoning category, confidence, and the start and end character positions of the detected payload.

**Validates: Requirements 4.1, 4.6**

### Property 10: Zero-width character detection

*For any* retrieved document containing one or more zero-width or invisible Unicode characters (U+200B, U+200C, U+200D, U+2060–U+2064, U+FE00–U+FE0F), the Context Poisoning Guard shall detect and flag the hidden content with a non-zero poisoning confidence score.

**Validates: Requirements 4.2**

### Property 11: Poisoning threshold partitioning

*For any* retrieved document with a computed poisoning confidence score S and configured block threshold B and warn threshold W, the Context Poisoning Guard shall: remove the document and produce a modify signal if S > B, retain the document and produce a warn signal if W < S ≤ B, and take no action on the document if S ≤ W.

**Validates: Requirements 4.3, 4.7**

### Property 12: All documents poisoned produces block

*For any* set of retrieved documents where every document has a poisoning confidence score exceeding the configured block threshold, the Context Poisoning Guard shall produce a block signal rather than a modify signal with an empty set.

**Validates: Requirements 4.4**

### Property 13: PII handling per document preserves clean documents

*For any* set of retrieved documents where some contain PII and some do not, the Result Validation Guard in "scrub" mode shall produce a modify signal where: documents with PII have their PII replaced by redaction tokens, and documents without PII are returned with content exactly unchanged.

**Validates: Requirements 5.1, 5.3**

### Property 14: Topic keyword matching per document

*For any* set of retrieved documents, the Result Validation Guard shall flag exactly those documents containing keywords matching the configured blocked topic list, and shall not flag documents without matching keywords.

**Validates: Requirements 5.2**

### Property 15: Clean documents pass unchanged

*For any* set of retrieved documents containing no PII patterns and no blocked topic keywords, the Result Validation Guard shall produce a pass signal and the output document set shall be identical to the input document set.

**Validates: Requirements 5.5**

### Property 16: Content hash integrity verification (round-trip)

*For any* retrieved document with content C, computing SHA-256(C) and setting it as the content_hash field shall always result in a pass from the Citation Guard. Conversely, for any document where the content has been modified after hashing (content ≠ original), the Citation Guard shall produce a block result indicating tampering.

**Validates: Requirements 6.2, 6.4**

### Property 17: Source registry verification

*For any* retrieved document with a source identifier, the Citation Guard shall produce a pass result if and only if the source identifier exists in the configured source registry. If the source identifier is absent from the registry, the Citation Guard shall produce a warn result containing the unverified source identifier.

**Validates: Requirements 6.1, 6.3**

### Property 18: RAG pipeline fail-fast on block

*For any* RAG guard that produces a block signal, no subsequent guard in the pipeline (whether RAG or standard) shall execute, and the pipeline result shall identify the blocking guard.

**Validates: Requirements 7.3**

### Property 19: Per-guard independent enable/disable

*For any* combination of enabled/disabled RAG guards in configuration, the pipeline shall execute exactly the set of guards marked as enabled and skip all guards marked as disabled, while maintaining the fixed execution order among enabled guards.

**Validates: Requirements 7.6**

### Property 20: Invalid configuration prevents startup

*For any* RAG configuration containing a threshold value outside [0.0, 1.0] or an unrecognized mode string or a source registry path that does not resolve to an existing file, the Guardrails API shall fail to start and log a validation error identifying the invalid parameter.

**Validates: Requirements 8.4**

## Error Handling

### Guard-Level Error Handling

Each RAG guard follows the existing pipeline contract: guards should not raise exceptions. Instead, they catch internal errors and return appropriate results:

| Error Condition | Guard Behavior | Pipeline Behavior |
|----------------|---------------|-------------------|
| Invalid document structure in context | Return pass (skip gracefully) | Continue to next guard |
| Pattern regex compilation failure | Return pass with error metadata | Continue (guard degraded) |
| Source registry file unreadable | Return warn with registry_unavailable | Continue processing |
| Content hash algorithm not available | Return warn with hash_error metadata | Continue processing |
| Guard exceeds timeout | N/A (pipeline handles) | Block or warn per `fail_on_timeout` |
| Unhandled exception in guard | N/A (pipeline catches) | Block or warn per `fail_on_error` |

### Request-Level Error Handling

| Error | HTTP Status | Response |
|-------|-------------|----------|
| Missing required fields in RAGCheckRequest | 422 | Pydantic validation error with field names and indices |
| Document count > 50 | 422 | `{"detail": "Document count 53 exceeds maximum of 50"}` |
| Document content > 50,000 chars | 422 | `{"detail": "Document at index 3 exceeds maximum content length of 50000"}` |
| Pipeline not initialized | 503 | `{"detail": "Pipeline not initialized"}` |
| Internal server error | 500 | `{"detail": "Internal server error"}` (with error logged) |

### Observability Error Resilience

If structured log emission or Prometheus metrics recording fails during a RAG guard event:
- The request continues processing without interruption
- An internal `observability_errors_total` counter is incremented
- The error is logged to stderr as a fallback

## Testing Strategy

### Dual Testing Approach

This feature uses both unit tests and property-based tests for comprehensive coverage.

#### Property-Based Testing

**Library:** [Hypothesis](https://hypothesis.readthedocs.io/) (Python PBT library)

**Configuration:**
- Minimum 100 examples per property test
- Each test tagged with: `# Feature: secure-rag-system, Property {N}: {property_text}`
- Tests in `tests/test_rag_properties.py`

**Properties to Implement:**
- Properties 1–20 from the Correctness Properties section above
- Focus on guards' pure logic (pattern matching, access control arithmetic, threshold comparison, hash verification)
- Use Hypothesis strategies to generate:
  - Random valid/invalid RAG documents
  - Random access level combinations
  - Random text with/without PII patterns
  - Random text with/without poisoning patterns
  - Random threshold configurations

**Key Generators:**
```python
from hypothesis import strategies as st

# Random access level
access_levels = st.sampled_from(["public", "internal", "confidential", "restricted"])

# Random RAG document
rag_documents = st.builds(
    RAGDocument,
    content=st.text(min_size=1, max_size=1000),
    source_id=st.text(min_size=1, max_size=50),
    access_level=access_levels,
    content_hash=st.one_of(st.none(), st.text(min_size=64, max_size=64)),
)

# Threshold pair (warn <= block)
threshold_pair = st.tuples(
    st.floats(min_value=0.0, max_value=1.0),
    st.floats(min_value=0.0, max_value=1.0),
).map(lambda t: (min(t), max(t)))  # (warn, block)
```

#### Unit Tests (Example-Based)

**Location:** `tests/test_retrieval_guard.py`, `tests/test_document_access_guard.py`, `tests/test_context_poisoning_guard.py`, `tests/test_result_validation_guard.py`, `tests/test_citation_guard.py`, `tests/test_rag_pipeline.py`

**Coverage focus:**
- Specific known attack patterns (concrete injection strings)
- Pipeline execution order verification
- Configuration loading from YAML
- API endpoint integration (HTTP 422 responses)
- Observability output format
- Edge cases: empty documents, exactly-at-threshold scores, max document count

#### Integration Tests

**Location:** `tests/test_rag_integration.py`

**Coverage:**
- Full request flow through `/api/v1/rag-check` endpoint
- Standard + RAG guard pipeline execution
- Policy engine evaluation with RAG signals
- Performance benchmarks (p95 latency targets)
- Source registry file loading

### Test Execution

```bash
# Run all tests
pytest tests/ -v

# Run only RAG property tests
pytest tests/test_rag_properties.py -v --hypothesis-show-statistics

# Run with coverage
pytest tests/ --cov=app/guardrails --cov-report=html
```
