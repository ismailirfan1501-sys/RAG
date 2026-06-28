# Implementation Plan: Secure RAG System

## Overview

This plan implements five RAG-specific security guards (RetrievalGuard, DocumentAccessGuard, ContextPoisoningGuard, ResultValidationGuard, CitationGuard) that integrate into the existing sequential pipeline. The implementation follows an incremental approach: data models and configuration first, then individual guards, then pipeline integration and the new API endpoint, and finally observability.

## Tasks

- [ ] 1. Define RAG data models and configuration
  - [x] 1.1 Create RAG data models in `app/models/rag.py`
    - Define `RAGDocument` Pydantic model with fields: `content` (1–50,000 chars), `source_id`, `access_level`, `content_hash` (optional), `metadata` dict
    - Define `RAGCheckRequest` model with `query` (1–10,000 chars), `documents` (list, max 50), `user_id`, `tenant_id`, `session_id`, `user_access_level`
    - Define `RAGGuardrailResponse` model with `passed`, `safe_input`, `safe_documents`, `blocked`, `block_reason`, `documents_removed`, `documents_modified`, `guardrail_results`, `warnings`, `total_latency_ms`, `request_id`
    - Define `AccessLevel` enum and `ACCESS_RANK` mapping (public=1, internal=2, confidential=3, restricted=4)
    - _Requirements: 1.1, 1.2, 1.3, 1.5, 3.4_

  - [x] 1.2 Create RAG guard configuration models in `app/guardrails/rag_config.py`
    - Define `RetrievalGuardConfig` with `enabled`, `block_threshold`, `warn_threshold`, `max_decode_layers`
    - Define `DocumentAccessGuardConfig` with `enabled`, `mode` (enforce/audit/disabled)
    - Define `ContextPoisoningGuardConfig` with `enabled`, `block_threshold`, `warn_threshold`
    - Define `ResultValidationGuardConfig` with `enabled`, `pii_mode`, `topic_mode`
    - Define `CitationGuardConfig` with `enabled`, `mode` (strict/warn-only/disabled), `source_registry_path`
    - Define `RAGGuardsConfig` with `enabled` and nested guard configs
    - Add Pydantic validators for threshold ranges (0.0–1.0) and enum mode values
    - _Requirements: 8.1, 8.2, 8.3_

  - [x] 1.3 Extend YAML configuration loading in `app/config.py`
    - Add `rag` field (optional `RAGGuardsConfig`) to the `GuardsConfig` model
    - Add validation logic for invalid config values (thresholds outside range, invalid modes, non-existent source registry path) that prevents startup with a descriptive error
    - Ensure missing `rag` section defaults to all default values (app starts successfully)
    - _Requirements: 8.1, 8.3, 8.4, 8.5_

  - [x] 1.4 Update `config/default.yaml` with RAG guard configuration section
    - Add `rag` block under `guards` with default values for all RAG guard parameters
    - Add source registry example configuration (path set to null by default)
    - _Requirements: 8.1, 8.2, 8.3_

- [x] 2. Implement RetrievalGuard (query manipulation detection)
  - [x] 2.1 Create `app/guardrails/retrieval_guard.py`
    - Extend `SyncGuardrail` with `name = "retrieval_guard"`, `can_modify = False`, `default_timeout_ms = 1.0`
    - Implement manipulation pattern definitions: embedding override, vector search exploit, metadata filter injection patterns
    - Implement multi-layer decoding (base64, unicode substitution, leetspeak) up to 3 layers
    - Implement scoring logic: compute confidence score from matched patterns
    - Return block signal (score ≥ block_threshold) with attack category and pattern ID
    - Return warn signal (score ≥ warn_threshold and < block_threshold) with confidence and pattern ID
    - Return pass signal (score < warn_threshold) with confidence 0.0
    - Handle decode failures by assigning 0.5 manipulation score to undecoded segments
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7_

  - [x]* 2.2 Write property test for RetrievalGuard threshold partitioning
    - **Property 4: Retrieval guard threshold partitioning**
    - **Validates: Requirements 2.1, 2.4, 2.5, 2.6**

  - [x]* 2.3 Write property test for encoding evasion detection
    - **Property 5: Encoding layers do not evade detection**
    - **Validates: Requirements 2.2**

  - [x]* 2.4 Write unit tests for RetrievalGuard in `tests/test_retrieval_guard.py`
    - Test specific known manipulation patterns (embedding override, vector search exploits)
    - Test decoding of base64, unicode, leetspeak-encoded payloads
    - Test decode failure fallback (score = 0.5)
    - Test score below warn threshold returns pass with score 0.0
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6_

- [x] 3. Implement DocumentAccessGuard (access control enforcement)
  - [x] 3.1 Create `app/guardrails/document_access_guard.py`
    - Extend `SyncGuardrail` with `name = "document_access_guard"`, `can_modify = True`, `default_timeout_ms = 1.0`
    - Implement hierarchical rank comparison (public=1 ≤ internal=2 ≤ confidential=3 ≤ restricted=4)
    - Filter out documents whose access rank exceeds user's rank, produce modify signal with filtered list and count
    - Produce block signal when all documents are unauthorized
    - Default missing access level to restricted (rank 4)
    - Support `mode` field: "enforce" (apply filtering), "audit" (log only, produce warn), "disabled" (skip)
    - Support tenant-specific access policies from policy engine config (override default hierarchy when applicable)
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6_

  - [x]* 3.2 Write property test for document access filtering
    - **Property 6: Document access filtering by hierarchical rank**
    - **Validates: Requirements 3.2, 3.4**

  - [x]* 3.3 Write property test for missing access level defaulting
    - **Property 7: Missing access level defaults to restricted**
    - **Validates: Requirements 3.6**

  - [x]* 3.4 Write property test for all-unauthorized block behavior
    - **Property 8: All documents unauthorized produces block**
    - **Validates: Requirements 3.3**

  - [x]* 3.5 Write unit tests for DocumentAccessGuard in `tests/test_document_access_guard.py`
    - Test filtering logic with mixed access levels
    - Test block signal when all docs are unauthorized
    - Test audit mode (warn only, no filtering)
    - Test disabled mode (skip entirely)
    - Test tenant-specific policy override
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6_

- [x] 4. Implement ContextPoisoningGuard (poisoning detection)
  - [x] 4.1 Create `app/guardrails/context_poisoning_guard.py`
    - Extend `SyncGuardrail` with `name = "context_poisoning_guard"`, `can_modify = True`, `default_timeout_ms = 2.0`
    - Implement instruction pattern detection: system prompt overrides, role reassignment, instruction delimiters
    - Implement zero-width/invisible Unicode character detection (U+200B, U+200C, U+200D, U+2060–U+2064, U+FE00–U+FE0F)
    - Compute per-document poisoning confidence score (0.0–1.0)
    - Remove documents with score > block_threshold from results (produce modify signal)
    - Produce warn signal for documents with warn_threshold < score ≤ block_threshold
    - Produce block signal when ALL documents are poisoned above block_threshold
    - Produce pass signal when zero documents in set
    - Emit metadata with poisoning category, confidence, start/end character positions of payload
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 4.8_

  - [x]* 4.2 Write property test for poisoning detection metadata
    - **Property 9: Context poisoning detection with payload metadata**
    - **Validates: Requirements 4.1, 4.6**

  - [x]* 4.3 Write property test for zero-width character detection
    - **Property 10: Zero-width character detection**
    - **Validates: Requirements 4.2**

  - [x]* 4.4 Write property test for poisoning threshold partitioning
    - **Property 11: Poisoning threshold partitioning**
    - **Validates: Requirements 4.3, 4.7**

  - [x]* 4.5 Write property test for all-poisoned block
    - **Property 12: All documents poisoned produces block**
    - **Validates: Requirements 4.4**

  - [x]* 4.6 Write unit tests for ContextPoisoningGuard in `tests/test_context_poisoning_guard.py`
    - Test known instruction override patterns
    - Test zero-width character detection
    - Test empty document set returns pass
    - Test partial poisoning produces modify signal
    - Test payload position metadata accuracy
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7_

- [x] 5. Checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 6. Implement ResultValidationGuard (content safety)
  - [x] 6.1 Create `app/guardrails/result_validation_guard.py`
    - Extend `SyncGuardrail` with `name = "result_validation_guard"`, `can_modify = True`, `default_timeout_ms = 5000.0`
    - Reuse PII detection regex patterns from existing `PIIGuard` (SSN, credit card, phone, email)
    - Reuse topic keyword matching from existing `TopicGuard` blocked topics config
    - Implement per-document PII handling: block (remove doc), scrub (replace with redaction tokens), warn (produce warn signal)
    - Implement per-document topic keyword matching: block matching docs or warn based on topic_mode config
    - Produce pass signal when no documents contain PII or blocked topics
    - Produce modify signal with scrubbed documents when mode is "scrub"
    - Produce block signal when all documents are blocked (PII mode = "block" and all have PII)
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6_

  - [x]* 6.2 Write property test for PII scrubbing preserving clean documents
    - **Property 13: PII handling per document preserves clean documents**
    - **Validates: Requirements 5.1, 5.3**

  - [x]* 6.3 Write property test for topic keyword matching
    - **Property 14: Topic keyword matching per document**
    - **Validates: Requirements 5.2**

  - [x]* 6.4 Write property test for clean documents passing unchanged
    - **Property 15: Clean documents pass unchanged**
    - **Validates: Requirements 5.5**

  - [x]* 6.5 Write unit tests for ResultValidationGuard in `tests/test_result_validation_guard.py`
    - Test PII scrubbing mode with mixed documents
    - Test PII block mode with all docs containing PII
    - Test topic keyword blocking individual documents
    - Test clean documents return unmodified
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5_

- [x] 7. Implement CitationGuard (source verification)
  - [x] 7.1 Create `app/guardrails/citation_guard.py`
    - Extend `SyncGuardrail` with `name = "citation_guard"`, `can_modify = False`
    - Implement source registry loading from YAML file during `initialize()` (cache in memory)
    - Verify source_id against loaded registry: pass if found, warn if not found
    - Verify content_hash via SHA-256 recomputation: pass if match, block if mismatch
    - Handle registry disabled in config (skip source verification, only check hashes)
    - Handle registry unreachable/unreadable (produce warn, allow document to proceed)
    - Handle documents with no source_id and no content_hash (produce warn)
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8_

  - [x]* 7.2 Write property test for content hash integrity
    - **Property 16: Content hash integrity verification (round-trip)**
    - **Validates: Requirements 6.2, 6.4**

  - [x]* 7.3 Write property test for source registry verification
    - **Property 17: Source registry verification**
    - **Validates: Requirements 6.1, 6.3**

  - [x]* 7.4 Write unit tests for CitationGuard in `tests/test_citation_guard.py`
    - Test valid source_id passes
    - Test unknown source_id warns with ID in metadata
    - Test valid content hash passes
    - Test tampered content hash blocks
    - Test registry disabled mode (hash-only)
    - Test document with no citation metadata warns
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7_

- [x] 8. Checkpoint - Ensure all guard tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 9. Integrate RAG guards into pipeline and create API endpoint
  - [x] 9.1 Extend pipeline to support RAG document flow in `app/guardrails/pipeline.py`
    - After a RAG guard returns MODIFY with `filtered_documents` in metadata, update `context.metadata["rag_documents"]` for next guard
    - Ensure RAG guards execute after standard guards in fixed order: Retrieval → Access → Poisoning → Validation → Citation
    - Skip RAG guards when `context.metadata` does not contain `rag_documents` key
    - Skip RAG guards when RAG pipeline is disabled in config (`guards.rag.enabled = false`)
    - Support per-guard `enabled` check before executing each RAG guard
    - Apply same `per_guardrail_timeout_ms` and `fail_on_error` to RAG guards
    - _Requirements: 7.1, 7.2, 7.3, 7.5, 7.6, 7.7, 7.8_

  - [x] 9.2 Create RAG API endpoint in `app/main.py`
    - Add `POST /api/v1/rag-check` endpoint accepting `RAGCheckRequest`
    - Validate request (Pydantic handles field presence and lengths)
    - Build `RequestContext` with `metadata["rag_documents"]` containing the document list and `metadata["user_access_level"]` with user's access level
    - Run pipeline (standard guards + RAG guards)
    - Construct `RAGGuardrailResponse` with filtered documents, signals, latency
    - Handle pipeline errors consistent with existing `/api/v1/check` endpoint
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 7.1, 7.4_

  - [x] 9.3 Wire RAG guards into `build_pipeline_from_config()` in `app/main.py`
    - Import and instantiate RAG guards based on configuration
    - Add RAG guards to pipeline's guard list after standard guards
    - Respect per-guard `enabled` flags and global RAG `enabled` flag
    - Register guards in `app/guardrails/__init__.py` exports
    - _Requirements: 7.1, 7.5, 7.6_

  - [x]* 9.4 Write property test for pipeline fail-fast with RAG guards
    - **Property 18: RAG pipeline fail-fast on block**
    - **Validates: Requirements 7.3**

  - [x]* 9.5 Write property test for per-guard enable/disable
    - **Property 19: Per-guard independent enable/disable**
    - **Validates: Requirements 7.6**

  - [x]* 9.6 Write unit tests for RAG pipeline integration in `tests/test_rag_pipeline.py`
    - Test standard guards execute before RAG guards
    - Test RAG guards execute in fixed order
    - Test block from any RAG guard stops pipeline
    - Test modified documents propagate between RAG guards
    - Test RAG guards skipped when no RAG context in request
    - Test RAG guards skipped when `rag.enabled = false`
    - Test individual guard disable via config
    - _Requirements: 7.1, 7.2, 7.3, 7.5, 7.6, 7.7_

- [x] 10. Implement RAG request validation edge cases
  - [x] 10.1 Add custom validation for RAG request constraints in `app/models/rag.py` or endpoint
    - Validate document count > 50 returns 422 with "exceeds maximum allowed limit of 50"
    - Validate document content > 50,000 chars returns 422 identifying oversized document by index
    - Validate missing metadata fields return 422 with field names and document indices
    - Ensure zero documents triggers standard-only pipeline path (no RAG guards)
    - _Requirements: 1.2, 1.3, 1.4, 1.5_

  - [x]* 10.2 Write property test for valid RAG request acceptance
    - **Property 1: Valid RAG request acceptance**
    - **Validates: Requirements 1.1**

  - [x]* 10.3 Write property test for missing field rejection
    - **Property 2: Missing field rejection identifies correct documents**
    - **Validates: Requirements 1.2**

  - [ ]* 10.4 Write property test for zero documents skipping RAG guards
    - **Property 3: Zero documents skips RAG guards**
    - **Validates: Requirements 1.4, 7.7**

  - [ ]* 10.5 Write unit tests for RAG request validation in `tests/test_rag_api.py`
    - Test valid request accepted (HTTP 200)
    - Test missing source_id returns 422 with field and index
    - Test > 50 documents returns 422
    - Test oversized content returns 422 with index
    - Test zero documents processed by standard guards only
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5_

- [ ] 11. Checkpoint - Ensure all integration tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [ ] 12. Implement RAG security observability
  - [ ] 12.1 Add RAG-specific structured logging in `app/observability.py`
    - Emit structured JSON log entries on block/warn signals containing: guard name, action, confidence score, attack category, affected document IDs, request_id, user_id, tenant_id, timestamp
    - Attack categories: retrieval_manipulation, document_access_violation, context_poisoning, citation_verification_failure
    - Ensure logging failures do not interrupt request processing
    - Increment internal `observability_errors_total` counter on log/metric failures
    - _Requirements: 9.1, 9.4_

  - [ ] 12.2 Add RAG-specific Prometheus metrics in `app/observability.py`
    - Add counter: `rag_requests_total` (total RAG requests processed)
    - Add counter: `rag_retrieval_manipulation_detections_total`
    - Add counter: `rag_document_access_violations_total`
    - Add counter: `rag_context_poisoning_detections_total`
    - Add counter: `rag_citation_verification_failures_total`
    - Add per-guard latency histogram metrics (average and p95 over sliding window of 1000 measurements)
    - Expose via existing `/metrics` Prometheus endpoint
    - _Requirements: 9.2, 9.3_

  - [ ] 12.3 Integrate observability calls into RAG guards and endpoint
    - Call structured logging from the RAG check endpoint on block/warn results
    - Increment Prometheus counters after each RAG guard execution
    - Record per-guard latency measurements
    - Wrap observability calls in try/except to ensure request processing continues on failure
    - _Requirements: 9.1, 9.2, 9.3, 9.4_

  - [ ]* 12.4 Write unit tests for RAG observability in `tests/test_rag_observability.py`
    - Test structured log contains all required fields
    - Test counter increments on block/warn events
    - Test observability failure does not interrupt request
    - _Requirements: 9.1, 9.2, 9.3, 9.4_

- [ ] 13. Implement configuration validation for startup failure
  - [ ] 13.1 Add startup configuration validation in `app/config.py` or `app/main.py`
    - Validate RAG thresholds are within 0.0–1.0 range
    - Validate mode enums (enforce/audit/disabled, strict/warn-only/disabled, block/scrub/warn)
    - Validate source_registry_path resolves to existing file (when not null)
    - On invalid config: log error message identifying the parameter, exit with non-zero code within 10 seconds
    - _Requirements: 8.4_

  - [ ]* 13.2 Write property test for invalid configuration rejection
    - **Property 20: Invalid configuration prevents startup**
    - **Validates: Requirements 8.4**

  - [ ]* 13.3 Write unit tests for configuration validation in `tests/test_rag_config.py`
    - Test threshold outside 0.0–1.0 prevents startup
    - Test unknown mode value prevents startup
    - Test invalid file path prevents startup
    - Test missing `rag` section starts with defaults
    - _Requirements: 8.4, 8.5_

- [ ] 14. Final checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Checkpoints ensure incremental validation
- Property tests validate universal correctness properties from the design document
- Unit tests validate specific examples and edge cases
- The implementation language is Python (FastAPI, Pydantic, pytest, Hypothesis) as specified in the design
- RAG guards extend the existing `SyncGuardrail` base class for consistency
- Document flow between guards uses `context.metadata["rag_documents"]` as the shared state

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "1.2"] },
    { "id": 1, "tasks": ["1.3", "1.4"] },
    { "id": 2, "tasks": ["2.1", "3.1", "4.1"] },
    { "id": 3, "tasks": ["2.2", "2.3", "2.4", "3.2", "3.3", "3.4", "3.5", "4.2", "4.3", "4.4", "4.5", "4.6"] },
    { "id": 4, "tasks": ["6.1", "7.1"] },
    { "id": 5, "tasks": ["6.2", "6.3", "6.4", "6.5", "7.2", "7.3", "7.4"] },
    { "id": 6, "tasks": ["9.1"] },
    { "id": 7, "tasks": ["9.2", "9.3"] },
    { "id": 8, "tasks": ["10.1"] },
    { "id": 9, "tasks": ["9.4", "9.5", "9.6", "10.2", "10.3", "10.4", "10.5"] },
    { "id": 10, "tasks": ["12.1", "12.2"] },
    { "id": 11, "tasks": ["12.3", "13.1"] },
    { "id": 12, "tasks": ["12.4", "13.2", "13.3"] }
  ]
}
```
