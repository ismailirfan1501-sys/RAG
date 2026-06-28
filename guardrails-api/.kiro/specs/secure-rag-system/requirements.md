# Requirements Document

## Introduction

This document defines the requirements for RAG-specific security guardrails in the AI Guardrails API. The secure-rag-system feature adds specialized guards that protect Retrieval-Augmented Generation pipelines from attacks targeting the retrieval mechanism, document access controls, context window poisoning, and citation integrity. These guards integrate with the existing sequential pipeline architecture, follow the signal-based guard pattern, and plug into the policy engine for tenant-specific decisions.

## Glossary

- **RAG_Pipeline**: A Retrieval-Augmented Generation pipeline that retrieves documents from a knowledge base and provides them as context to a Large Language Model for answer generation.
- **Retrieval_Guard**: A guardrail that validates queries before they are sent to the retrieval system, detecting manipulation attempts targeting the retrieval mechanism.
- **Document_Access_Guard**: A guardrail that enforces document-level access control by validating that retrieved documents are authorized for the requesting user and tenant.
- **Context_Poisoning_Guard**: A guardrail that inspects retrieved document content for injected malicious instructions or adversarial payloads before they reach the LLM context window.
- **Citation_Guard**: A guardrail that verifies the integrity and validity of source citations attached to retrieved documents.
- **Result_Validation_Guard**: A guardrail that validates the overall safety of retrieval results (content appropriateness, relevance, and completeness) before forwarding to the LLM.
- **Access_Control_List**: A mapping of document identifiers to permitted user roles, tenant identifiers, or security clearance levels.
- **Query_Manipulation**: An attack technique where an adversary crafts a query to influence the retrieval system to return unauthorized, irrelevant, or adversarial documents.
- **Context_Window_Poisoning**: An attack where malicious content embedded in retrieved documents attempts to override LLM instructions or inject harmful behavior.
- **RAG_Request**: A request to the guardrails API that includes both a user query and associated retrieval context (retrieved documents, sources, and metadata).
- **Document_Metadata**: Structured information associated with a retrieved document including source identifier, access level, retrieval score, and content hash.
- **Guardrails_API**: The existing FastAPI-based AI Guardrails API system that processes inputs through a sequential pipeline of guards.

## Requirements

### Requirement 1: RAG Request Input Validation

**User Story:** As an API consumer, I want to submit RAG-specific requests that include both a user query and retrieved document context, so that the system can validate the complete RAG interaction.

#### Acceptance Criteria

1. WHEN a RAG request is received with a user query (1 to 10,000 characters) and a list of retrieved documents each containing a content field (1 to 50,000 characters), a source identifier, and an access level, THE Guardrails_API SHALL accept the request and validate the structure using Pydantic schema validation, returning a confirmation within the pipeline response.
2. IF a RAG request contains one or more documents missing any required metadata field (source identifier or access level), THEN THE Guardrails_API SHALL reject the request with an HTTP 422 response that includes the field name(s) missing and the index of each invalid document in the list.
3. IF a RAG request contains more than 50 retrieved documents, THEN THE Guardrails_API SHALL reject the request with an HTTP 422 response indicating the document count exceeds the maximum allowed limit of 50.
4. WHEN a RAG request contains zero retrieved documents, THE Guardrails_API SHALL process the query through the standard guardrail pipeline (schema, injection, PII, and topic guards) without invoking RAG-specific guards.
5. IF a RAG request contains a document whose content field exceeds 50,000 characters, THEN THE Guardrails_API SHALL reject the request with an HTTP 422 response identifying the oversized document by its index in the list.

### Requirement 2: Query Manipulation Detection

**User Story:** As a security engineer, I want the system to detect queries that attempt to manipulate the retrieval mechanism, so that adversaries cannot trick the system into returning unauthorized or adversarial documents.

#### Acceptance Criteria

1. WHEN a user query contains patterns indicative of retrieval manipulation (embedding override instructions, vector search exploits, metadata filter injection), THE Retrieval_Guard SHALL produce a block signal that includes a confidence score between 0.0 and 1.0 and the identifier of the first matched pattern.
2. WHEN a user query contains encoded or obfuscated manipulation attempts (base64, unicode substitution, leetspeak), THE Retrieval_Guard SHALL decode up to 3 layers of nested encoding and evaluate the decoded content against the same manipulation pattern set.
3. IF decoding of an obfuscated query segment fails, THEN THE Retrieval_Guard SHALL treat the undecoded segment as suspicious and assign it a manipulation score of 0.5.
4. IF a user query scores at or above the configured block threshold (default 0.7), THEN THE Retrieval_Guard SHALL block the request and include the detected attack category (one of: embedding_override, vector_search_exploit, metadata_filter_injection, encoding_evasion) in the signal metadata.
5. IF a user query scores at or above the configured warn threshold (default 0.4) and below the block threshold, THEN THE Retrieval_Guard SHALL produce a warn signal with the confidence score and matched pattern identifier.
6. WHEN a user query does not match any manipulation patterns and scores below the warn threshold (default 0.4), THE Retrieval_Guard SHALL produce a pass signal with a confidence score of 0.0.
7. THE Retrieval_Guard SHALL complete analysis within 1 millisecond for queries up to 4000 characters in length, measured as p95 latency under single-request load.

### Requirement 3: Document Access Control Enforcement

**User Story:** As a multi-tenant platform operator, I want the system to verify that retrieved documents are authorized for the requesting user and tenant, so that sensitive information does not leak across security boundaries.

#### Acceptance Criteria

1. WHEN retrieved documents include access level metadata, THE Document_Access_Guard SHALL compare each document's access level against the requesting user's highest role-derived access level and the tenant identifier from the request context, processing a maximum of 50 documents per retrieval set.
2. WHEN a retrieved document has an access level that exceeds the requesting user's role-derived access level, THE Document_Access_Guard SHALL remove that document from the retrieval results and produce a modify signal containing the filtered document list and a count of removed documents.
3. IF all retrieved documents in a retrieval set are unauthorized for the requesting user, THEN THE Document_Access_Guard SHALL produce a block signal with reason indicating that zero documents passed access control verification for the user's access level.
4. THE Document_Access_Guard SHALL enforce hierarchical access levels ranked in ascending order of restriction: public (rank 1), internal (rank 2), confidential (rank 3), restricted (rank 4), where a user with a given rank may access documents at that rank and all lower ranks.
5. WHERE tenant-specific access policies are configured, THE Document_Access_Guard SHALL apply tenant-specific document access rules from the policy engine configuration, and tenant-specific rules SHALL take precedence over the default hierarchical access levels when both apply to the same document.
6. IF a retrieved document does not include access level metadata, THEN THE Document_Access_Guard SHALL treat that document as having the highest restriction level (restricted, rank 4) and apply authorization checks accordingly.

### Requirement 4: Context Window Poisoning Detection

**User Story:** As a security engineer, I want the system to detect malicious instructions embedded in retrieved documents before they enter the LLM context window, so that adversaries cannot hijack the LLM through poisoned knowledge base content.

#### Acceptance Criteria

1. WHEN a retrieved document contains embedded instruction patterns (system prompt overrides, role reassignment directives, instruction delimiters), THE Context_Poisoning_Guard SHALL flag the document with a poisoning confidence score between 0.0 and 1.0, where 1.0 indicates highest confidence of poisoning.
2. WHEN a retrieved document contains invisible or zero-width characters (including zero-width space U+200B, zero-width non-joiner U+200C, zero-width joiner U+200D, and other non-printing Unicode characters in the range U+2060–U+2064 and U+FE00–U+FE0F), THE Context_Poisoning_Guard SHALL detect and flag the hidden content with a poisoning confidence score.
3. WHEN the poisoning confidence score for a document exceeds the configured block threshold (valid range 0.0 to 1.0, default 0.7), THE Context_Poisoning_Guard SHALL remove the poisoned document from the retrieval results and produce a modify signal with the flagged document identifier.
4. WHEN all retrieved documents in the set are flagged as poisoned above the block threshold, THE Context_Poisoning_Guard SHALL produce a block signal.
5. IF the retrieval set contains zero documents, THEN THE Context_Poisoning_Guard SHALL produce a pass signal without performing any analysis.
6. THE Context_Poisoning_Guard SHALL produce signal metadata containing the poisoning category (one of: instruction_override, role_reassignment, delimiter_injection, hidden_content), confidence score, and start and end character index positions (zero-based) of each detected payload for each flagged document.
7. WHEN the poisoning confidence score for a document is above the configured warn threshold (valid range 0.0 to 1.0, default 0.4) but at or below the block threshold, THE Context_Poisoning_Guard SHALL retain the document in the retrieval results and produce a warn signal with the flagged document identifier and confidence score.
8. THE Context_Poisoning_Guard SHALL execute within 2 milliseconds for a set of up to 50 documents with average length of 1000 characters each.

### Requirement 5: Retrieval Result Safety Validation

**User Story:** As an API consumer, I want retrieved documents to be validated for content safety before they are sent to the LLM, so that inappropriate or harmful retrieved content does not influence model responses.

#### Acceptance Criteria

1. WHEN retrieved documents contain PII (social security numbers, credit card numbers, phone numbers, email addresses), THE Result_Validation_Guard SHALL apply the configured PII handling mode (block, scrub, or warn) to each document independently, using the same regex detection patterns defined in the PIIGuard.
2. WHEN retrieved documents contain content matching blocked topic keywords from the configured TopicGuard keyword lists, THE Result_Validation_Guard SHALL flag each matching document individually and produce a block signal for that document if the topic policy is set to "block", or a warn signal if set to "warn".
3. WHEN the Result_Validation_Guard applies PII scrubbing (mode is "scrub"), THE Result_Validation_Guard SHALL produce a modify signal containing the complete document set with PII replaced by redaction tokens in affected documents and unaffected documents passed through unchanged.
4. WHEN the configured PII handling mode is "block" and all documents in the retrieved set are blocked, THE Result_Validation_Guard SHALL produce a block signal indicating that no safe documents remain.
5. WHEN no retrieved document contains PII or blocked topic keywords, THE Result_Validation_Guard SHALL produce a pass signal and return the document set unmodified.
6. THE Result_Validation_Guard SHALL accept a document set containing between 1 and 50 documents and SHALL validate each document independently within a total processing timeout of 5000 milliseconds.

### Requirement 6: Citation and Source Verification

**User Story:** As an API consumer, I want the system to verify that document citations are valid and consistent, so that fabricated or tampered source references do not reach the LLM.

#### Acceptance Criteria

1. WHEN a retrieved document includes a source identifier, THE Citation_Guard SHALL verify that the source identifier matches a registered source in the configured source registry and produce a pass result if the match is found.
2. WHEN a retrieved document includes a content hash, THE Citation_Guard SHALL verify the hash matches the actual document content by recomputing the hash using the same algorithm and produce a pass result if the hashes are equal.
3. IF a source identifier is not found in the registered source registry, THEN THE Citation_Guard SHALL produce a warn result that includes the unverified source identifier in the result metadata.
4. IF a content hash does not match the recomputed hash of the actual document content, THEN THE Citation_Guard SHALL produce a block result indicating content tampering and include the affected document identifier in the result metadata.
5. WHERE source registry verification is disabled in configuration, THE Citation_Guard SHALL skip source identifier validation and only perform content hash verification.
6. IF a retrieved document includes neither a source identifier nor a content hash, THEN THE Citation_Guard SHALL produce a warn result indicating the document has no verifiable citation metadata.
7. IF the configured source registry is unreachable during verification, THEN THE Citation_Guard SHALL produce a warn result indicating the registry is unavailable and allow the document to proceed without source verification.
8. THE Citation_Guard SHALL complete verification of each document within the guardrail timeout configured in the pipeline settings.

### Requirement 7: RAG Pipeline Integration

**User Story:** As a developer, I want the RAG guards to integrate with the existing pipeline architecture, so that they follow the same patterns as existing guards and work with the policy engine.

#### Acceptance Criteria

1. THE Retrieval_Guard, Document_Access_Guard, Context_Poisoning_Guard, Result_Validation_Guard, and Citation_Guard SHALL each extend the existing Guardrail base class, implementing the `check` method with the same `input_text` and `RequestContext` parameters.
2. THE Guardrails_API SHALL execute standard guards first (in their configured order), followed by RAG guards in the following fixed order: Retrieval_Guard, Document_Access_Guard, Context_Poisoning_Guard, Result_Validation_Guard, Citation_Guard.
3. WHEN a RAG guard produces a block signal, THE Guardrails_API SHALL stop executing all subsequent guards in the pipeline (both remaining RAG guards and any guards after them), consistent with the existing fail-fast behavior.
4. THE Guardrails_API SHALL include RAG guard signals in the aggregated signal set (keyed by guard name) passed to the policy engine for tenant-specific evaluation, using the same metadata structure as existing guards.
5. IF the RAG pipeline `enabled` flag is set to `false` under the `guards.rag_pipeline` key in the YAML configuration, THEN THE Guardrails_API SHALL skip all five RAG-specific guards and process the request through standard guards only.
6. THE Guardrails_API SHALL support enabling or disabling each RAG guard independently via a per-guard `enabled` boolean field in the YAML configuration under the `guards.rag_pipeline` section.
7. WHEN a request does not include RAG context data in the RequestContext metadata, THE Guardrails_API SHALL skip all RAG-specific guards and process the request through standard guards only.
8. THE Guardrails_API SHALL apply the same `per_guardrail_timeout_ms` and `fail_on_error` pipeline configuration to RAG guards as to standard guards.

### Requirement 8: RAG-Specific Configuration

**User Story:** As a platform operator, I want to configure RAG security settings via YAML without code changes, so that I can tune thresholds and enable features per deployment.

#### Acceptance Criteria

1. THE Guardrails_API SHALL load RAG guard configuration from the existing YAML configuration file under a dedicated `rag` section within the `guards` block.
2. THE Guardrails_API SHALL support the following configurable parameters: retrieval manipulation block threshold (float, 0.0–1.0 inclusive), manipulation warn threshold (float, 0.0–1.0 inclusive), poisoning block threshold (float, 0.0–1.0 inclusive), access control mode (one of: enforce, audit, disabled), citation verification mode (one of: strict, warn-only, disabled), and source registry file path (string, filesystem path).
3. WHEN a configuration parameter is not specified, THE Guardrails_API SHALL apply the following default values: manipulation block threshold: 0.7, manipulation warn threshold: 0.4, poisoning block threshold: 0.7, access control mode: enforce, citation mode: warn-only, source registry file path: none (source registry disabled).
4. WHEN invalid configuration values are provided (thresholds outside 0.0–1.0 range, unknown mode values, or a source registry file path that does not resolve to an existing file), THE Guardrails_API SHALL refuse to start, log a validation error message indicating which parameter failed and why, and exit with a non-zero exit code within 10 seconds of launch.
5. WHEN the `rag` section is entirely absent from the configuration file, THE Guardrails_API SHALL start successfully with all RAG parameters set to their documented default values as specified in criterion 3.

### Requirement 9: RAG Security Observability

**User Story:** As a security operations engineer, I want RAG-specific security events to be logged and metricked, so that I can monitor retrieval attacks and access violations.

#### Acceptance Criteria

1. WHEN a RAG guard produces a block or warn signal, THE Guardrails_API SHALL emit a structured JSON log entry containing the guard name, action taken, confidence score (0.0–1.0), attack category (one of: retrieval_manipulation, document_access_violation, context_poisoning, or citation_verification_failure), affected document identifiers (as a list, empty if none apply), request_id, user_id, tenant_id, and timestamp.
2. THE Guardrails_API SHALL expose Prometheus-format counter metrics for RAG guard operations: total RAG requests processed, retrieval manipulation detections, document access violations, context poisoning detections, and citation verification failures, each incremented by 1 per occurrence.
3. THE Guardrails_API SHALL include per-guard latency histogram metrics for each RAG guard, reporting average and 95th-percentile latency in milliseconds, computed over a sliding window of the most recent 1000 measurements per guard.
4. IF the structured log emission or metrics recording fails during a RAG guard event, THEN THE Guardrails_API SHALL continue processing the request without interruption and SHALL increment an internal error counter for observability failures.
