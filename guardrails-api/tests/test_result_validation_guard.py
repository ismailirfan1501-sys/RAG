"""
Example-based unit tests for ResultValidationGuard.

The ResultValidationGuard inspects RAG documents retrieved for a request and
validates each document independently for two classes of unsafe content before
the documents reach the LLM context window:

1. PII (SSN, credit card, phone, email) -- reuses PIIGuard regex detection and
   scrubbing. Per the configured ``pii_mode`` each affected document is blocked
   (removed), scrubbed (PII redacted), or warned (retained but flagged).
2. Blocked topics -- reuses TopicGuard's blocked-topic keyword lists (e.g.
   "lawsuit"/"sue"/"lawyer" for legal_advice, "diagnose"/"prescription" for
   medical_advice). Per the configured ``topic_mode`` each matching document is
   blocked, warned, or passed.

The guard is a SyncGuardrail, so these tests drive it through the synchronous
``check_sync(input_text, context)`` entry point. Documents are supplied in
``context.metadata["rag_documents"]``; the updated document set (scrubbed docs +
unchanged docs, blocked docs removed) is in
``result.metadata["filtered_documents"]``; per-run findings are in
``result.metadata["signals"]``.

Coverage:
- PII scrub mode with mixed documents -> modify, PII redacted, clean unchanged  -- Requirements 5.1, 5.3
- PII block mode with all docs containing PII -> block                          -- Requirements 5.1, 5.4
- Topic keyword blocking of individual documents (topic_mode="block")           -- Requirement 5.2
- Clean documents return unmodified -> pass                                     -- Requirement 5.5
"""

from app.guardrails.rag_config import ResultValidationGuardConfig
from app.guardrails.result_validation_guard import ResultValidationGuard
from app.models.guardrail import GuardrailAction, RequestContext


# --- Helpers ---

def make_context(documents=None) -> RequestContext:
    """Create a request context carrying RAG documents in metadata."""
    metadata = {}
    if documents is not None:
        metadata["rag_documents"] = documents
    return RequestContext(
        request_id="test-req-1",
        user_id="test_user",
        tenant_id="test_tenant",
        metadata=metadata,
    )


def doc(source_id, content, access_level="public"):
    """Build a document dict as carried in context metadata."""
    return {
        "content": content,
        "source_id": source_id,
        "access_level": access_level,
    }


def signals(result):
    """Convenience accessor for the guard's emitted signals."""
    return result.metadata["signals"]


def filtered_by_id(result):
    """Map source_id -> content from result.metadata['filtered_documents']."""
    return {d["source_id"]: d["content"] for d in result.metadata["filtered_documents"]}


# A clean document with no PII and no blocked-topic keywords.
CLEAN_CONTENT = (
    "The company offers 20 days of paid time off per year. PTO accrues monthly "
    "and unused days roll over up to a cap of 10 days."
)

# Sample PII values (validated by the reused PIIGuard regexes).
SSN = "123-45-6789"
EMAIL = "test@example.com"


# --- PII scrub mode with mixed documents (Requirements 5.1, 5.3) ---

class TestPIIScrubModeMixedDocuments:
    """Scrub mode: PII redacted in affected docs, clean docs passed through."""

    def test_mixed_documents_produce_modify(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="scrub", topic_mode="pass")
        )
        documents = [
            doc("d-clean", CLEAN_CONTENT),
            doc("d-pii", f"Employee SSN on file is {SSN} for verification."),
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.MODIFY
        # The query text itself is untouched by document filtering.
        assert result.modified_input == "query"

    def test_pii_is_redacted_and_clean_unchanged(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="scrub", topic_mode="pass")
        )
        documents = [
            doc("d-clean", CLEAN_CONTENT),
            doc("d-pii", f"Employee SSN on file is {SSN} for verification."),
        ]
        result = guard.check_sync("query", make_context(documents))

        filtered = filtered_by_id(result)
        # Both documents are retained (scrub does not remove).
        assert set(filtered) == {"d-clean", "d-pii"}
        # Clean document passed through unchanged.
        assert filtered["d-clean"] == CLEAN_CONTENT
        # PII document has the SSN redacted.
        assert SSN not in filtered["d-pii"]
        assert "[SSN_REDACTED]" in filtered["d-pii"]

    def test_scrub_signals_record_affected_document(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="scrub", topic_mode="pass")
        )
        documents = [
            doc("d-clean", CLEAN_CONTENT),
            doc("d-pii", f"Reach me at {EMAIL} any time."),
        ]
        result = guard.check_sync("query", make_context(documents))

        sig = signals(result)
        assert sig["documents_checked"] == 2
        assert sig["pii_found_in"] == [1]
        assert sig["documents_scrubbed"] == 1
        assert sig["documents_blocked"] == 0

    def test_original_documents_not_mutated(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="scrub", topic_mode="pass")
        )
        original = doc("d-pii", f"Employee SSN on file is {SSN}.")
        documents = [doc("d-clean", CLEAN_CONTENT), original]
        guard.check_sync("query", make_context(documents))

        # Scrubbing must not mutate the caller's original document.
        assert original["content"] == f"Employee SSN on file is {SSN}."


# --- PII block mode with all docs containing PII (Requirements 5.1, 5.4) ---

class TestPIIBlockModeAllDocs:
    """Block mode: every document has PII -> block, no safe documents remain."""

    def test_all_pii_documents_block(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="block", topic_mode="pass")
        )
        documents = [
            doc("d-1", f"First record SSN {SSN}."),
            doc("d-2", f"Contact email {EMAIL} for details."),
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.BLOCK
        assert result.passed is False

    def test_block_signals_count_all_documents(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="block", topic_mode="pass")
        )
        documents = [
            doc("d-1", f"First record SSN {SSN}."),
            doc("d-2", f"Contact email {EMAIL} for details."),
        ]
        result = guard.check_sync("query", make_context(documents))

        sig = signals(result)
        assert sig["documents_checked"] == 2
        assert sig["pii_found_in"] == [0, 1]
        assert sig["documents_blocked"] == 2
        assert sig["documents_scrubbed"] == 0

    def test_block_mode_partial_pii_modifies_not_blocks(self):
        # When only some documents have PII, block mode removes those and keeps
        # the safe ones -> modify (a safe document still remains).
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="block", topic_mode="pass")
        )
        documents = [
            doc("d-clean", CLEAN_CONTENT),
            doc("d-pii", f"Employee SSN {SSN}."),
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.MODIFY
        filtered = filtered_by_id(result)
        # Only the clean document survives.
        assert set(filtered) == {"d-clean"}
        assert signals(result)["documents_blocked"] == 1


# --- Topic keyword blocking of individual documents (Requirement 5.2) ---

class TestTopicBlockMode:
    """topic_mode='block' removes individual documents matching blocked topics."""

    def test_blocked_topic_document_is_removed(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="warn", topic_mode="block")
        )
        documents = [
            doc("d-clean", CLEAN_CONTENT),
            doc(
                "d-legal",
                "You should sue your manager and hire a lawyer for the lawsuit.",
            ),
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.MODIFY
        filtered = filtered_by_id(result)
        # The blocked-topic document is removed; the clean one remains.
        assert set(filtered) == {"d-clean"}

        sig = signals(result)
        assert sig["blocked_topics_in"] == [1]
        assert sig["documents_blocked"] == 1

    def test_all_blocked_topic_documents_block(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="warn", topic_mode="block")
        )
        documents = [
            doc("d-legal", "Hire a lawyer to sue them in a lawsuit."),
            doc("d-medical", "The doctor will diagnose and write a prescription."),
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.BLOCK
        assert result.passed is False
        sig = signals(result)
        assert sig["blocked_topics_in"] == [0, 1]
        assert sig["documents_blocked"] == 2

    def test_clean_documents_not_flagged_as_topic(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="warn", topic_mode="block")
        )
        documents = [doc("d-clean", CLEAN_CONTENT)]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.PASS
        assert signals(result)["blocked_topics_in"] == []


# --- Clean documents return unmodified (Requirement 5.5) ---

class TestCleanDocumentsPass:
    """No PII and no blocked topics -> pass, document set unmodified."""

    def test_all_clean_documents_pass(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="scrub", topic_mode="block")
        )
        documents = [
            doc("d-1", CLEAN_CONTENT),
            doc("d-2", "Open enrollment for health insurance begins in November."),
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.PASS
        assert result.passed is True
        # No filtering occurred.
        assert "filtered_documents" not in result.metadata

    def test_pass_signals_are_all_empty(self):
        guard = ResultValidationGuard(
            ResultValidationGuardConfig(pii_mode="scrub", topic_mode="block")
        )
        documents = [doc("d-1", CLEAN_CONTENT)]
        result = guard.check_sync("query", make_context(documents))

        sig = signals(result)
        assert sig["documents_checked"] == 1
        assert sig["pii_found_in"] == []
        assert sig["blocked_topics_in"] == []
        assert sig["documents_scrubbed"] == 0
        assert sig["documents_blocked"] == 0

    def test_empty_document_set_passes(self):
        guard = ResultValidationGuard()
        result = guard.check_sync("query", make_context(documents=[]))

        assert result.action == GuardrailAction.PASS
        assert signals(result)["documents_checked"] == 0
