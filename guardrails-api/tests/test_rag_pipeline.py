"""
Unit tests for RAG pipeline integration.

These tests verify that the RAG guards integrate with the existing
GuardrailPipeline the same way standard guards do:

- RAG guards execute in a fixed order when assembled in a pipeline (Req 7.1, 7.2)
- A block from any RAG guard stops the pipeline / fail-fast (Req 7.3)
- Modified (filtered) documents propagate between RAG guards via
  context.metadata["rag_documents"] (Req 7.2, 7.4)
- RAG guards skip gracefully (PASS) when no RAG context is present (Req 7.7)
- build_pipeline_from_config() omits RAG guards when the RAG section is
  disabled (Req 7.5) and respects per-guard enable flags (Req 7.6)

The pipeline is async; these tests use `async def test_...` (pytest-asyncio with
asyncio_mode=auto is configured in pyproject.toml).
"""

from typing import Any, ClassVar

import pytest

from app.models.guardrail import GuardrailResult, RequestContext
from app.models.rag import RAGDocument
from app.guardrails.base import SyncGuardrail
from app.guardrails.pipeline import GuardrailPipeline
from app.guardrails import (
    RetrievalGuard,
    DocumentAccessGuard,
    ContextPoisoningGuard,
    ResultValidationGuard,
    CitationGuard,
)


# --- Fixtures / helpers ---

# The fixed RAG guard execution order (Requirement 7.2).
RAG_GUARD_ORDER = [
    "retrieval_guard",
    "document_access_guard",
    "context_poisoning_guard",
    "result_validation_guard",
    "citation_guard",
]


def make_rag_guards() -> list:
    """Instantiate the five RAG guards in the canonical fixed order."""
    return [
        RetrievalGuard(),
        DocumentAccessGuard(),
        ContextPoisoningGuard(),
        ResultValidationGuard(),
        CitationGuard(),
    ]


def make_context(
    rag_documents: list[Any] | None = None,
    user_access_level: str = "public",
    **extra_metadata: Any,
) -> RequestContext:
    """
    Build a RequestContext. When ``rag_documents`` is None, no "rag_documents"
    key is placed in metadata (simulating a non-RAG request).
    """
    metadata: dict[str, Any] = dict(extra_metadata)
    if rag_documents is not None:
        metadata["rag_documents"] = rag_documents
        metadata["user_access_level"] = user_access_level
    return RequestContext(
        request_id="rag-test-1",
        user_id="user-123",
        tenant_id="tenant-a",
        metadata=metadata,
    )


def doc(
    content: str = "benign knowledge base content",
    source_id: str = "kb-001",
    access_level: str = "public",
) -> RAGDocument:
    """Helper to build a RAGDocument."""
    return RAGDocument(content=content, source_id=source_id, access_level=access_level)


class RecordingRAGGuard(SyncGuardrail):
    """
    A test guard that records the rag_documents list it observes in
    context.metadata at the moment it runs. Always passes.

    Used to verify that filtered documents from an upstream RAG guard
    propagate into context.metadata before this guard executes.
    """

    name: ClassVar[str] = "recording_rag_guard"
    description: ClassVar[str] = "Records observed rag_documents for assertions"

    def __init__(self) -> None:
        self.observed_documents: list[Any] | None = None
        self.ran: bool = False

    def check_sync(self, input_text: str, context: RequestContext) -> GuardrailResult:
        self.ran = True
        # Capture a snapshot of what this guard sees.
        observed = context.metadata.get("rag_documents")
        self.observed_documents = list(observed) if observed is not None else None
        return GuardrailResult.passed_result(guardrail_name=self.name)


# --- Order tests (Req 7.1, 7.2) ---

class TestRAGGuardOrder:
    """RAG guards execute in a fixed order when assembled in a pipeline."""

    def test_rag_guards_assembled_in_fixed_order(self):
        """pipeline.guardrails should preserve the canonical RAG guard order."""
        pipeline = GuardrailPipeline(guardrails=make_rag_guards())
        names = [g.name for g in pipeline.guardrails]
        assert names == RAG_GUARD_ORDER

    async def test_rag_guards_run_in_order_on_benign_request(self):
        """All RAG guards run (in order) and the request passes for benign input."""
        pipeline = GuardrailPipeline(guardrails=make_rag_guards())
        context = make_context(
            rag_documents=[doc(access_level="public")],
            user_access_level="public",
        )

        result = await pipeline.process("What is the PTO policy?", context)

        assert result.passed is True
        executed = [r.guardrail_name for r in result.guardrail_results]
        assert executed == RAG_GUARD_ORDER


# --- Fail-fast tests (Req 7.3) ---

class TestRAGFailFast:
    """A block from a RAG guard stops the pipeline (fail-fast)."""

    async def test_block_from_rag_guard_stops_pipeline(self):
        """
        A DocumentAccessGuard fed only unauthorized documents blocks, and no
        subsequent guard runs.
        """
        tracker = RecordingRAGGuard()
        pipeline = GuardrailPipeline(guardrails=[
            DocumentAccessGuard(),  # all docs unauthorized -> BLOCK
            tracker,                # must not run
        ])

        # User is "public"; documents require "restricted" -> all unauthorized.
        context = make_context(
            rag_documents=[
                doc(source_id="kb-001", access_level="restricted"),
                doc(source_id="kb-002", access_level="confidential"),
            ],
            user_access_level="public",
        )

        result = await pipeline.process("query", context)

        assert result.passed is False
        assert result.blocked_by == "document_access_guard"
        assert result.block_reason is not None
        # Fail-fast: only the blocking guard ran, the tracker did not.
        assert tracker.ran is False
        assert len(result.guardrail_results) == 1


# --- Document propagation tests (Req 7.2, 7.4) ---

class TestRAGDocumentPropagation:
    """Filtered documents propagate between RAG guards via context metadata."""

    async def test_filtered_documents_propagate_to_next_guard(self):
        """
        DocumentAccessGuard removes one unauthorized document (MODIFY); the
        following guard observes the reduced rag_documents in context.metadata.
        """
        tracker = RecordingRAGGuard()
        pipeline = GuardrailPipeline(guardrails=[
            DocumentAccessGuard(),  # removes the restricted doc -> MODIFY
            tracker,
        ])

        public_doc = doc(source_id="kb-public", access_level="public")
        restricted_doc = doc(source_id="kb-restricted", access_level="restricted")
        context = make_context(
            rag_documents=[public_doc, restricted_doc],
            user_access_level="internal",  # can see public, not restricted
        )

        result = await pipeline.process("query", context)

        assert result.passed is True

        # The downstream guard should only have seen the authorized document.
        assert tracker.ran is True
        assert tracker.observed_documents is not None
        observed_ids = [d.source_id for d in tracker.observed_documents]
        assert observed_ids == ["kb-public"]

        # And the shared context metadata reflects the filtered set after process().
        final_docs = context.metadata["rag_documents"]
        final_ids = [d.source_id for d in final_docs]
        assert final_ids == ["kb-public"]

    async def test_unmodified_documents_unchanged_after_process(self):
        """When no RAG guard filters anything, the document set is unchanged."""
        pipeline = GuardrailPipeline(guardrails=make_rag_guards())
        original = [doc(source_id="kb-001", access_level="public")]
        context = make_context(rag_documents=list(original), user_access_level="public")

        result = await pipeline.process("benign query", context)

        assert result.passed is True
        final_ids = [d.source_id for d in context.metadata["rag_documents"]]
        assert final_ids == ["kb-001"]


# --- Skip when no RAG context (Req 7.7) ---

class TestRAGSkipWithoutContext:
    """RAG guards skip (PASS) gracefully when no RAG context is present."""

    async def test_rag_guards_pass_when_no_rag_documents(self):
        """
        With no "rag_documents" in context metadata, every RAG guard should pass
        without error.
        """
        pipeline = GuardrailPipeline(guardrails=make_rag_guards())
        context = make_context(rag_documents=None)  # no rag_documents key

        result = await pipeline.process("a normal non-RAG question", context)

        assert result.passed is True
        # All RAG guards ran and passed (skip is a PASS, not an error/block).
        executed = [r.guardrail_name for r in result.guardrail_results]
        assert executed == RAG_GUARD_ORDER
        assert result.blocked_by is None
        # The document-aware guards report zero documents checked.
        access_result = next(
            r for r in result.guardrail_results if r.guardrail_name == "document_access_guard"
        )
        assert access_result.metadata["signals"]["documents_checked"] == 0


# --- Config-driven assembly (Req 7.5, 7.6) ---

class TestRAGConfigAssembly:
    """build_pipeline_from_config respects the RAG enable flags."""

    def _make_config(self, rag_section):
        from app.config import AppConfig
        cfg = AppConfig()
        cfg.guards.rag = rag_section
        return cfg

    def test_rag_guards_excluded_when_rag_disabled(self, monkeypatch):
        """When guards.rag.enabled is False, no RAG guards are added (Req 7.5)."""
        import app.main as main_module
        from app.guardrails.rag_config import RAGGuardsConfig

        cfg = self._make_config(RAGGuardsConfig(enabled=False))
        monkeypatch.setattr(main_module, "get_config", lambda: cfg)

        pipeline = main_module.build_pipeline_from_config()
        names = [g.name for g in pipeline.guardrails]

        for rag_name in RAG_GUARD_ORDER:
            assert rag_name not in names

    def test_rag_guards_included_after_standard_when_enabled(self, monkeypatch):
        """
        When guards.rag.enabled is True, all five RAG guards are appended in the
        fixed order, after the standard guards (Req 7.2).
        """
        import app.main as main_module
        from app.guardrails.rag_config import RAGGuardsConfig

        cfg = self._make_config(RAGGuardsConfig(enabled=True))
        monkeypatch.setattr(main_module, "get_config", lambda: cfg)

        pipeline = main_module.build_pipeline_from_config()
        names = [g.name for g in pipeline.guardrails]

        # All RAG guards present, in the fixed order.
        rag_positions = [names.index(n) for n in RAG_GUARD_ORDER]
        assert rag_positions == sorted(rag_positions)
        assert names[-len(RAG_GUARD_ORDER):] == RAG_GUARD_ORDER

        # At least one standard guard runs before the RAG guards.
        first_rag_index = min(rag_positions)
        assert first_rag_index > 0

    def test_individual_rag_guard_disable(self, monkeypatch):
        """A single RAG guard can be disabled independently via config (Req 7.6)."""
        import app.main as main_module
        from app.guardrails.rag_config import (
            RAGGuardsConfig,
            DocumentAccessGuardConfig,
        )

        rag_section = RAGGuardsConfig(
            enabled=True,
            document_access=DocumentAccessGuardConfig(enabled=False),
        )
        cfg = self._make_config(rag_section)
        monkeypatch.setattr(main_module, "get_config", lambda: cfg)

        pipeline = main_module.build_pipeline_from_config()
        names = [g.name for g in pipeline.guardrails]

        assert "document_access_guard" not in names
        # The other RAG guards remain present.
        for rag_name in RAG_GUARD_ORDER:
            if rag_name != "document_access_guard":
                assert rag_name in names
