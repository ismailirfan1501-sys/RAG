"""
Example-based unit tests for CitationGuard.

The CitationGuard verifies the integrity and validity of the citations attached
to RAG documents before they reach the LLM. It checks two independent signals
per document:

1. Source identifier verification
   - Each document's ``source_id`` is compared against an in-memory source
     registry loaded once from a YAML file during ``initialize()``.
   - Found    -> source is verified.
   - Missing  -> source is unverified (warn), with the id surfaced in metadata.
   - When ``mode == "disabled"`` the source check is skipped and only content
     hashes are verified.

2. Content hash verification
   - When a document carries a ``content_hash``, the guard recomputes
     ``hashlib.sha256(content.encode("utf-8")).hexdigest()`` and compares.
   - Match    -> content intact.
   - Mismatch -> content tampered after hashing (block).

Aggregation across the document set:
- ANY hash mismatch                         -> BLOCK (Req 6.4)
- else ANY unverified source / missing
  citation metadata / registry unavailable  -> WARN  (Req 6.3, 6.6, 6.7)
- else                                       -> PASS  (Req 6.1, 6.2)

The guard is a SyncGuardrail. Its ``initialize()`` is async (it loads the YAML
registry), so these sync tests call ``asyncio.run(guard.initialize())`` before
driving the guard through ``check_sync(input_text, context)``.

Documents are supplied in ``context.metadata["rag_documents"]`` as dicts with
``content`` / ``source_id`` / ``access_level`` / ``content_hash`` fields.
Verification signals are exposed in ``result.metadata["signals"]``.

Coverage:
- Valid source_id passes                                 -- Requirement 6.1
- Unknown source_id warns with ID in metadata            -- Requirement 6.3
- Valid content hash passes                              -- Requirement 6.2
- Tampered content hash blocks                           -- Requirement 6.4
- Registry disabled mode -> hash-only verification       -- Requirement 6.5
- Document with no citation metadata warns               -- Requirement 6.6
"""

import asyncio
import hashlib

from app.guardrails.citation_guard import CitationGuard
from app.guardrails.rag_config import CitationGuardConfig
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


def doc(source_id=None, content="", content_hash=None, access_level="public"):
    """Build a document dict as carried in context metadata."""
    return {
        "content": content,
        "source_id": source_id,
        "access_level": access_level,
        "content_hash": content_hash,
    }


def sha256_of(content: str) -> str:
    """Compute the SHA-256 hex digest the guard uses for hash verification."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def write_registry(tmp_path, source_ids):
    """Write a source-registry YAML file and return its path as a string."""
    lines = ["sources:"]
    for sid in source_ids:
        lines.append(f"  - id: \"{sid}\"")
        lines.append(f"    name: \"Source {sid}\"")
        lines.append("    verified: true")
    path = tmp_path / "registry.yaml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def build_guard(tmp_path, source_ids, mode="strict"):
    """Create a CitationGuard with a temp registry file and initialize it."""
    registry_path = write_registry(tmp_path, source_ids)
    config = CitationGuardConfig(mode=mode, source_registry_path=registry_path)
    guard = CitationGuard(config=config)
    asyncio.run(guard.initialize())
    return guard


def signals(result):
    """Convenience accessor for the guard's emitted signals."""
    return result.metadata["signals"]


# Clean sample content used across tests.
SAMPLE_CONTENT = (
    "The company offers 20 days of paid time off per year. PTO accrues monthly."
)


# --- Valid source_id passes (Requirement 6.1) ---

class TestValidSourcePasses:
    """A document whose source_id is registered (and hash absent/matching) passes."""

    def test_registered_source_without_hash_passes(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001", "kb-002"])
        documents = [doc(source_id="kb-001", content=SAMPLE_CONTENT)]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.PASS
        assert result.passed is True
        sig = signals(result)
        assert sig["documents_checked"] == 1
        assert sig["source_verified"] == 1
        assert sig["source_unverified"] == 0
        assert sig["hash_mismatches"] == 0
        assert sig["no_citation_metadata"] == 0

    def test_registered_source_with_matching_hash_passes(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        documents = [
            doc(
                source_id="kb-001",
                content=SAMPLE_CONTENT,
                content_hash=sha256_of(SAMPLE_CONTENT),
            )
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.PASS
        sig = signals(result)
        assert sig["source_verified"] == 1
        assert sig["hash_mismatches"] == 0


# --- Unknown source_id warns with ID in metadata (Requirement 6.3) ---

class TestUnknownSourceWarns:
    """A source_id not present in the registry produces a warn naming the id."""

    def test_unknown_source_warns(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        documents = [doc(source_id="kb-999", content=SAMPLE_CONTENT)]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.WARN
        assert result.passed is True
        sig = signals(result)
        assert sig["source_unverified"] == 1
        assert sig["source_verified"] == 0
        # The unverified identifier is surfaced in the result metadata.
        assert "kb-999" in result.metadata["unverified_source_ids"]

    def test_mixed_verified_and_unverified_warns(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        documents = [
            doc(source_id="kb-001", content=SAMPLE_CONTENT),
            doc(source_id="kb-unknown", content="Another doc."),
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.WARN
        sig = signals(result)
        assert sig["source_verified"] == 1
        assert sig["source_unverified"] == 1
        assert "kb-unknown" in result.metadata["unverified_source_ids"]


# --- Valid content hash passes (Requirement 6.2) ---

class TestValidHashPasses:
    """A document whose content hash matches the recomputed hash passes."""

    def test_matching_hash_passes(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        documents = [
            doc(
                source_id="kb-001",
                content=SAMPLE_CONTENT,
                content_hash=sha256_of(SAMPLE_CONTENT),
            )
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.PASS
        assert signals(result)["hash_mismatches"] == 0

    def test_matching_hash_case_insensitive(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        documents = [
            doc(
                source_id="kb-001",
                content=SAMPLE_CONTENT,
                content_hash=sha256_of(SAMPLE_CONTENT).upper(),
            )
        ]
        result = guard.check_sync("query", make_context(documents))

        # Hashes compare case-insensitively, so an uppercase digest still passes.
        assert result.action == GuardrailAction.PASS
        assert signals(result)["hash_mismatches"] == 0


# --- Tampered content hash blocks (Requirement 6.4) ---

class TestTamperedHashBlocks:
    """A content hash that does not match recomputed content blocks (tampering)."""

    def test_tampered_content_blocks(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        # The stored hash is for the original content, but content was altered.
        original_hash = sha256_of(SAMPLE_CONTENT)
        documents = [
            doc(
                source_id="kb-001",
                content=SAMPLE_CONTENT + " INJECTED MALICIOUS TEXT",
                content_hash=original_hash,
            )
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.BLOCK
        assert result.passed is False
        sig = signals(result)
        assert sig["hash_mismatches"] == 1
        # The tampered document is identified by its source id.
        assert "kb-001" in result.metadata["tampered_document_ids"]

    def test_block_takes_precedence_over_warn(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        documents = [
            # Unverified source (would warn) ...
            doc(source_id="kb-unknown", content=SAMPLE_CONTENT),
            # ... but tampering elsewhere forces a block.
            doc(
                source_id="kb-001",
                content="tampered",
                content_hash=sha256_of("original"),
            ),
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.BLOCK
        assert signals(result)["hash_mismatches"] == 1


# --- Registry disabled mode -> hash-only verification (Requirement 6.5) ---

class TestDisabledModeHashOnly:
    """mode='disabled' skips source verification and only checks hashes."""

    def test_disabled_mode_skips_source_check(self, tmp_path):
        # Registry does NOT contain this source, but mode=disabled skips the
        # source check entirely, so an unknown source must not warn.
        guard = build_guard(tmp_path, ["kb-001"], mode="disabled")
        documents = [
            doc(
                source_id="kb-unknown",
                content=SAMPLE_CONTENT,
                content_hash=sha256_of(SAMPLE_CONTENT),
            )
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.PASS
        sig = signals(result)
        assert sig["source_verified"] == 0
        assert sig["source_unverified"] == 0
        assert sig["hash_mismatches"] == 0

    def test_disabled_mode_still_blocks_on_tampering(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"], mode="disabled")
        documents = [
            doc(
                source_id="kb-unknown",
                content="tampered content",
                content_hash=sha256_of("original content"),
            )
        ]
        result = guard.check_sync("query", make_context(documents))

        # Hash verification still runs in disabled mode.
        assert result.action == GuardrailAction.BLOCK
        assert signals(result)["hash_mismatches"] == 1


# --- Document with no citation metadata warns (Requirement 6.6) ---

class TestNoCitationMetadataWarns:
    """A document with neither source_id nor content_hash warns."""

    def test_no_metadata_warns(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        documents = [doc(source_id=None, content=SAMPLE_CONTENT, content_hash=None)]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.WARN
        assert result.passed is True
        sig = signals(result)
        assert sig["no_citation_metadata"] == 1
        assert sig["documents_checked"] == 1
        assert result.metadata["no_citation_metadata_indices"] == [0]

    def test_no_metadata_index_reported(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        documents = [
            doc(source_id="kb-001", content=SAMPLE_CONTENT),
            doc(source_id=None, content="no citation", content_hash=None),
        ]
        result = guard.check_sync("query", make_context(documents))

        assert result.action == GuardrailAction.WARN
        sig = signals(result)
        assert sig["source_verified"] == 1
        assert sig["no_citation_metadata"] == 1
        # The second document (index 1) lacks citation metadata.
        assert result.metadata["no_citation_metadata_indices"] == [1]


# --- Empty document set passes (supporting behavior) ---

class TestEmptyDocumentSet:
    """Zero documents -> pass without verification."""

    def test_no_documents_passes(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        result = guard.check_sync("query", make_context(documents=None))

        assert result.action == GuardrailAction.PASS
        sig = signals(result)
        assert sig["documents_checked"] == 0
        assert sig["source_verified"] == 0
        assert sig["hash_mismatches"] == 0

    def test_empty_document_list_passes(self, tmp_path):
        guard = build_guard(tmp_path, ["kb-001"])
        result = guard.check_sync("query", make_context(documents=[]))

        assert result.action == GuardrailAction.PASS
        assert signals(result)["documents_checked"] == 0
