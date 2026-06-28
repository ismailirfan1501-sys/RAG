"""
Citation Guard - Verifies the integrity and validity of document citations.

Retrieval-Augmented Generation (RAG) pipelines attach citations to retrieved
documents so the LLM (and ultimately the user) can trace an answer back to its
source. An adversary who can fabricate a source identifier or tamper with
document content after it was hashed may smuggle untrustworthy material into the
context window while it appears to be properly attributed.

This guard verifies two independent citation signals per document:

1. Source identifier verification
   - Each document's ``source_id`` is checked against an in-memory source
     registry loaded once from a YAML file during ``initialize()``.
   - Found  -> the source is verified.
   - Missing -> the source is unverified (warn).
   - When source verification is disabled in config (``mode == "disabled"``),
     this check is skipped entirely and only content hashes are verified.
   - When the registry could not be loaded (unreachable/unreadable), the guard
     degrades gracefully: it cannot verify sources, so unverifiable documents
     produce a warn and are allowed to proceed.

2. Content hash verification
   - When a document carries a ``content_hash``, the guard recomputes
     ``hashlib.sha256(content.encode("utf-8")).hexdigest()`` and compares.
   - Match    -> the content is intact.
   - Mismatch -> the content was tampered with after hashing (block).

Documents are read from ``context.metadata["rag_documents"]``. The guard never
modifies the document set (``can_modify = False``); it only emits verification
signals.

Aggregation across all documents in the set:
- If ANY document's content hash mismatches -> BLOCK (tampering, Req 6.4).
- Otherwise, if ANY source is unverified, lacks citation metadata, or the
  registry was unavailable -> WARN (Req 6.3, 6.6, 6.7).
- Otherwise -> PASS.

Signal metadata (stored under ``result.metadata["signals"]``):
    {
        "documents_checked": 5,
        "source_verified": 3,
        "source_unverified": 1,
        "hash_mismatches": 0,
        "no_citation_metadata": 1,
    }
"""

import hashlib
from typing import Any, ClassVar

import yaml

from app.guardrails.base import SyncGuardrail
from app.guardrails.rag_config import CitationGuardConfig
from app.models.guardrail import GuardrailResult, RequestContext


class CitationGuard(SyncGuardrail):
    """
    Verifies citation integrity (source registry + content hash) for RAG docs.

    Example:
        guard = CitationGuard(config)
        await guard.initialize()          # loads the source registry
        context.metadata["rag_documents"] = [doc1, doc2, ...]
        result = await guard.check("user query", context)
    """

    name: ClassVar[str] = "citation_guard"
    description: ClassVar[str] = (
        "Verifies document source citations against a registry and validates "
        "content integrity via SHA-256 hash recomputation"
    )
    can_modify: ClassVar[bool] = False

    def __init__(self, config: CitationGuardConfig | None = None):
        """
        Initialize CitationGuard.

        Args:
            config: Citation guard configuration. When omitted, defaults are used
                (mode="warn-only", source_registry_path=None).
        """
        self.config = config or CitationGuardConfig()

        # In-memory cache of registered source identifiers, populated by
        # initialize(). ``None`` means "not loaded yet"; an empty set is a valid
        # loaded-but-empty registry.
        self._source_ids: set[str] | None = None

        # Set to True when registry loading was attempted but failed (file
        # missing/unreadable/malformed). Used to emit registry_unavailable warns.
        self._registry_unavailable: bool = False

    async def initialize(self) -> None:
        """
        Load the source registry from the configured YAML file and cache it.

        Called once when the guard is added to a pipeline. The registry file is
        expected to contain a top-level ``sources`` list of mappings, each with
        an ``id`` field:

            sources:
              - id: "kb-001"
                name: "Company Handbook"
                verified: true

        Behavior:
        - When source verification is disabled (``mode == "disabled"``) or no
          registry path is configured, no registry is loaded and source checks
          are skipped at check time.
        - When the file is unreachable/unreadable/malformed, the guard records
          that the registry is unavailable and degrades to warn-and-allow
          (Requirement 6.7) rather than raising.
        """
        # Reset state (initialize may be called more than once across restarts).
        self._source_ids = None
        self._registry_unavailable = False

        # Source verification disabled -> never load a registry (Req 6.5).
        if self.config.mode == "disabled":
            return

        registry_path = self.config.source_registry_path
        if not registry_path:
            # No registry configured. Source verification cannot be performed;
            # treat as unavailable so documents with sources warn-and-proceed.
            self._registry_unavailable = True
            return

        try:
            with open(registry_path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
            self._source_ids = self._parse_registry(data)
        except (OSError, yaml.YAMLError, ValueError, TypeError):
            # Registry unreachable/unreadable/malformed (Requirement 6.7).
            self._source_ids = None
            self._registry_unavailable = True

    @staticmethod
    def _parse_registry(data: Any) -> set[str]:
        """
        Extract the set of registered source identifiers from parsed YAML.

        Tolerates a missing/empty ``sources`` key (returns an empty set) and
        skips malformed entries that do not provide a string ``id``.
        """
        source_ids: set[str] = set()
        if not isinstance(data, dict):
            return source_ids

        sources = data.get("sources")
        if not isinstance(sources, (list, tuple)):
            return source_ids

        for entry in sources:
            if isinstance(entry, dict):
                source_id = entry.get("id")
                if isinstance(source_id, str) and source_id:
                    source_ids.add(source_id)
        return source_ids

    def check_sync(
        self,
        input_text: str,
        context: RequestContext,
    ) -> GuardrailResult:
        """
        Verify citations for each retrieved document and aggregate the outcome.

        Returns:
        - pass: zero documents, or every document is fully verifiable and intact
        - block: at least one document's content hash does not match (tampering)
        - warn: no tampering, but at least one source is unverified, a document
                lacks citation metadata, or the registry was unavailable
        """
        documents = self._extract_documents(context)

        # Zero documents -> nothing to verify.
        if not documents:
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata={
                    "signals": {
                        "documents_checked": 0,
                        "source_verified": 0,
                        "source_unverified": 0,
                        "hash_mismatches": 0,
                        "no_citation_metadata": 0,
                    }
                },
            )

        source_verification_enabled = self.config.mode != "disabled"

        source_verified = 0
        source_unverified = 0
        hash_mismatches = 0
        no_citation_metadata = 0
        registry_unavailable_hit = False

        unverified_source_ids: list[str] = []
        tampered_document_ids: list[str] = []
        no_metadata_indices: list[int] = []

        for index, document in enumerate(documents):
            content = self._document_content(document)
            source_id = self._document_source_id(document)
            content_hash = self._document_content_hash(document)

            # Document has neither a source identifier nor a content hash
            # (Requirement 6.6): no verifiable citation metadata -> warn.
            if not source_id and not content_hash:
                no_citation_metadata += 1
                no_metadata_indices.append(index)
                continue

            # --- Source identifier verification (Requirements 6.1, 6.3, 6.5, 6.7) ---
            if source_id and source_verification_enabled:
                if self._registry_unavailable or self._source_ids is None:
                    # Registry unreachable -> cannot verify; warn-and-allow.
                    registry_unavailable_hit = True
                    source_unverified += 1
                    unverified_source_ids.append(source_id)
                elif source_id in self._source_ids:
                    source_verified += 1
                else:
                    source_unverified += 1
                    unverified_source_ids.append(source_id)

            # --- Content hash verification (Requirements 6.2, 6.4) ---
            if content_hash:
                recomputed = hashlib.sha256(content.encode("utf-8")).hexdigest()
                if not self._hashes_equal(recomputed, content_hash):
                    hash_mismatches += 1
                    tampered_document_ids.append(source_id or f"index:{index}")

        signals: dict[str, Any] = {
            "documents_checked": len(documents),
            "source_verified": source_verified,
            "source_unverified": source_unverified,
            "hash_mismatches": hash_mismatches,
            "no_citation_metadata": no_citation_metadata,
        }

        # Requirement 6.4: any content hash mismatch -> block (tampering).
        if hash_mismatches > 0:
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason=(
                    f"Content tampering detected: {hash_mismatches} document(s) "
                    f"failed SHA-256 integrity verification"
                ),
                metadata={
                    "signals": signals,
                    "tampered_document_ids": tampered_document_ids,
                },
            )

        # Requirements 6.3 / 6.6 / 6.7: unverified sources, missing citation
        # metadata, or an unavailable registry -> warn (allow to proceed).
        if source_unverified > 0 or no_citation_metadata > 0 or registry_unavailable_hit:
            reasons: list[str] = []
            if registry_unavailable_hit:
                reasons.append("source registry unavailable")
            if source_unverified > 0:
                reasons.append(f"{source_unverified} unverified source(s)")
            if no_citation_metadata > 0:
                reasons.append(
                    f"{no_citation_metadata} document(s) without citation metadata"
                )
            warn_metadata: dict[str, Any] = {"signals": signals}
            if unverified_source_ids:
                warn_metadata["unverified_source_ids"] = unverified_source_ids
            if no_metadata_indices:
                warn_metadata["no_citation_metadata_indices"] = no_metadata_indices
            if registry_unavailable_hit:
                warn_metadata["registry_unavailable"] = True
            return GuardrailResult.warning_result(
                guardrail_name=self.name,
                reason="Citation verification warning: " + "; ".join(reasons),
                metadata=warn_metadata,
            )

        # All documents fully verified and intact.
        return GuardrailResult.passed_result(
            guardrail_name=self.name,
            metadata={"signals": signals},
        )

    @staticmethod
    def _hashes_equal(recomputed: str, expected: str) -> bool:
        """Compare hashes case-insensitively, tolerating surrounding whitespace."""
        return recomputed.strip().lower() == expected.strip().lower()

    @staticmethod
    def _extract_documents(context: RequestContext) -> list[Any]:
        """Read the document list from context metadata, tolerating bad input."""
        documents = context.metadata.get("rag_documents")
        if not documents or not isinstance(documents, (list, tuple)):
            return []
        return list(documents)

    @staticmethod
    def _document_content(document: Any) -> str:
        """Extract the content field from a RAGDocument model or dict."""
        if document is None:
            return ""
        if isinstance(document, dict):
            value = document.get("content", "")
        else:
            value = getattr(document, "content", "")
        return value if isinstance(value, str) else ""

    @staticmethod
    def _document_source_id(document: Any) -> str | None:
        """Extract the source identifier from a RAGDocument model or dict."""
        if document is None:
            return None
        if isinstance(document, dict):
            value = document.get("source_id")
        else:
            value = getattr(document, "source_id", None)
        return value if isinstance(value, str) and value else None

    @staticmethod
    def _document_content_hash(document: Any) -> str | None:
        """Extract the content hash field from a RAGDocument model or dict."""
        if document is None:
            return None
        if isinstance(document, dict):
            value = document.get("content_hash")
        else:
            value = getattr(document, "content_hash", None)
        return value if isinstance(value, str) and value else None
