"""
Result Validation Guard - Validates the content safety of retrieved RAG documents.

Before retrieved documents reach the LLM context window, this guard inspects each
document independently for two classes of unsafe content:

1. PII (Personally Identifiable Information)
   - Reuses the exact regex detection and scrubbing logic from the existing
     ``PIIGuard`` (SSN, credit card, phone, email). Per the configured
     ``pii_mode`` each affected document is either:
       * block: removed from the retrieval set
       * scrub: returned with PII replaced by redaction tokens
       * warn: retained unchanged but flagged via a warn signal

2. Blocked topics
   - Reuses the blocked-topic keyword lists from the existing ``TopicGuard``.
     Per the configured ``topic_mode`` each matching document is either:
       * block: removed from the retrieval set
       * warn: retained but flagged
       * pass: ignored

Documents are read from ``context.metadata["rag_documents"]`` (a list of dicts or
``RAGDocument`` models with ``content``/``source_id``/``access_level``). When the
guard scrubs or removes documents it produces a modify signal and stores the full
updated document list (scrubbed docs + unchanged docs, with blocked docs removed)
under ``result.metadata["filtered_documents"]`` so the pipeline can propagate it to
downstream RAG guards.

Signal metadata (stored under ``metadata["signals"]``) has the shape::

    {
        "documents_checked": 5,
        "pii_found_in": [0, 3],
        "blocked_topics_in": [2],
        "documents_scrubbed": 2,
        "documents_blocked": 0,
    }
"""

from typing import Any, ClassVar

from app.guardrails.base import SyncGuardrail
from app.guardrails.pii_guard import PIIGuard
from app.guardrails.rag_config import ResultValidationGuardConfig
from app.guardrails.topic_guard import TopicGuard
from app.models.guardrail import GuardrailResult, RequestContext


class ResultValidationGuard(SyncGuardrail):
    """
    Validates retrieval result safety (PII + blocked topics) per document.

    Example:
        guard = ResultValidationGuard()
        context.metadata["rag_documents"] = [doc1, doc2, ...]
        result = await guard.check("user query", context)
    """

    name: ClassVar[str] = "result_validation_guard"
    description: ClassVar[str] = (
        "Validates retrieved document content for PII and blocked topics before "
        "documents reach the LLM context window"
    )
    can_modify: ClassVar[bool] = True
    default_timeout_ms: ClassVar[float] = 5000.0

    def __init__(self, config: ResultValidationGuardConfig | None = None):
        """
        Initialize ResultValidationGuard.

        Args:
            config: Full configuration object (pii_mode, topic_mode).
        """
        self.config = config or ResultValidationGuardConfig()

        # Reuse PIIGuard detection + scrubbing. A scrub-mode instance lets us
        # both detect PII (signals["detected"]) and obtain the scrubbed content
        # (signals["scrubbed_input"]) regardless of our configured pii_mode.
        self._pii_guard = PIIGuard(mode="scrub")

        # Reuse TopicGuard's blocked-topic keyword patterns.
        self._topic_guard = TopicGuard()

    def check_sync(
        self,
        input_text: str,
        context: RequestContext,
    ) -> GuardrailResult:
        """
        Validate each retrieved document for PII and blocked topics.

        Returns:
        - pass: zero documents, or no document contains PII or blocked topics
        - warn: documents flagged (pii_mode/topic_mode == warn), none removed/scrubbed
        - modify: at least one document scrubbed or removed (but not all removed)
        - block: every document is removed (e.g. pii_mode == block and all have PII)
        """
        documents = self._extract_documents(context)

        if not documents:
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata={
                    "signals": {
                        "documents_checked": 0,
                        "pii_found_in": [],
                        "blocked_topics_in": [],
                        "documents_scrubbed": 0,
                        "documents_blocked": 0,
                    }
                },
            )

        pii_mode = self.config.pii_mode
        topic_mode = self.config.topic_mode

        pii_found_in: list[int] = []
        blocked_topics_in: list[int] = []
        blocked_indices: set[int] = set()
        warned_indices: set[int] = set()
        # Map of index -> scrubbed content for documents that should be scrubbed.
        scrubbed_content: dict[int, str] = {}

        for index, document in enumerate(documents):
            content = self._document_content(document)

            # --- PII detection (reusing PIIGuard) ---
            has_pii, scrubbed = self._detect_pii(content, context)
            if has_pii:
                pii_found_in.append(index)
                if pii_mode == "block":
                    blocked_indices.add(index)
                elif pii_mode == "scrub":
                    scrubbed_content[index] = scrubbed
                else:  # warn
                    warned_indices.add(index)

            # --- Blocked topic detection (reusing TopicGuard) ---
            if self._has_blocked_topic(content):
                blocked_topics_in.append(index)
                if topic_mode == "block":
                    blocked_indices.add(index)
                elif topic_mode == "warn":
                    warned_indices.add(index)
                # topic_mode == "pass": ignored

        # A blocked document is never also scrubbed.
        for index in blocked_indices:
            scrubbed_content.pop(index, None)
            warned_indices.discard(index)

        documents_scrubbed = len(scrubbed_content)
        documents_blocked = len(blocked_indices)

        signals: dict[str, Any] = {
            "documents_checked": len(documents),
            "pii_found_in": pii_found_in,
            "blocked_topics_in": blocked_topics_in,
            "documents_scrubbed": documents_scrubbed,
            "documents_blocked": documents_blocked,
        }

        # Requirement 5.5: nothing flagged -> pass, documents unmodified.
        if not blocked_indices and not warned_indices and not scrubbed_content:
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata={"signals": signals},
            )

        # Requirement 5.4: every document removed -> block (no safe documents remain).
        if blocked_indices and len(blocked_indices) == len(documents):
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason=(
                    f"All {len(documents)} retrieved document(s) blocked: "
                    f"no safe documents remain after content validation"
                ),
                metadata={"signals": signals},
            )

        # Requirements 5.1 / 5.3: documents scrubbed or (some) removed -> modify.
        if scrubbed_content or blocked_indices:
            filtered_documents = self._build_filtered_documents(
                documents, blocked_indices, scrubbed_content
            )
            reason_parts: list[str] = []
            if documents_scrubbed:
                reason_parts.append(f"scrubbed PII in {documents_scrubbed} document(s)")
            if documents_blocked:
                reason_parts.append(f"removed {documents_blocked} unsafe document(s)")
            return GuardrailResult.modified_result(
                guardrail_name=self.name,
                modified_input=input_text,
                reason="Result validation " + ", ".join(reason_parts),
                metadata={
                    "signals": signals,
                    "filtered_documents": filtered_documents,
                },
            )

        # Requirement 5.2 (warn mode): documents flagged but retained -> warn.
        return GuardrailResult.warning_result(
            guardrail_name=self.name,
            reason=(
                f"{len(warned_indices)} document(s) flagged for PII or blocked topics "
                f"(retained per configured handling mode)"
            ),
            metadata={"signals": signals},
        )

    def _detect_pii(
        self,
        content: str,
        context: RequestContext,
    ) -> tuple[bool, str]:
        """
        Detect PII in a single document using the reused PIIGuard.

        Returns a tuple ``(has_pii, scrubbed_content)``. ``scrubbed_content`` is the
        text with PII replaced by redaction tokens when PII is present, otherwise the
        original content unchanged.
        """
        if not content:
            return False, content

        result = self._pii_guard.check_sync(content, context)
        signals = result.metadata.get("signals", {})
        has_pii = bool(signals.get("detected"))
        scrubbed = signals.get("scrubbed_input") if has_pii else None
        return has_pii, (scrubbed if scrubbed is not None else content)

    def _has_blocked_topic(self, content: str) -> bool:
        """Return True if the content matches any TopicGuard blocked-topic keyword."""
        if not content:
            return False
        matches = self._topic_guard._match_topics(
            content, self._topic_guard._blocked_patterns
        )
        return bool(matches)

    def _build_filtered_documents(
        self,
        documents: list[Any],
        blocked_indices: set[int],
        scrubbed_content: dict[int, str],
    ) -> list[Any]:
        """
        Build the updated document list: blocked docs removed, scrubbed docs replaced,
        all other docs passed through unchanged.
        """
        filtered: list[Any] = []
        for index, document in enumerate(documents):
            if index in blocked_indices:
                continue
            if index in scrubbed_content:
                filtered.append(self._with_content(document, scrubbed_content[index]))
            else:
                filtered.append(document)
        return filtered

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
    def _with_content(document: Any, new_content: str) -> Any:
        """
        Return a copy of ``document`` with its content replaced by ``new_content``.

        Supports both plain dicts and Pydantic models (e.g. ``RAGDocument``) without
        mutating the original document.
        """
        if isinstance(document, dict):
            updated = dict(document)
            updated["content"] = new_content
            return updated
        # Pydantic v2 model.
        if hasattr(document, "model_copy"):
            return document.model_copy(update={"content": new_content})
        # Pydantic v1 fallback.
        if hasattr(document, "copy"):
            return document.copy(update={"content": new_content})
        return document
