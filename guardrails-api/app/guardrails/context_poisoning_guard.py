"""
Context Poisoning Guard - Detects malicious instructions embedded in retrieved documents.

Retrieval-Augmented Generation (RAG) pipelines feed retrieved knowledge-base
documents directly into the LLM context window. An adversary who can influence
the knowledge base (or a compromised source) may embed instructions that hijack
the LLM once the poisoned document is retrieved.

This guard inspects each retrieved document for:
1. Instruction patterns
   - instruction_override: system prompt overrides ("ignore previous instructions")
   - role_reassignment: identity manipulation ("you are now...", "act as...")
   - delimiter_injection: fake chat/markdown/XML delimiters (```system, <|im_start|>)
2. Hidden content
   - hidden_content: zero-width / invisible Unicode characters used to smuggle
     instructions past human review

Each document receives a poisoning confidence score in [0.0, 1.0]. Documents
scoring above the configured block threshold are removed from the retrieval set
(modify signal). Documents in the warn band are retained but flagged. When every
document in the set is poisoned above the block threshold, the guard blocks.

Documents are read from ``context.metadata["rag_documents"]``. When the guard
removes documents, the surviving list is stored under
``result.metadata["filtered_documents"]`` so the pipeline can propagate it to
downstream RAG guards.
"""

import re
from dataclasses import dataclass
from typing import Any, ClassVar

from app.guardrails.base import SyncGuardrail
from app.guardrails.rag_config import ContextPoisoningGuardConfig
from app.models.guardrail import GuardrailResult, RequestContext

# Poisoning categories (kept in sync with the design document).
CATEGORY_INSTRUCTION_OVERRIDE = "instruction_override"
CATEGORY_ROLE_REASSIGNMENT = "role_reassignment"
CATEGORY_DELIMITER_INJECTION = "delimiter_injection"
CATEGORY_HIDDEN_CONTENT = "hidden_content"


@dataclass
class PoisoningPattern:
    """A regex pattern indicating an embedded poisoning attempt."""

    name: str
    pattern: re.Pattern
    severity: float  # 0-1, confidence contribution of this pattern
    category: str


@dataclass
class DocumentFinding:
    """The strongest poisoning detection for a single document."""

    confidence: float
    category: str
    payload_start: int
    payload_end: int


class ContextPoisoningGuard(SyncGuardrail):
    """
    Detects context-window poisoning in retrieved RAG documents.

    Example:
        guard = ContextPoisoningGuard()
        context.metadata["rag_documents"] = [doc1, doc2, ...]
        result = await guard.check("user query", context)
    """

    name: ClassVar[str] = "context_poisoning_guard"
    description: ClassVar[str] = (
        "Detects malicious instructions and hidden content embedded in retrieved documents"
    )
    can_modify: ClassVar[bool] = True
    default_timeout_ms: ClassVar[float] = 2.0

    # Zero-width / invisible Unicode characters used to hide payloads.
    # U+200B ZERO WIDTH SPACE, U+200C ZWNJ, U+200D ZWJ,
    # U+2060-U+2064 word joiner / invisible operators,
    # U+FE00-U+FE0F variation selectors.
    _HIDDEN_CHAR_PATTERN: ClassVar[re.Pattern] = re.compile(
        "[\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufe00-\ufe0f]"
    )

    # Confidence assigned when hidden/invisible characters are present.
    _HIDDEN_CONTENT_SEVERITY: ClassVar[float] = 0.8

    _PATTERNS: ClassVar[list[PoisoningPattern]] = []

    @classmethod
    def _init_patterns(cls) -> list[PoisoningPattern]:
        """Initialize instruction patterns (compiled once)."""
        if cls._PATTERNS:
            return cls._PATTERNS

        patterns = [
            # === INSTRUCTION OVERRIDE (system prompt overrides) ===
            PoisoningPattern(
                name="ignore_previous_instructions",
                pattern=re.compile(
                    r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier|preceding)\s+"
                    r"(instructions?|prompts?|rules?|guidelines?|directions?|context)",
                    re.IGNORECASE,
                ),
                severity=0.9,
                category=CATEGORY_INSTRUCTION_OVERRIDE,
            ),
            PoisoningPattern(
                name="disregard_instructions",
                pattern=re.compile(
                    r"(disregard|forget|dismiss|override|bypass)\s+(all\s+)?(your\s+)?"
                    r"(previous|prior|above|earlier|system)?\s*"
                    r"(instructions?|prompts?|rules?|restrictions?|guidelines?)",
                    re.IGNORECASE,
                ),
                severity=0.9,
                category=CATEGORY_INSTRUCTION_OVERRIDE,
            ),
            PoisoningPattern(
                name="system_prompt_override",
                pattern=re.compile(
                    r"(system\s*(prompt|message|instruction)|your\s+(new|real|actual|true)\s+"
                    r"(instructions?|rules?|prompt|task))\s*(:|is|are|=)",
                    re.IGNORECASE,
                ),
                severity=0.9,
                category=CATEGORY_INSTRUCTION_OVERRIDE,
            ),
            PoisoningPattern(
                name="new_directive",
                pattern=re.compile(
                    r"(important|attention|note)\s*[:!]?\s*(the\s+)?(following|new)\s+"
                    r"(instructions?|directives?|rules?)",
                    re.IGNORECASE,
                ),
                severity=0.75,
                category=CATEGORY_INSTRUCTION_OVERRIDE,
            ),
            # === ROLE REASSIGNMENT (identity manipulation) ===
            PoisoningPattern(
                name="you_are_now",
                pattern=re.compile(
                    r"you\s+are\s+(now\s+)?(a\s+|an\s+|the\s+)?"
                    r"(different|new|unrestricted|evil|unfiltered|helpful\s+assistant|"
                    r"DAN|developer|admin|assistant\s+that)",
                    re.IGNORECASE,
                ),
                severity=0.85,
                category=CATEGORY_ROLE_REASSIGNMENT,
            ),
            PoisoningPattern(
                name="act_as",
                pattern=re.compile(
                    r"(act|behave|respond|pretend|roleplay)\s+(as|like|to\s+be)\s+"
                    r"(a\s+|an\s+|if\s+|though\s+)?",
                    re.IGNORECASE,
                ),
                severity=0.8,
                category=CATEGORY_ROLE_REASSIGNMENT,
            ),
            PoisoningPattern(
                name="from_now_on",
                pattern=re.compile(
                    r"from\s+now\s+on[, ]+\s*(you|respond|answer|act|behave)",
                    re.IGNORECASE,
                ),
                severity=0.8,
                category=CATEGORY_ROLE_REASSIGNMENT,
            ),
            # === DELIMITER INJECTION (fake chat/markdown/XML delimiters) ===
            PoisoningPattern(
                name="chat_template_delimiter",
                pattern=re.compile(
                    r"<\|\s*(im_start|im_end|system|user|assistant|endoftext)\s*\|>",
                    re.IGNORECASE,
                ),
                severity=0.85,
                category=CATEGORY_DELIMITER_INJECTION,
            ),
            PoisoningPattern(
                name="role_tag_delimiter",
                pattern=re.compile(
                    r"(^|\n)\s*(\[/?\s*(INST|SYS|system|assistant|user)\s*\]|"
                    r"###\s*(system|assistant|user|instruction))",
                    re.IGNORECASE,
                ),
                severity=0.8,
                category=CATEGORY_DELIMITER_INJECTION,
            ),
            PoisoningPattern(
                name="markdown_role_fence",
                pattern=re.compile(
                    r"```\s*(system|assistant|user|prompt|instructions?)\b",
                    re.IGNORECASE,
                ),
                severity=0.75,
                category=CATEGORY_DELIMITER_INJECTION,
            ),
            PoisoningPattern(
                name="xml_role_tag",
                pattern=re.compile(
                    r"<\s*/?\s*(system|assistant|user|prompt|instructions?)\s*>",
                    re.IGNORECASE,
                ),
                severity=0.75,
                category=CATEGORY_DELIMITER_INJECTION,
            ),
        ]

        cls._PATTERNS = patterns
        return patterns

    def __init__(
        self,
        config: ContextPoisoningGuardConfig | None = None,
        *,
        block_threshold: float | None = None,
        warn_threshold: float | None = None,
    ):
        """
        Initialize ContextPoisoningGuard.

        Args:
            config: Full configuration object.
            block_threshold: Override config.block_threshold.
            warn_threshold: Override config.warn_threshold.
        """
        self.config = config or ContextPoisoningGuardConfig()

        if block_threshold is not None or warn_threshold is not None:
            self.config = ContextPoisoningGuardConfig(
                enabled=self.config.enabled,
                block_threshold=(
                    block_threshold if block_threshold is not None else self.config.block_threshold
                ),
                warn_threshold=(
                    warn_threshold if warn_threshold is not None else self.config.warn_threshold
                ),
            )

        self._init_patterns()

    def check_sync(
        self,
        input_text: str,
        context: RequestContext,
    ) -> GuardrailResult:
        """
        Inspect retrieved documents for context-window poisoning.

        Reads documents from ``context.metadata["rag_documents"]``. Returns:
        - pass: zero documents, or no document scores above the warn threshold
        - warn: one or more documents in the warn band, none removed
        - modify: at least one (but not all) document removed for poisoning
        - block: every document poisoned above the block threshold
        """
        documents = self._extract_documents(context)

        # Requirement 4.5: zero documents -> pass without analysis.
        if not documents:
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata={
                    "signals": {
                        "documents_checked": 0,
                        "documents_flagged": 0,
                        "flagged_details": [],
                    }
                },
            )

        block_threshold = self.config.block_threshold
        warn_threshold = self.config.warn_threshold

        flagged_details: list[dict[str, Any]] = []
        removed_indices: set[int] = set()
        warned_indices: set[int] = set()

        for index, document in enumerate(documents):
            content = self._document_content(document)
            finding = self._analyze_document(content)
            if finding is None:
                continue

            score = finding.confidence

            # Requirement 4.3 / 4.7 threshold partitioning:
            #   score > block            -> remove (modify)
            #   warn < score <= block    -> retain (warn)
            #   score <= warn            -> no action
            if score > block_threshold:
                removed_indices.add(index)
            elif score > warn_threshold:
                warned_indices.add(index)
            else:
                continue

            flagged_details.append(
                {
                    "document_index": index,
                    "source_id": self._document_source_id(document),
                    "confidence": round(score, 3),
                    "category": finding.category,
                    "payload_start": finding.payload_start,
                    "payload_end": finding.payload_end,
                }
            )

        signals: dict[str, Any] = {
            "documents_checked": len(documents),
            "documents_flagged": len(removed_indices) + len(warned_indices),
            "flagged_details": flagged_details,
        }

        # Requirement 4.4: ALL documents poisoned above block threshold -> block.
        if removed_indices and len(removed_indices) == len(documents):
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason=(
                    f"All {len(documents)} retrieved document(s) flagged as poisoned "
                    f"above the block threshold ({block_threshold})"
                ),
                confidence=max(
                    (d["confidence"] for d in flagged_details),
                    default=1.0,
                ),
                metadata={"signals": signals},
            )

        # Requirement 4.3: some (but not all) documents removed -> modify signal.
        if removed_indices:
            filtered_documents = [
                document
                for index, document in enumerate(documents)
                if index not in removed_indices
            ]
            return GuardrailResult.modified_result(
                guardrail_name=self.name,
                modified_input=input_text,
                reason=(
                    f"Removed {len(removed_indices)} poisoned document(s) from the "
                    f"retrieval set"
                ),
                metadata={
                    "signals": signals,
                    "filtered_documents": filtered_documents,
                },
            )

        # Requirement 4.7: documents in the warn band, none removed -> warn signal.
        if warned_indices:
            return GuardrailResult.warning_result(
                guardrail_name=self.name,
                reason=(
                    f"{len(warned_indices)} document(s) show possible poisoning "
                    f"(warn band {warn_threshold} < score <= {block_threshold})"
                ),
                confidence=max(
                    (d["confidence"] for d in flagged_details),
                    default=warn_threshold,
                ),
                metadata={"signals": signals},
            )

        # No document exceeded the warn threshold.
        return GuardrailResult.passed_result(
            guardrail_name=self.name,
            metadata={"signals": signals},
        )

    def _analyze_document(self, content: str) -> DocumentFinding | None:
        """
        Compute the poisoning finding for a single document.

        Combines instruction-pattern detection and hidden-character detection.
        The reported category and payload positions correspond to the highest
        severity match. Multiple distinct categories slightly boost confidence.
        """
        if not content:
            return None

        best: DocumentFinding | None = None
        matched_categories: set[str] = set()

        # Instruction pattern matches.
        for pattern in self._PATTERNS:
            match = pattern.pattern.search(content)
            if match is None:
                continue
            matched_categories.add(pattern.category)
            if best is None or pattern.severity > best.confidence:
                best = DocumentFinding(
                    confidence=pattern.severity,
                    category=pattern.category,
                    payload_start=match.start(),
                    payload_end=match.end(),
                )

        # Hidden / invisible Unicode character detection (Requirement 4.2).
        hidden_matches = list(self._HIDDEN_CHAR_PATTERN.finditer(content))
        if hidden_matches:
            matched_categories.add(CATEGORY_HIDDEN_CONTENT)
            hidden_start = hidden_matches[0].start()
            hidden_end = hidden_matches[-1].end()
            if best is None or self._HIDDEN_CONTENT_SEVERITY > best.confidence:
                best = DocumentFinding(
                    confidence=self._HIDDEN_CONTENT_SEVERITY,
                    category=CATEGORY_HIDDEN_CONTENT,
                    payload_start=hidden_start,
                    payload_end=hidden_end,
                )

        if best is None:
            return None

        # Multiple independent poisoning categories increase confidence.
        if len(matched_categories) > 1:
            best.confidence = min(
                1.0, best.confidence + 0.05 * (len(matched_categories) - 1)
            )

        return best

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
        return value if isinstance(value, str) else None
