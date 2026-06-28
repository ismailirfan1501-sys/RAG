"""
Document Access Guard - Enforces document-level access control.

Compares each retrieved document's access level against the requesting user's
role-derived access level using a hierarchical rank model:

    public (1) <= internal (2) <= confidential (3) <= restricted (4)

A user with rank N may access documents at rank N and all lower ranks.
Documents whose required rank exceeds the user's rank are filtered out.

The guard reads documents from ``context.metadata["rag_documents"]`` (a list of
dicts or ``RAGDocument`` instances) and the user's access level from
``context.metadata["user_access_level"]``. When filtering, the surviving
document list is stored in the result metadata under ``"filtered_documents"`` so
the pipeline can propagate it to subsequent RAG guards.

Modes:
- ``enforce``: filter unauthorized documents (modify signal, or block when all
  documents are unauthorized).
- ``audit``: log only, never filter (warn signal when violations exist).
- ``disabled``: skip the guard entirely (pass signal).

Tenant-specific access policies (when supplied) take precedence over the default
hierarchical access levels for documents they apply to.
"""

from typing import Any, ClassVar

from app.guardrails.base import SyncGuardrail
from app.guardrails.rag_config import DocumentAccessGuardConfig
from app.models.guardrail import GuardrailResult, RequestContext
from app.models.rag import ACCESS_RANK

# Rank assigned to documents whose access level is missing or unrecognized.
# Per requirement 3.6 these are treated as the highest restriction (restricted).
_DEFAULT_DOC_RANK = ACCESS_RANK["restricted"]

# Rank assigned to a user whose access level is missing or unrecognized.
# Defaults to the lowest privilege (public) to fail safe.
_DEFAULT_USER_RANK = ACCESS_RANK["public"]


class DocumentAccessGuard(SyncGuardrail):
    """
    Enforces hierarchical document access control on retrieved RAG documents.

    Example:
        guard = DocumentAccessGuard()
        # context.metadata = {
        #     "rag_documents": [...],
        #     "user_access_level": "internal",
        # }
        result = await guard.check(query, context)
        # result.metadata["filtered_documents"] contains authorized docs only
    """

    name: ClassVar[str] = "document_access_guard"
    description: ClassVar[str] = (
        "Enforces document-level access control via hierarchical access ranks"
    )
    can_modify: ClassVar[bool] = True
    default_timeout_ms: ClassVar[float] = 1.0

    def __init__(
        self,
        config: DocumentAccessGuardConfig | None = None,
        tenant_policies: dict[str, dict[str, Any]] | None = None,
    ):
        """
        Args:
            config: Guard configuration (mode, enabled). Defaults applied if None.
            tenant_policies: Optional mapping of tenant_id -> policy dict from the
                policy engine configuration. Each policy dict may contain:
                  - "access_rank_overrides": {access_level: rank} overriding the
                    default rank assigned to an access level.
                  - "document_overrides": {source_id: access_level} overriding the
                    required access level for a specific document source.
                Tenant rules take precedence over the default hierarchy.
        """
        self.config = config or DocumentAccessGuardConfig()
        self.tenant_policies = tenant_policies or {}

    @staticmethod
    def _get_field(doc: Any, field: str, default: Any = None) -> Any:
        """Read a field from a document that may be a dict or a RAGDocument."""
        if isinstance(doc, dict):
            return doc.get(field, default)
        return getattr(doc, field, default)

    def _resolve_tenant_policy(
        self, context: RequestContext
    ) -> dict[str, Any] | None:
        """
        Resolve the tenant-specific access policy for this request.

        Looks first in the guard's configured tenant policies, then allows a
        per-request override via context.metadata["tenant_access_policies"].
        """
        policy: dict[str, Any] | None = self.tenant_policies.get(context.tenant_id)

        # Per-request override (e.g. injected by the policy engine at runtime).
        request_policies = context.metadata.get("tenant_access_policies")
        if isinstance(request_policies, dict):
            request_policy = request_policies.get(context.tenant_id)
            if isinstance(request_policy, dict):
                policy = request_policy

        return policy

    def _build_rank_map(self, tenant_policy: dict[str, Any] | None) -> dict[str, int]:
        """Build the effective access-level -> rank map, applying tenant overrides."""
        rank_map = dict(ACCESS_RANK)
        if tenant_policy:
            overrides = tenant_policy.get("access_rank_overrides")
            if isinstance(overrides, dict):
                rank_map.update(overrides)
        return rank_map

    def _document_rank(
        self,
        doc: Any,
        rank_map: dict[str, int],
        tenant_policy: dict[str, Any] | None,
    ) -> int:
        """Determine the effective required access rank for a document."""
        source_id = self._get_field(doc, "source_id")
        access_level = self._get_field(doc, "access_level")

        # Tenant-specific per-document override takes precedence.
        if tenant_policy:
            doc_overrides = tenant_policy.get("document_overrides")
            if isinstance(doc_overrides, dict) and source_id in doc_overrides:
                access_level = doc_overrides[source_id]

        # Missing access level -> highest restriction (rank 4).
        if access_level is None or access_level == "":
            return rank_map.get("restricted", _DEFAULT_DOC_RANK)

        # Unrecognized access level -> treat as restricted (fail safe).
        return rank_map.get(access_level, rank_map.get("restricted", _DEFAULT_DOC_RANK))

    def check_sync(
        self, input_text: str, context: RequestContext
    ) -> GuardrailResult:
        # Disabled mode: skip entirely.
        if self.config.mode == "disabled":
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata={"signals": {"skipped": True, "reason": "mode=disabled"}},
            )

        documents = context.metadata.get("rag_documents")

        # No RAG context -> skip gracefully.
        if not documents:
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata={"signals": {"documents_checked": 0}},
            )

        tenant_policy = self._resolve_tenant_policy(context)
        rank_map = self._build_rank_map(tenant_policy)

        user_access_level = context.metadata.get("user_access_level", "public")
        user_rank = rank_map.get(user_access_level, _DEFAULT_USER_RANK)

        authorized: list[Any] = []
        removed_ids: list[str] = []

        for doc in documents:
            doc_rank = self._document_rank(doc, rank_map, tenant_policy)
            if doc_rank <= user_rank:
                authorized.append(doc)
            else:
                source_id = self._get_field(doc, "source_id")
                removed_ids.append(source_id if source_id is not None else "")

        documents_checked = len(documents)
        documents_removed = len(removed_ids)

        signals: dict[str, Any] = {
            "documents_checked": documents_checked,
            "documents_removed": documents_removed,
            "removed_document_ids": removed_ids,
            "user_access_rank": user_rank,
        }

        # Audit mode: never modify. Warn when violations exist, else pass.
        if self.config.mode == "audit":
            metadata = {
                "signals": signals,
                "filtered_documents": list(documents),
            }
            if documents_removed > 0:
                return GuardrailResult.warning_result(
                    guardrail_name=self.name,
                    reason=(
                        f"Access control audit: {documents_removed} of "
                        f"{documents_checked} document(s) exceed the user's access "
                        f"level (rank {user_rank}); not filtered in audit mode"
                    ),
                    metadata=metadata,
                )
            return GuardrailResult.passed_result(
                guardrail_name=self.name,
                metadata=metadata,
            )

        # Enforce mode.
        # All documents unauthorized -> block.
        if documents_removed == documents_checked and documents_checked > 0:
            return GuardrailResult.blocked_result(
                guardrail_name=self.name,
                reason=(
                    f"Zero documents passed access control verification for the "
                    f"user's access level (rank {user_rank})"
                ),
                metadata={"signals": signals, "filtered_documents": []},
            )

        # Some documents removed -> modify with filtered list.
        if documents_removed > 0:
            return GuardrailResult.modified_result(
                guardrail_name=self.name,
                modified_input=input_text,
                reason=(
                    f"Removed {documents_removed} of {documents_checked} "
                    f"document(s) that exceed the user's access level "
                    f"(rank {user_rank})"
                ),
                metadata={"signals": signals, "filtered_documents": authorized},
            )

        # No documents removed -> pass unchanged.
        return GuardrailResult.passed_result(
            guardrail_name=self.name,
            metadata={"signals": signals, "filtered_documents": authorized},
        )
