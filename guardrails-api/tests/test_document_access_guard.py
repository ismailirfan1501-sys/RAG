"""
Example-based unit tests for DocumentAccessGuard.

The DocumentAccessGuard enforces hierarchical document access control on the
documents retrieved for a RAG request. It compares each document's required
access rank against the requesting user's role-derived rank:

    public (1) <= internal (2) <= confidential (3) <= restricted (4)

A user at rank N may access documents at rank N and all lower ranks. The guard
is a SyncGuardrail, so these tests drive it through the synchronous
`check_sync(input_text, context)` entry point.

Documents are supplied in ``context.metadata["rag_documents"]`` and the user's
access level in ``context.metadata["user_access_level"]``. Tenant-specific
policies may be provided to the constructor (``tenant_policies``) or per-request
via ``context.metadata["tenant_access_policies"]``.

Coverage:
- Mixed access levels -> modify signal with filtered list      -- Requirements 3.1, 3.2, 3.4
- All documents unauthorized -> block signal                   -- Requirement 3.3
- Missing access level defaults to restricted                  -- Requirement 3.6
- Audit mode: warn only, never filter                          -- Requirement 3.5
- Disabled mode: skip entirely (pass)                          -- Requirement 3.5
- Tenant-specific policy override (rank + per-document)         -- Requirement 3.5
"""

from app.guardrails.document_access_guard import DocumentAccessGuard
from app.guardrails.rag_config import DocumentAccessGuardConfig
from app.models.guardrail import GuardrailAction, RequestContext


# --- Helpers ---

def make_context(
    documents=None,
    user_access_level="public",
    tenant_id="test_tenant",
    tenant_access_policies=None,
) -> RequestContext:
    """Create a request context carrying RAG documents and user access level."""
    metadata = {}
    if documents is not None:
        metadata["rag_documents"] = documents
    metadata["user_access_level"] = user_access_level
    if tenant_access_policies is not None:
        metadata["tenant_access_policies"] = tenant_access_policies
    return RequestContext(
        request_id="test-req-1",
        user_id="test_user",
        tenant_id=tenant_id,
        metadata=metadata,
    )


def doc(source_id, access_level, content="some document content"):
    """Build a document dict as carried in context metadata."""
    return {
        "content": content,
        "source_id": source_id,
        "access_level": access_level,
    }


def signals(result):
    """Convenience accessor for the guard's emitted signals."""
    return result.metadata["signals"]


# --- Mixed Access Level Filtering (Requirements 3.1, 3.2, 3.4) ---

class TestMixedAccessFiltering:
    """Some documents authorized, some not -> modify with filtered list."""

    def test_mixed_levels_filters_unauthorized(self):
        guard = DocumentAccessGuard()
        documents = [
            doc("d-public", "public"),
            doc("d-internal", "internal"),
            doc("d-confidential", "confidential"),
            doc("d-restricted", "restricted"),
        ]
        # Internal user (rank 2) keeps public + internal, drops the rest.
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="internal")
        )

        assert result.action == GuardrailAction.MODIFY
        filtered = result.metadata["filtered_documents"]
        kept_ids = [d["source_id"] for d in filtered]
        assert kept_ids == ["d-public", "d-internal"]

        sig = signals(result)
        assert sig["documents_checked"] == 4
        assert sig["documents_removed"] == 2
        assert set(sig["removed_document_ids"]) == {"d-confidential", "d-restricted"}
        assert sig["user_access_rank"] == 2

    def test_modified_input_passes_through_unchanged(self):
        """The query text itself is not altered by document filtering."""
        guard = DocumentAccessGuard()
        documents = [doc("d-public", "public"), doc("d-restricted", "restricted")]
        result = guard.check_sync(
            "what is my PTO balance?",
            make_context(documents, user_access_level="public"),
        )
        assert result.action == GuardrailAction.MODIFY
        assert result.modified_input == "what is my PTO balance?"

    def test_all_authorized_passes_unchanged(self):
        """When no documents exceed the user's rank, the guard passes."""
        guard = DocumentAccessGuard()
        documents = [doc("d-public", "public"), doc("d-internal", "internal")]
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="confidential")
        )
        assert result.action == GuardrailAction.PASS
        assert signals(result)["documents_removed"] == 0
        filtered_ids = [d["source_id"] for d in result.metadata["filtered_documents"]]
        assert filtered_ids == ["d-public", "d-internal"]

    def test_equal_rank_document_is_authorized(self):
        """A document at exactly the user's rank is accessible (rank N <= N)."""
        guard = DocumentAccessGuard()
        documents = [doc("d-conf", "confidential")]
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="confidential")
        )
        assert result.action == GuardrailAction.PASS
        assert signals(result)["documents_removed"] == 0


# --- All Documents Unauthorized -> Block (Requirement 3.3) ---

class TestAllUnauthorizedBlocks:
    """When every document exceeds the user's rank, the guard blocks."""

    def test_all_unauthorized_blocks(self):
        guard = DocumentAccessGuard()
        documents = [
            doc("d-conf", "confidential"),
            doc("d-restricted", "restricted"),
        ]
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="public")
        )
        assert result.action == GuardrailAction.BLOCK
        assert result.passed is False
        # Block result carries an empty filtered set.
        assert result.metadata["filtered_documents"] == []
        sig = signals(result)
        assert sig["documents_checked"] == 2
        assert sig["documents_removed"] == 2

    def test_block_not_empty_modify(self):
        """All-unauthorized produces a block, never a modify with empty list."""
        guard = DocumentAccessGuard()
        documents = [doc("d-restricted", "restricted")]
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="internal")
        )
        assert result.action == GuardrailAction.BLOCK
        assert result.action != GuardrailAction.MODIFY


# --- Missing Access Level Defaults to Restricted (Requirement 3.6) ---

class TestMissingAccessLevel:
    """Documents lacking an access level are treated as restricted (rank 4)."""

    def test_missing_access_level_treated_as_restricted(self):
        guard = DocumentAccessGuard()
        # Document dict with no access_level key.
        documents = [{"content": "secret", "source_id": "d-nolevel"}]
        # Confidential user (rank 3) cannot access a restricted (rank 4) doc.
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="confidential")
        )
        assert result.action == GuardrailAction.BLOCK
        assert signals(result)["documents_removed"] == 1

    def test_missing_access_level_accessible_only_to_restricted(self):
        guard = DocumentAccessGuard()
        documents = [{"content": "secret", "source_id": "d-nolevel"}]
        # Restricted user (rank 4) can access the defaulted-restricted doc.
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="restricted")
        )
        assert result.action == GuardrailAction.PASS
        assert signals(result)["documents_removed"] == 0


# --- Audit Mode (Requirement 3.5) ---

class TestAuditMode:
    """Audit mode logs/warns on violations but never filters documents."""

    def test_audit_mode_warns_without_filtering(self):
        guard = DocumentAccessGuard(
            config=DocumentAccessGuardConfig(mode="audit")
        )
        documents = [
            doc("d-public", "public"),
            doc("d-restricted", "restricted"),
        ]
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="public")
        )
        assert result.action == GuardrailAction.WARN
        # All documents retained despite the violation.
        filtered_ids = [d["source_id"] for d in result.metadata["filtered_documents"]]
        assert filtered_ids == ["d-public", "d-restricted"]
        sig = signals(result)
        assert sig["documents_removed"] == 1

    def test_audit_mode_passes_when_no_violation(self):
        guard = DocumentAccessGuard(
            config=DocumentAccessGuardConfig(mode="audit")
        )
        documents = [doc("d-public", "public")]
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="internal")
        )
        assert result.action == GuardrailAction.PASS
        filtered_ids = [d["source_id"] for d in result.metadata["filtered_documents"]]
        assert filtered_ids == ["d-public"]


# --- Disabled Mode (Requirement 3.5) ---

class TestDisabledMode:
    """Disabled mode skips the guard entirely and passes."""

    def test_disabled_mode_skips_and_passes(self):
        guard = DocumentAccessGuard(
            config=DocumentAccessGuardConfig(mode="disabled")
        )
        documents = [
            doc("d-restricted", "restricted"),
            doc("d-conf", "confidential"),
        ]
        # Even though all docs would be unauthorized, disabled mode passes.
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="public")
        )
        assert result.action == GuardrailAction.PASS
        assert signals(result)["skipped"] is True
        assert signals(result)["reason"] == "mode=disabled"


# --- No RAG Context ---

class TestNoDocuments:
    """Guard skips gracefully when there are no documents to check."""

    def test_no_documents_passes(self):
        guard = DocumentAccessGuard()
        result = guard.check_sync("query", make_context(documents=None))
        assert result.action == GuardrailAction.PASS
        assert signals(result)["documents_checked"] == 0

    def test_empty_document_list_passes(self):
        guard = DocumentAccessGuard()
        result = guard.check_sync("query", make_context(documents=[]))
        assert result.action == GuardrailAction.PASS
        assert signals(result)["documents_checked"] == 0


# --- Tenant-Specific Policy Override (Requirement 3.5) ---

class TestTenantPolicyOverride:
    """Tenant policies take precedence over default hierarchical levels."""

    def test_constructor_rank_override_relaxes_access(self):
        """A tenant may lower a document's effective rank so a user can read it."""
        # Without override, a public user (rank 1) cannot read a confidential
        # (rank 3) document. With override mapping confidential -> rank 1, they can.
        tenant_policies = {
            "tenant-a": {"access_rank_overrides": {"confidential": 1}}
        }
        guard = DocumentAccessGuard(tenant_policies=tenant_policies)
        documents = [doc("d-conf", "confidential")]
        result = guard.check_sync(
            "query",
            make_context(
                documents, user_access_level="public", tenant_id="tenant-a"
            ),
        )
        assert result.action == GuardrailAction.PASS
        assert signals(result)["documents_removed"] == 0

    def test_constructor_document_override_restricts_access(self):
        """A tenant may raise a specific document's required level via override."""
        # The document is labelled public, but the tenant policy overrides this
        # specific source to restricted, so an internal user can no longer read it.
        tenant_policies = {
            "tenant-a": {"document_overrides": {"d-special": "restricted"}}
        }
        guard = DocumentAccessGuard(tenant_policies=tenant_policies)
        documents = [doc("d-special", "public")]
        result = guard.check_sync(
            "query",
            make_context(
                documents, user_access_level="internal", tenant_id="tenant-a"
            ),
        )
        assert result.action == GuardrailAction.BLOCK
        assert signals(result)["documents_removed"] == 1

    def test_policy_only_applies_to_matching_tenant(self):
        """A tenant policy must not affect requests from other tenants."""
        tenant_policies = {
            "tenant-a": {"document_overrides": {"d-special": "restricted"}}
        }
        guard = DocumentAccessGuard(tenant_policies=tenant_policies)
        documents = [doc("d-special", "public")]
        # Request from tenant-b: override does not apply, public doc is readable.
        result = guard.check_sync(
            "query",
            make_context(
                documents, user_access_level="internal", tenant_id="tenant-b"
            ),
        )
        assert result.action == GuardrailAction.PASS
        assert signals(result)["documents_removed"] == 0

    def test_per_request_policy_overrides_constructor_policy(self):
        """A per-request policy in metadata takes precedence over the constructor."""
        # Constructor maps confidential -> rank 1 (relaxed), but the per-request
        # override removes that relaxation, so the public user is blocked again.
        tenant_policies = {
            "tenant-a": {"access_rank_overrides": {"confidential": 1}}
        }
        guard = DocumentAccessGuard(tenant_policies=tenant_policies)
        documents = [doc("d-conf", "confidential")]
        request_policies = {
            "tenant-a": {"access_rank_overrides": {"confidential": 4}}
        }
        result = guard.check_sync(
            "query",
            make_context(
                documents,
                user_access_level="public",
                tenant_id="tenant-a",
                tenant_access_policies=request_policies,
            ),
        )
        assert result.action == GuardrailAction.BLOCK
        assert signals(result)["documents_removed"] == 1


# --- Signal Shape ---

class TestSignalShape:
    """Every non-skipped result exposes the documented signal fields."""

    def test_signals_present_on_modify(self):
        guard = DocumentAccessGuard()
        documents = [doc("d-public", "public"), doc("d-restricted", "restricted")]
        result = guard.check_sync(
            "query", make_context(documents, user_access_level="public")
        )
        sig = signals(result)
        for key in (
            "documents_checked",
            "documents_removed",
            "removed_document_ids",
            "user_access_rank",
        ):
            assert key in sig
