"""
Policy Engine - Evaluates rules against guard signals.

Separates detection (guards) from decision (policies).
Enables per-tenant rules without code changes.
"""

from typing import Any, Literal
from pydantic import BaseModel, Field

from app.models.guardrail import RequestContext


class Policy(BaseModel):
    """A policy rule that maps conditions to actions."""
    
    name: str
    description: str = ""
    priority: int = 100  # Lower = higher priority
    
    # Condition fields (simple field matching)
    tenant_types: list[str] | None = None  # Apply only to these tenants
    user_roles: list[str] | None = None    # Apply only to these roles
    
    # Signal conditions
    min_injection_score: float | None = None
    pii_types_present: list[str] | None = None  # Any of these PII types
    blocked_topics: list[str] | None = None     # Any of these topics detected
    
    # Action
    action: Literal["block", "warn", "allow"] = "block"
    reason: str = "Policy violation"


class PolicyDecision(BaseModel):
    """Result of policy evaluation."""
    
    action: Literal["block", "warn", "allow"]
    triggered_policy: str | None = None
    reason: str | None = None
    

class PolicyEngine:
    """
    Evaluates policies against aggregated signals.
    
    Usage:
        engine = PolicyEngine(policies=[...])
        
        signals = {
            "injection": {"score": 0.8},
            "pii": {"detected": True, "pii_types": ["ssn"]},
            "topic": {"detected_topic": "legal_advice", "topic_type": "blocked"}
        }
        
        decision = engine.evaluate(signals, context)
        if decision.action == "block":
            return error_response(decision.reason)
    """
    
    def __init__(self, policies: list[Policy] | None = None):
        self.policies = sorted(policies or [], key=lambda p: p.priority)
    
    def evaluate(
        self,
        signals: dict[str, Any],
        context: RequestContext
    ) -> PolicyDecision:
        """
        Evaluate all policies against signals.
        
        Returns first matching policy decision (by priority).
        """
        tenant_type = context.metadata.get("tenant_type", "default")
        
        for policy in self.policies:
            if self._matches(policy, signals, context, tenant_type):
                return PolicyDecision(
                    action=policy.action,
                    triggered_policy=policy.name,
                    reason=policy.reason,
                )
        
        # No policy matched - default allow
        return PolicyDecision(action="allow")
    
    def _matches(
        self,
        policy: Policy,
        signals: dict[str, Any],
        context: RequestContext,
        tenant_type: str
    ) -> bool:
        """Check if a policy matches the current context and signals."""
        
        # Tenant filter
        if policy.tenant_types and tenant_type not in policy.tenant_types:
            return False
        
        # Role filter
        if policy.user_roles:
            if not any(role in context.user_roles for role in policy.user_roles):
                return False
        
        # Injection score check
        if policy.min_injection_score is not None:
            injection_signals = signals.get("injection_guard", {})
            score = injection_signals.get("score", 0)
            if score < policy.min_injection_score:
                return False
        
        # PII types check
        if policy.pii_types_present:
            pii_signals = signals.get("pii_guard", {})
            detected_types = pii_signals.get("pii_types", [])
            if not any(t in detected_types for t in policy.pii_types_present):
                return False
        
        # Blocked topics check
        if policy.blocked_topics:
            topic_signals = signals.get("topic_guard", {})
            detected_topic = topic_signals.get("detected_topic")
            if detected_topic not in policy.blocked_topics:
                return False
        
        return True
    
    def add_policy(self, policy: Policy) -> None:
        """Add a policy and re-sort by priority."""
        self.policies.append(policy)
        self.policies.sort(key=lambda p: p.priority)
