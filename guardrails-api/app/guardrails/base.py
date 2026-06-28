"""
Abstract base class for guardrails.

All guardrails must implement this interface. This ensures:
- Consistent behavior across guardrails
- Easy testing with mock implementations
- Clear contract for the pipeline
"""

from abc import ABC, abstractmethod
from typing import ClassVar

from app.models.guardrail import GuardrailResult, RequestContext


class Guardrail(ABC):
    """
    Abstract base class for all guardrails.
    
    A guardrail is a single validation/sanitization step in the input pipeline.
    Each guardrail:
    - Receives an input string and request context
    - Returns a GuardrailResult indicating pass/block/modify/warn
    - Must be idempotent (same input → same output)
    - Should be stateless (no side effects beyond logging)
    
    Example implementation:
    
        class LengthGuard(Guardrail):
            name = "length_guard"
            description = "Validates input length"
            
            def __init__(self, max_length: int = 4000):
                self.max_length = max_length
            
            async def check(self, input_text: str, context: RequestContext) -> GuardrailResult:
                if len(input_text) > self.max_length:
                    return GuardrailResult.blocked_result(
                        guardrail_name=self.name,
                        reason=f"Input exceeds maximum length of {self.max_length}"
                    )
                return GuardrailResult.passed_result(guardrail_name=self.name)
    """
    
    # Subclasses should define these as class attributes
    name: ClassVar[str]
    description: ClassVar[str] = ""
    
    # Whether this guardrail can modify the input (vs just pass/block)
    can_modify: ClassVar[bool] = False
    
    # Default timeout for this guardrail (can be overridden in config)
    default_timeout_ms: ClassVar[float] = 1000.0
    
    @abstractmethod
    async def check(
        self,
        input_text: str,
        context: RequestContext
    ) -> GuardrailResult:
        """
        Check the input against this guardrail's rules.
        
        Args:
            input_text: The user input to validate. May have been modified
                       by previous guardrails in the pipeline.
            context: Request context for context-aware decisions.
        
        Returns:
            GuardrailResult with:
            - action: What to do with this input
            - passed: True unless action is BLOCK
            - modified_input: New input if action is MODIFY
            - reason: Explanation for non-PASS actions
            - metadata: Additional info for logging
        
        Raises:
            Should NOT raise exceptions. Instead, return a BLOCK result
            with the error in metadata. This ensures the pipeline can
            always complete gracefully.
        """
        ...
    
    async def initialize(self) -> None:
        """
        Optional async initialization hook.
        
        Called once when the guardrail is added to a pipeline.
        Use for loading models, warming caches, etc.
        
        Override in subclasses that need async setup.
        """
        pass
    
    async def shutdown(self) -> None:
        """
        Optional cleanup hook.
        
        Called when the pipeline is being shut down.
        Use for releasing resources, closing connections, etc.
        """
        pass
    
    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(name={self.name!r})"


class SyncGuardrail(Guardrail):
    """
    Base class for guardrails that don't need async.
    
    Use this for simple, CPU-bound guardrails (regex, length checks).
    Wraps the sync check in an async interface for pipeline compatibility.
    """
    
    @abstractmethod
    def check_sync(
        self,
        input_text: str,
        context: RequestContext
    ) -> GuardrailResult:
        """Synchronous version of check(). Implement this instead of check()."""
        ...
    
    async def check(
        self,
        input_text: str,
        context: RequestContext
    ) -> GuardrailResult:
        """Async wrapper around check_sync()."""
        return self.check_sync(input_text, context)
