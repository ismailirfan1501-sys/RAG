"""
Tests for the guardrail pipeline.

These tests verify:
- Pipeline executes guardrails in order
- Fail-fast behavior on BLOCK
- Input propagation through MODIFY
- Warning collection
- Timeout handling
"""

import asyncio
import pytest
from typing import ClassVar

from app.models.guardrail import (
    GuardrailAction,
    GuardrailResult,
    RequestContext,
    PipelineResult,
)
from app.guardrails.base import Guardrail, SyncGuardrail
from app.guardrails.pipeline import GuardrailPipeline, PipelineConfig


# --- Test Fixtures ---

def make_context(user_id: str = "test_user") -> RequestContext:
    """Create a test request context."""
    return RequestContext(
        request_id="test-123",
        user_id=user_id,
        tenant_id="test_tenant"
    )


# --- Mock Guardrails ---

class AlwaysPassGuard(SyncGuardrail):
    """A guardrail that always passes."""
    name: ClassVar[str] = "always_pass"
    description: ClassVar[str] = "Always passes"
    
    def check_sync(self, input_text: str, context: RequestContext) -> GuardrailResult:
        return GuardrailResult.passed_result(guardrail_name=self.name)


class AlwaysBlockGuard(SyncGuardrail):
    """A guardrail that always blocks."""
    name: ClassVar[str] = "always_block"
    description: ClassVar[str] = "Always blocks"
    
    def __init__(self, reason: str = "Blocked by test guard"):
        self.reason = reason
    
    def check_sync(self, input_text: str, context: RequestContext) -> GuardrailResult:
        return GuardrailResult.blocked_result(
            guardrail_name=self.name,
            reason=self.reason
        )


class ModifyingGuard(SyncGuardrail):
    """A guardrail that modifies input."""
    name: ClassVar[str] = "modifier"
    description: ClassVar[str] = "Modifies input"
    can_modify: ClassVar[bool] = True
    
    def __init__(self, prefix: str = "[MODIFIED] "):
        self.prefix = prefix
    
    def check_sync(self, input_text: str, context: RequestContext) -> GuardrailResult:
        return GuardrailResult.modified_result(
            guardrail_name=self.name,
            modified_input=self.prefix + input_text,
            reason="Added prefix"
        )


class WarningGuard(SyncGuardrail):
    """A guardrail that emits warnings."""
    name: ClassVar[str] = "warner"
    description: ClassVar[str] = "Emits warnings"
    
    def check_sync(self, input_text: str, context: RequestContext) -> GuardrailResult:
        return GuardrailResult.warning_result(
            guardrail_name=self.name,
            reason="Suspicious but allowed",
            confidence=0.6
        )


class SlowGuard(Guardrail):
    """A guardrail that takes time."""
    name: ClassVar[str] = "slow_guard"
    description: ClassVar[str] = "Slow for timeout testing"
    
    def __init__(self, delay_seconds: float = 2.0):
        self.delay_seconds = delay_seconds
    
    async def check(self, input_text: str, context: RequestContext) -> GuardrailResult:
        await asyncio.sleep(self.delay_seconds)
        return GuardrailResult.passed_result(guardrail_name=self.name)


class TrackingGuard(SyncGuardrail):
    """A guardrail that tracks what input it received."""
    name: ClassVar[str] = "tracker"
    description: ClassVar[str] = "Tracks received input"
    
    def __init__(self):
        self.received_inputs: list[str] = []
    
    def check_sync(self, input_text: str, context: RequestContext) -> GuardrailResult:
        self.received_inputs.append(input_text)
        return GuardrailResult.passed_result(guardrail_name=self.name)


class ErrorGuard(Guardrail):
    """A guardrail that raises an exception."""
    name: ClassVar[str] = "error_guard"
    description: ClassVar[str] = "Raises exception"
    
    async def check(self, input_text: str, context: RequestContext) -> GuardrailResult:
        raise ValueError("Intentional test error")


# --- Pipeline Tests ---

class TestPipelineBasics:
    """Basic pipeline functionality tests."""
    
    async def test_empty_pipeline_passes(self):
        """Empty pipeline should pass all inputs."""
        pipeline = GuardrailPipeline(guardrails=[])
        result = await pipeline.process("test input", make_context())
        
        assert result.passed is True
        assert result.final_input == "test input"
        assert result.blocked_by is None
    
    async def test_single_pass_guardrail(self):
        """Single passing guardrail."""
        pipeline = GuardrailPipeline(guardrails=[AlwaysPassGuard()])
        result = await pipeline.process("test input", make_context())
        
        assert result.passed is True
        assert len(result.guardrail_results) == 1
        assert result.guardrail_results[0].action == GuardrailAction.PASS
    
    async def test_single_block_guardrail(self):
        """Single blocking guardrail."""
        pipeline = GuardrailPipeline(guardrails=[AlwaysBlockGuard()])
        result = await pipeline.process("test input", make_context())
        
        assert result.passed is False
        assert result.blocked_by == "always_block"
        assert result.block_reason is not None


class TestFailFast:
    """Tests for fail-fast behavior."""
    
    async def test_stops_on_first_block(self):
        """Pipeline should stop at first blocking guardrail."""
        tracker_after_block = TrackingGuard()
        
        pipeline = GuardrailPipeline(guardrails=[
            AlwaysPassGuard(),
            AlwaysBlockGuard(reason="First block"),
            tracker_after_block,  # Should never run
        ])
        
        result = await pipeline.process("test", make_context())
        
        assert result.passed is False
        assert result.blocked_by == "always_block"
        assert len(tracker_after_block.received_inputs) == 0
        assert len(result.guardrail_results) == 2  # Only first two ran
    
    async def test_runs_all_if_no_block(self):
        """Pipeline should run all guardrails if none block."""
        pipeline = GuardrailPipeline(guardrails=[
            AlwaysPassGuard(),
            AlwaysPassGuard(),
            AlwaysPassGuard(),
        ])
        
        result = await pipeline.process("test", make_context())
        
        assert result.passed is True
        assert len(result.guardrail_results) == 3


class TestInputPropagation:
    """Tests for modified input propagation."""
    
    async def test_modified_input_propagates(self):
        """Modified input should be passed to subsequent guardrails."""
        tracker = TrackingGuard()
        
        pipeline = GuardrailPipeline(guardrails=[
            ModifyingGuard(prefix="[A] "),
            ModifyingGuard(prefix="[B] "),
            tracker,
        ])
        
        result = await pipeline.process("original", make_context())
        
        assert result.passed is True
        assert result.original_input == "original"
        assert result.final_input == "[B] [A] original"
        assert tracker.received_inputs == ["[B] [A] original"]
    
    async def test_final_input_is_last_modified(self):
        """Final input should reflect all modifications."""
        pipeline = GuardrailPipeline(guardrails=[
            ModifyingGuard(prefix="[1]"),
            AlwaysPassGuard(),  # Doesn't modify
            ModifyingGuard(prefix="[2]"),
        ])
        
        result = await pipeline.process("x", make_context())
        
        assert result.final_input == "[2][1]x"


class TestWarnings:
    """Tests for warning collection."""
    
    async def test_warnings_collected(self):
        """Warnings should be collected in result."""
        pipeline = GuardrailPipeline(guardrails=[
            WarningGuard(),
            AlwaysPassGuard(),
            WarningGuard(),
        ])
        
        result = await pipeline.process("test", make_context())
        
        assert result.passed is True
        assert len(result.warnings) == 2
        assert all(w.action == GuardrailAction.WARN for w in result.warnings)
    
    async def test_warnings_dont_block(self):
        """Warnings should not stop the pipeline."""
        pipeline = GuardrailPipeline(guardrails=[
            WarningGuard(),
            AlwaysPassGuard(),
        ])
        
        result = await pipeline.process("test", make_context())
        
        assert result.passed is True
        assert len(result.guardrail_results) == 2


class TestTimeouts:
    """Tests for timeout handling."""
    
    async def test_guardrail_timeout_blocks(self):
        """Timed-out guardrail should block by default."""
        config = PipelineConfig(
            per_guardrail_timeout_ms=100,  # 100ms timeout
            fail_on_timeout=True
        )
        
        pipeline = GuardrailPipeline(
            guardrails=[SlowGuard(delay_seconds=1.0)],  # Takes 1s
            config=config
        )
        
        result = await pipeline.process("test", make_context())
        
        assert result.passed is False
        assert result.blocked_by == "slow_guard"
        assert "timed out" in result.block_reason.lower()
    
    async def test_guardrail_timeout_warns_if_configured(self):
        """Timed-out guardrail can warn instead of block."""
        config = PipelineConfig(
            per_guardrail_timeout_ms=100,
            fail_on_timeout=False  # Warn instead of block
        )
        
        pipeline = GuardrailPipeline(
            guardrails=[SlowGuard(delay_seconds=1.0)],
            config=config
        )
        
        result = await pipeline.process("test", make_context())
        
        assert result.passed is True
        assert len(result.warnings) == 1


class TestErrorHandling:
    """Tests for error handling."""
    
    async def test_exception_blocks_by_default(self):
        """Guardrail exception should block by default."""
        pipeline = GuardrailPipeline(guardrails=[ErrorGuard()])
        
        result = await pipeline.process("test", make_context())
        
        assert result.passed is False
        assert result.blocked_by == "error_guard"
        assert "error" in result.block_reason.lower()
    
    async def test_exception_warns_if_configured(self):
        """Guardrail exception can warn instead of block."""
        config = PipelineConfig(fail_on_error=False)
        pipeline = GuardrailPipeline(guardrails=[ErrorGuard()], config=config)
        
        result = await pipeline.process("test", make_context())
        
        assert result.passed is True
        assert len(result.warnings) == 1


class TestLatencyTracking:
    """Tests for latency measurement."""
    
    async def test_total_latency_tracked(self):
        """Total latency should be tracked."""
        pipeline = GuardrailPipeline(guardrails=[
            AlwaysPassGuard(),
            AlwaysPassGuard(),
        ])
        
        result = await pipeline.process("test", make_context())
        
        assert result.total_latency_ms > 0
    
    async def test_per_guardrail_latency_tracked(self):
        """Each guardrail's latency should be tracked."""
        pipeline = GuardrailPipeline(guardrails=[AlwaysPassGuard()])
        result = await pipeline.process("test", make_context())
        
        assert len(result.guardrail_results) == 1
        assert result.guardrail_results[0].latency_ms >= 0
