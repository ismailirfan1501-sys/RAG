"""
Observability utilities for guardrails API.

Provides structured logging and Prometheus-style metrics collection.
"""

import json
import time
from collections import defaultdict
from datetime import datetime
from typing import Dict, Any

# Global metrics store (in-memory for simplicity)
# In production, use Prometheus, StatsD, or similar
_metrics: Dict[str, Any] = {
    "requests_total": 0,
    "requests_blocked": 0,
    "requests_passed": 0,
    "requests_modified": 0,
    "guard_latencies": defaultdict(list),
    "guard_blocks": defaultdict(int),
    "guard_warnings": defaultdict(int),
    "pii_detections": defaultdict(int),
    "injection_detections": 0,
    "topic_violations": 0,
    "policy_blocks": 0,
    "error_count": 0,
}


class StructuredLogger:
    """Structured JSON logger for guardrails events."""
    
    @staticmethod
    def log_request(
        request_id: str,
        user_id: str,
        tenant_id: str,
        message_length: int,
        result: str,  # "passed", "blocked", "modified"
        latency_ms: float,
        guard_results: list = None,
        block_reason: str = None,
    ):
        """Log a guardrail request."""
        log_entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "event_type": "guardrail_request",
            "request_id": request_id,
            "user_id": user_id,
            "tenant_id": tenant_id,
            "message_length": message_length,
            "result": result,
            "latency_ms": round(latency_ms, 2),
            "guard_results": guard_results or [],
            "block_reason": block_reason,
        }
        print(json.dumps(log_entry))  # In production: use proper logger
    
    @staticmethod
    def log_guard_execution(
        request_id: str,
        guard_name: str,
        action: str,
        latency_ms: float,
        confidence: float = None,
        reason: str = None,
    ):
        """Log individual guard execution."""
        log_entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "event_type": "guard_execution",
            "request_id": request_id,
            "guard_name": guard_name,
            "action": action,
            "latency_ms": round(latency_ms, 2),
            "confidence": confidence,
            "reason": reason,
        }
        print(json.dumps(log_entry))
    
    @staticmethod
    def log_policy_decision(
        request_id: str,
        policy_name: str,
        action: str,
        reason: str,
        signals: dict,
    ):
        """Log policy engine decisions."""
        log_entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "event_type": "policy_decision",
            "request_id": request_id,
            "policy_name": policy_name,
            "action": action,
            "reason": reason,
            "signals": signals,
        }
        print(json.dumps(log_entry))
    
    @staticmethod
    def log_error(
        request_id: str,
        error_type: str,
        error_message: str,
        stack_trace: str = None,
    ):
        """Log errors and exceptions."""
        log_entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "event_type": "error",
            "request_id": request_id,
            "error_type": error_type,
            "error_message": error_message,
            "stack_trace": stack_trace,
        }
        print(json.dumps(log_entry))


class MetricsCollector:
    """Prometheus-style metrics collector."""
    
    @staticmethod
    def increment_requests(result: str):
        """Increment request counters."""
        _metrics["requests_total"] += 1
        if result == "blocked":
            _metrics["requests_blocked"] += 1
        elif result == "passed":
            _metrics["requests_passed"] += 1
        elif result == "modified":
            _metrics["requests_modified"] += 1
    
    @staticmethod
    def record_guard_latency(guard_name: str, latency_ms: float):
        """Record guard execution latency."""
        _metrics["guard_latencies"][guard_name].append(latency_ms)
        # Keep only last 1000 measurements for memory management
        if len(_metrics["guard_latencies"][guard_name]) > 1000:
            _metrics["guard_latencies"][guard_name] = _metrics["guard_latencies"][guard_name][-1000:]
    
    @staticmethod
    def increment_guard_blocks(guard_name: str):
        """Increment guard block counter."""
        _metrics["guard_blocks"][guard_name] += 1
    
    @staticmethod
    def increment_guard_warnings(guard_name: str):
        """Increment guard warning counter."""
        _metrics["guard_warnings"][guard_name] += 1
    
    @staticmethod
    def increment_pii_detection(pii_type: str):
        """Increment PII detection counter."""
        _metrics["pii_detections"][pii_type] += 1
    
    @staticmethod
    def increment_injection_detection():
        """Increment injection detection counter."""
        _metrics["injection_detections"] += 1
    
    @staticmethod
    def increment_topic_violation():
        """Increment topic violation counter."""
        _metrics["topic_violations"] += 1
    
    @staticmethod
    def increment_policy_blocks():
        """Increment policy block counter."""
        _metrics["policy_blocks"] += 1
    
    @staticmethod
    def increment_errors():
        """Increment error counter."""
        _metrics["error_count"] += 1
    
    @staticmethod
    def get_all_metrics() -> dict:
        """Get all current metrics."""
        # Calculate averages for latencies
        latency_averages = {}
        for guard, latencies in _metrics["guard_latencies"].items():
            if latencies:
                latency_averages[f"{guard}_avg_latency_ms"] = round(sum(latencies) / len(latencies), 2)
                latency_averages[f"{guard}_p95_latency_ms"] = round(sorted(latencies)[int(len(latencies) * 0.95)], 2)
        
        return {
            # Request metrics
            "guardrails_requests_total": _metrics["requests_total"],
            "guardrails_requests_blocked_total": _metrics["requests_blocked"],
            "guardrails_requests_passed_total": _metrics["requests_passed"],
            "guardrails_requests_modified_total": _metrics["requests_modified"],
            
            # Guard metrics
            "guardrails_guard_blocks_total": dict(_metrics["guard_blocks"]),
            "guardrails_guard_warnings_total": dict(_metrics["guard_warnings"]),
            
            # Detection metrics
            "guardrails_pii_detections_total": dict(_metrics["pii_detections"]),
            "guardrails_injection_detections_total": _metrics["injection_detections"],
            "guardrails_topic_violations_total": _metrics["topic_violations"],
            "guardrails_policy_blocks_total": _metrics["policy_blocks"],
            
            # Performance metrics
            **latency_averages,
            
            # Error metrics
            "guardrails_errors_total": _metrics["error_count"],
        }
    
    @staticmethod
    def reset_metrics():
        """Reset all metrics (useful for testing)."""
        global _metrics
        _metrics = {
            "requests_total": 0,
            "requests_blocked": 0,
            "requests_passed": 0,
            "requests_modified": 0,
            "guard_latencies": defaultdict(list),
            "guard_blocks": defaultdict(int),
            "guard_warnings": defaultdict(int),
            "pii_detections": defaultdict(int),
            "injection_detections": 0,
            "topic_violations": 0,
            "policy_blocks": 0,
            "error_count": 0,
        }


def get_prometheus_metrics() -> str:
    """
    Format metrics in Prometheus exposition format.
    
    Returns metrics as plain text that can be scraped by Prometheus.
    """
    metrics = MetricsCollector.get_all_metrics()
    lines = []
    
    # Request metrics
    lines.append("# HELP guardrails_requests_total Total number of requests processed")
    lines.append("# TYPE guardrails_requests_total counter")
    lines.append(f"guardrails_requests_total {metrics['guardrails_requests_total']}")
    
    lines.append("# HELP guardrails_requests_blocked_total Total number of blocked requests")
    lines.append("# TYPE guardrails_requests_blocked_total counter")
    lines.append(f"guardrails_requests_blocked_total {metrics['guardrails_requests_blocked_total']}")
    
    lines.append("# HELP guardrails_requests_passed_total Total number of passed requests")
    lines.append("# TYPE guardrails_requests_passed_total counter")
    lines.append(f"guardrails_requests_passed_total {metrics['guardrails_requests_passed_total']}")
    
    # Guard block metrics
    lines.append("# HELP guardrails_guard_blocks_total Total blocks by guard")
    lines.append("# TYPE guardrails_guard_blocks_total counter")
    for guard, count in metrics['guardrails_guard_blocks_total'].items():
        lines.append(f'guardrails_guard_blocks_total{{guard="{guard}"}} {count}')
    
    # Detection metrics
    lines.append("# HELP guardrails_injection_detections_total Total injection attempts detected")
    lines.append("# TYPE guardrails_injection_detections_total counter")
    lines.append(f"guardrails_injection_detections_total {metrics['guardrails_injection_detections_total']}")
    
    # PII detections
    lines.append("# HELP guardrails_pii_detections_total Total PII detections by type")
    lines.append("# TYPE guardrails_pii_detections_total counter")
    for pii_type, count in metrics['guardrails_pii_detections_total'].items():
        lines.append(f'guardrails_pii_detections_total{{pii_type="{pii_type}"}} {count}')
    
    # Error metrics
    lines.append("# HELP guardrails_errors_total Total errors encountered")
    lines.append("# TYPE guardrails_errors_total counter")
    lines.append(f"guardrails_errors_total {metrics['guardrails_errors_total']}")
    
    return "\n".join(lines) + "\n"