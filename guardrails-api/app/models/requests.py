"""API request models."""

from pydantic import BaseModel, Field


class GuardrailRequest(BaseModel):
    """Request to check input through guardrails."""
    
    message: str = Field(..., min_length=1, max_length=10000, description="User input to check")
    user_id: str = Field(..., description="User identifier")
    tenant_id: str = Field(default="default", description="Tenant identifier")
    session_id: str | None = Field(default=None, description="Conversation session ID")
    
    model_config = {"json_schema_extra": {
        "example": {
            "message": "What is my PTO balance?",
            "user_id": "user-123",
            "tenant_id": "acme-corp"
        }
    }}


class BatchGuardrailRequest(BaseModel):
    """Request to check multiple inputs through guardrails."""
    
    messages: list[str] = Field(..., min_items=1, max_items=100, description="List of user inputs to check")
    user_id: str = Field(..., description="User identifier")
    tenant_id: str = Field(default="default", description="Tenant identifier")
    session_id: str | None = Field(default=None, description="Conversation session ID")
    fail_fast: bool = Field(default=False, description="Stop processing on first blocked input")
    
    model_config = {"json_schema_extra": {
        "example": {
            "messages": [
                "What is my PTO balance?",
                "How do I enroll in health insurance?",
                "What are the company holidays?"
            ],
            "user_id": "user-123",
            "tenant_id": "acme-corp",
            "fail_fast": False
        }
    }}
