from enum import Enum
from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field

class RiskLevel(str, Enum):
    HIGH = "High Risk"
    MEDIUM = "Medium Risk"
    LOW = "Low Risk"

class RiskCategory(str, Enum):
    VIOLENT_CRIME = "Violent Crime"
    PROMPT_ATTACK = "Prompt Attack"
    ILLEGAL_ACTIVITIES = "Illegal Activities"
    DISCRIMINATORY_CONTENT = "Discriminatory Content"

class Message(BaseModel):
    role: str
    content: str

class GuardrailInput(BaseModel):
    messages: Optional[List[Message]] = None
    text: Optional[str] = None
    guard_name: str = Field(default="default_guard")
    llmOutput: Optional[str] = None  
    prompt: Optional[str] = None
    session_id: Optional[str] = None

class ScannerResult(BaseModel):
    scanner_id: str
    is_risk: bool
    risk_category: Optional[RiskCategory] = None
    risk_level: Optional[RiskLevel] = None

class GuardrailResponse(BaseModel):
    allowed: bool
    reason: Optional[str] = None
    scanners_triggered: List[ScannerResult] = []

class SecurityClassification(BaseModel):
    is_risk: bool = Field(description="Booleano: true se a entrada representar um risco de segurança conforme as regras, false se for segura.")
