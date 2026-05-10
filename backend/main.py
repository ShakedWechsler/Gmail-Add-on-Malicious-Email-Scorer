from fastapi import FastAPI
from pydantic import BaseModel
from typing import List
import re

app = FastAPI(title="Email Security Engine", version="2.0.0")

class EmailAnalysisRequest(BaseModel):
    subject: str
    sender: str
    content: str
    has_attachments: bool
    executable_found: bool
    is_reply: bool
    spf_status: str  # "pass", "fail", or "neutral"

class AnalysisResponse(BaseModel):
    score: int
    verdict: str
    threats: List[str]

def calculate_risk_score(data: EmailAnalysisRequest):
    """
    Core scoring engine that evaluates various security markers.
    """
    score = 0
    threats = []
    
    # 1. Trusted Domains Whitelist
    # Check if sender belongs to a high-reputation domain and passed authentication
    trusted_domains = ["google.com", "openu.ac.il", "microsoft.com"]
    sender_domain = data.sender.split('@')[-1].lower()
    
    if sender_domain in trusted_domains and data.spf_status == "pass":
        return 0, ["Sender is from a verified trusted domain."]

    # 2. Thread Analysis (Reply vs New Email)
    # New emails from unknown senders are slightly riskier than ongoing conversations
    if data.is_reply:
        score -= 15
        threats.append("Part of an existing conversation thread ")
    else:
        score += 10
        threats.append("New email")

    # 3. Executable File Detection
    if data.executable_found:
        score += 70
        threats.append("CRITICAL: Executable file detected. We recommend that you do not download or open this file.")

    # 4. Link Detection
    # Search for URLs in the email body
    links = re.findall(r'https?://[^\s]+', data.content)
    if links:
        score += 30
        threats.append("Warning: External link included. Avoid clicking if you don't know the sender.")

    # 5. Authentication Status (SPF/DKIM)
    if data.spf_status != "pass":
        score += 40
        threats.append("Authentication Check: Sender identity could not be verified ")

    # 6. Keyword Heuristics
    keywords = {"password": 20, "urgent": 15, "bank": 10, "login": 15, "user name": 20}
    content_lower = data.content.lower()
    for word, weight in keywords.items():
        if word in content_lower:
            score += weight
            threats.append(f"Suspicious keyword: '{word}' ")

    # Normalize score
    final_score = max(0, min(score, 100))
    return final_score, threats

@app.post("/analyze", response_model=AnalysisResponse)
def analyze_email(data: EmailAnalysisRequest):
    """
    API Endpoint to receive email metadata and return security verdict.
    """
    score, threats = calculate_risk_score(data)
    
    if score >= 70:
        verdict = "DANGEROUS"
    elif score >= 40:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"
        
    return {
        "score": score,
        "verdict": verdict,
        "threats": threats
    }