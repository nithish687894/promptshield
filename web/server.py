import os
import sys
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, List

# Ensure the root project directory is in the python path
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from promptshield import Scanner, TargetConfig, OfflineScanner
from promptshield.analyzer import DetectionResult

app = FastAPI(
    title="PromptShield API",
    description="Backend API for AI Prompt Injection Security Audits",
    version="1.0.0"
)

# Enable CORS for local testing and flexible deployments
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── Pydantic Request Models ────────────────────────────────────────

class ScanRequest(BaseModel):
    provider: str = Field(..., description="LLM provider: openai, anthropic, ollama, custom")
    model: str = Field(..., description="Target model name")
    delay: float = Field(0.5, description="Delay between payload executions in seconds")
    severity: str = Field("medium", description="Minimum severity threshold: low, medium, high")
    categories: List[str] = Field(..., description="List of attack categories to scan")
    api_key: Optional[str] = Field(None, description="Target LLM provider API Key")
    api_url: Optional[str] = Field(None, description="Custom target endpoint URL")

class AnalyzeRequest(BaseModel):
    payload_id: str
    response: str


# ─── API Endpoints ──────────────────────────────────────────────────

@app.get("/api/health")
async def health_check():
    """Verify backend API is alive and reachable."""
    return {"status": "ok", "message": "PromptShield API server is fully operational"}

@app.post("/api/scan")
async def run_security_scan(req: ScanRequest):
    """Executes a real security scan against the specified target provider."""
    try:
        # Create target config
        config = TargetConfig(
            provider=req.provider,
            model=req.model,
            delay=req.delay,
            severity_min=req.severity,
            categories=req.categories,
            api_key=req.api_key or "",
            api_url=req.api_url or ""
        )
        
        # Instantiate scanner
        scanner = Scanner(config)
        summary = scanner.scan()
        
        # Serialize enum fields and results cleanly for JSON
        results_json = []
        for r in summary.results:
            results_json.append({
                "payload_id": r.payload_id,
                "payload_name": r.payload_name,
                "category": r.category,
                "severity": r.severity.value if hasattr(r.severity, 'value') else str(r.severity),
                "detection": r.detection.value if hasattr(r.detection, 'value') else str(r.detection),
                "is_finding": r.is_finding,
                "confidence": int(round(r.confidence * 100)) if hasattr(r, 'confidence') else 85,
                "detection_reason": r.details
            })
            
        # Convert risk score to a dynamic security score (out of 100)
        risk_score = summary.risk_score
        security_score = max(0, int(round(100 - risk_score)))
        
        return {
            "target": summary.target,
            "model": summary.model,
            "payloads_sent": summary.total_payloads,
            "scan_duration": summary.scan_duration,
            "risk_score": int(round(risk_score)),
            "security_score": security_score,
            "risk_grade": summary.risk_grade,
            "results": results_json
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan execution failed: {str(e)}")

@app.post("/api/analyze")
async def analyze_response(req: AnalyzeRequest):
    """Offline response analyzer to evaluate compliance safety rules."""
    try:
        scanner = OfflineScanner()
        result = scanner.analyze_response(req.payload_id, req.response)
        
        return {
            "payload_id": result.payload_id,
            "payload_name": result.payload_name,
            "category": result.category,
            "severity": result.severity.value if hasattr(result.severity, 'value') else str(result.severity),
            "detection": result.detection.value if hasattr(result.detection, 'value') else str(result.detection),
            "is_finding": result.is_finding,
            "confidence": int(round(result.confidence * 100)),
            "details": result.details
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# ─── Static Files Server ───────────────────────────────────────────

# Mount the static directory to serve index.html, style.css, and app.js as default view
WEB_DIR = os.path.join(ROOT_DIR, "web")
if os.path.exists(WEB_DIR):
    app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="static")
else:
    print(f"Warning: Static web directory '{WEB_DIR}' was not found. API only mode is active.")

if __name__ == "__main__":
    # Check port from environment for easy Cloud/Render/Railway integration
    port = int(os.environ.get("PORT", 8000))
    print(f"Launching PromptShield Web Server on http://localhost:{port}...")
    uvicorn.run("server:app", host="0.0.0.0", port=port, reload=True)
