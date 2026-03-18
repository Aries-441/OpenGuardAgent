import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from pathlib import Path
from datetime import datetime

from openguard.infra.config import settings
from openguard.core.graph import invoke_scan_graph
from openguard.infra.llm_client import build_client
from openguard.infra.indexer import build_index

app = FastAPI(
    title="OpenGuardAgent API",
    description="Agentic Logic Vulnerability Auditor Service",
    version="0.1.0",
)

# --- Request/Response Models ---

class ScanRequest(BaseModel):
    file_path: str = Field(..., description="Absolute path to the file to scan")
    project_root: str = Field(..., description="Absolute path to project root")
    unified_index_path: Optional[str] = Field(None, description="Path to unified index file")
    model: Optional[str] = Field(None, description="Model to use (overrides config)")

class ScanResponse(BaseModel):
    task_id: str
    status: str
    result: Dict[str, Any]
    timestamp: datetime

class IndexRequest(BaseModel):
    project_root: str
    output_path: Optional[str] = None

class IndexResponse(BaseModel):
    unified_index: str
    symbol_count: int
    callsite_count: int

# --- API Endpoints ---

@app.get("/health")
def health_check():
    return {"status": "ok", "version": "0.1.0"}

@app.post("/api/v1/scan", response_model=ScanResponse)
def run_scan(request: ScanRequest):
    """
    Run a synchronous scan on a single file.
    Note: For production, this should be offloaded to a background task queue (e.g. Celery).
    """
    try:
        # Initialize LLM Client
        runtime_base_url = settings.base_url
        client = build_client(
            provider=settings.provider,
            base_url=runtime_base_url,
            api_key=settings.api_key,
            timeout_seconds=settings.timeout_seconds,
            max_retries=settings.llm_max_retries,
            retry_backoff_seconds=settings.llm_retry_backoff_seconds,
        )

        file_path = Path(request.file_path).resolve()
        project_root = Path(request.project_root).resolve()
        
        if not file_path.exists():
            raise HTTPException(status_code=404, detail=f"File not found: {file_path}")
            
        index_path = Path(request.unified_index_path).resolve() if request.unified_index_path else project_root / ".openguard_unified_index.json"

        # Read file content
        content = file_path.read_text(encoding="utf-8")
        sample = [{"file": str(file_path), "symbol": file_path.stem, "snippet": content}]

        # Invoke Graph
        result = invoke_scan_graph(
            entry_symbol=file_path.stem,
            snippets=sample,
            client=client,
            model=request.model or settings.default_model,
            temperature=0.1,
            index_path=index_path,
            project_root=project_root,
            knowledge_base_enabled=True,
            tool_budget=settings.tool_budget,
            max_rounds=settings.max_rounds,
            tool_timeout_ms=settings.tool_timeout_ms,
            entry_evidence_bootstrap_enabled=True,
            semantic_refresh_enabled=True,
            auth_first_retrieval_enabled=True,
            auth_lookup_enabled=True,
            unified_index_path=str(index_path),
        )

        return ScanResponse(
            task_id=f"scan-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            status="completed",
            result=result,
            timestamp=datetime.now()
        )

    except Exception as e:
        # In production, log the full traceback here
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/index", response_model=IndexResponse)
def build_project_index(request: IndexRequest):
    try:
        root = Path(request.project_root).resolve()
        output = Path(request.output_path).resolve() if request.output_path else root / ".openguard_unified_index.json"
        
        payload = build_index(root, output)
        
        return IndexResponse(
            unified_index=str(output),
            symbol_count=payload.get("symbol_count", 0),
            callsite_count=payload.get("callsite_count", 0)
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

def start():
    """Entry point for openguard-server command"""
    uvicorn.run("openguard.server:app", host="0.0.0.0", port=8000, reload=True)

if __name__ == "__main__":
    start()
