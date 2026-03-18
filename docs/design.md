# OpenGuard Technical Design (Personal Edition)

## 1. Introduction

OpenGuard Agent (Personal Edition) provides a robust backend for individual security analysis. It borrows "Heavy Backend" design patterns (Persistence, Queues, Isolation) to ensure reliability and depth of analysis, while stripping away multi-tenancy and complex user management.

## 2. Data Models (ERD)

The focus is on project configuration, scan history, and detailed vulnerability tracking.

```mermaid
erDiagram
    Project ||--|{ ScanTask : "runs"
    ScanTask ||--|{ ScanFinding : "detects"
    ScanTask ||--|{ AgentTrace : "records"
    
    Project {
        uuid id PK
        string name
        string path "Local Path or Git URL"
        string language "Detected Language"
        jsonb scan_config "Default Configuration"
        timestamp created_at
    }
    
    ScanTask {
        uuid id PK
        uuid project_id FK
        string status "QUEUED|RUNNING|COMPLETED|FAILED"
        string trigger_type "CLI|UI|SCHEDULE"
        timestamp started_at
        timestamp finished_at
        float coverage_score
        jsonb metrics "Tokens, Latency, Tool Calls"
    }
    
    ScanFinding {
        uuid id PK
        uuid scan_task_id FK
        string title
        string severity "CRITICAL|HIGH|MEDIUM|LOW"
        string file_path
        int line_number
        text snippet
        text ai_analysis
        text poc_code "Generated Verification Script"
        boolean verified "Sandbox Execution Result"
    }
    
    AgentTrace {
        uuid id PK
        uuid scan_task_id FK
        int step_index
        string node_name "LangGraph Node"
        jsonb thought_process
        jsonb tool_io
    }
```

## 3. API Design (Local-First)

The API is simplified for single-user access (No RBAC, simple Token/None).

### 3.1 Core Endpoints

#### Project Management
- `POST /api/v1/projects`: Register a local folder or git repo.
- `GET /api/v1/projects`: List tracked projects.
- `PUT /api/v1/projects/{id}/config`: Update scan settings (e.g., exclude paths, custom rules).

#### Scan Operations
- `POST /api/v1/scans`: Start a new scan.
  - Payload: `{ "project_id": "...", "mode": "DEEP|FAST", "sandbox": true }`
- `GET /api/v1/scans/{id}/status`: Poll for completion.
- `GET /api/v1/scans/{id}/logs`: Stream real-time agent thoughts (SSE).

#### Analysis Results
- `GET /api/v1/scans/{id}/findings`: Get structured vulnerability list.
- `POST /api/v1/findings/{id}/reverify`: Manually trigger a sandbox re-check for a finding.
- `GET /api/v1/scans/{id}/report`: Download PDF/HTML report.

## 4. Execution Flow (Async Worker)

We use `Redis` + `Celery/Arq` to ensure the UI never freezes, even during long LLM reasoning chains.

1.  **Submission**: User clicks "Scan". API pushes a job to Redis `scan_queue`.
2.  **Pickup**: Worker process pops the job.
3.  **Initialization**:
    *   Load project config from DB.
    *   Initialize LangGraph State.
    *   (Optional) Update local git repo.
4.  **Agent Loop**:
    *   **Reasoning**: Call LLM (Local Ollama or Cloud API).
    *   **Tool Use**: Execute `grep`, `ast_parse`, etc.
    *   **Persistence**: Save every step to `AgentTrace` table (Event Sourcing).
    *   **Verification**: If a vulnerability is suspected, spin up a Docker container to run the PoC.
5.  **Completion**: Update `ScanTask` status and notify UI via WebSocket/SSE.

## 5. Security Considerations

- **Local Execution**: Code never leaves the machine (unless using Cloud LLM).
- **Sandbox Isolation**: Dynamic code execution happens strictly within ephemeral Docker containers with no network access (or allowlisted access).
- **Resource Limits**: Configurable CPU/RAM limits for the analysis worker to prevent system slowdown.
