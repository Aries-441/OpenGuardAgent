# OpenGuardAgent Architectural Blueprint (AI Core + Heavy Backend)

## 1. Architectural Vision
OpenGuardAgent is a project-level automated auditing engine designed specifically for **Java Access Control Vulnerabilities (IDOR / BAC / Auth Bypass)**.
Architecturally, it adopts a fused form of **"AI Agent Core (4-Agent Collaboration) + Heavy Backend Infra"**. This ensures ease of use as a personal professional tool while possessing the high concurrency, persistence, and isolated verification capabilities required by enterprise-grade products, demonstrating profound technical engineering depth.

## 2. System Landscape (Control Plane & Infra Plane)

The entire system consists of a Frontend/API Gateway, a Task Queue Scheduling Layer, and an AI Agent Core Layer based on LangGraph.

```mermaid
graph TD
    User[Security Researcher] -->|REST API / CLI| API[FastAPI Gateway]
    
    subgraph "Infrastructure Plane"
        API -->|1. Submit Scan Task| RedisQueue[(Redis Task Queue)]
        API -->|2. Query State| DB[(PostgreSQL)]
        
        RedisQueue -->|3. Pop Task| CeleryWorker1[Celery Worker - Orchestrator]
        RedisQueue -->|5. Pop Analysis Task| CeleryWorker2[Celery Worker - Analysis Node]
        RedisQueue -->|5. Pop Analysis Task| CeleryWorker3[Celery Worker - Analysis Node]
        
        CeleryWorker1 -->|Store Plan/Trace| DB
        CeleryWorker2 -->|Store Findings| DB
        CeleryWorker3 -->|Store Findings| DB
        
        DockerSandbox[Docker Sandbox]
    end

    subgraph "Control Plane (AI Agent Core - based on LangGraph)"
        CeleryWorker1 -.->|Runs| Recon[Recon Agent]
        Recon -->|ProjectProfileHandoff| Orchestrator[Orchestrator Agent]
        
        Orchestrator -->|4. Dispatch tasks via Queue| RedisQueue
        
        CeleryWorker2 -.->|Runs| Analysis1[Analysis Subgraph]
        CeleryWorker3 -.->|Runs| Analysis2[Analysis Subgraph]
        
        Analysis1 -->|AnalysisResultHandoff| Verification[Verification Lite Agent]
        Analysis2 -->|AnalysisResultHandoff| Verification
        
        Verification -.->|Optional Execution| DockerSandbox
    end
```

## 3. Control Plane: Collaboration Model of the Four Agents (Parent-Child State Graph)

The AI layer is not a simple flat structure, but adopts a pattern of **Project Graph (Parent Graph)** nesting **Analysis Subgraph (Child Graph)**.

### 3.1 Core Roles and Responsibilities
1. **Recon Agent (The Scout)**:
   - **Responsibility**: Reads project code, parses AST and configuration files (e.g., `pom.xml`, `SecurityConfig.java`). Identifies the tech stack, authentication frameworks, and outputs a list of high-risk entry point candidates (Controllers/Routes) along with a summary of global security policies.
   - **Output Protocol**: `ProjectProfileHandoff`.

2. **Orchestrator Agent (The Dispatcher)**:
   - **Responsibility**: Receives the Recon output and generates an audit plan. It breaks down the project-level scan into multiple independent tasks targeting specific entry points (`entry_symbol`), and pushes them to the worker queue via Redis/Celery to achieve **distributed parallel scanning**. It is responsible for collecting and deduplicating results after tasks are completed.
   - **Output Protocol**: Multiple `AnalysisTaskHandoff`s.

3. **Analysis Agent (The Expert - Core Heavy Weapon)**:
   - **Responsibility**: This is an independent LangGraph subgraph that executes deep ReAct retrieval and logical inference targeting a **single entry point**. It contains complex nodes such as `evidence_bootstrap`, `context_retrieval`, `semantic_prepare`, `agent_decide`, and `tool_execute`.
   - **Output Protocol**: `AnalysisResultHandoff` (contains vulnerability verdict, risk level, and exploitation basis).

4. **Verification Lite Agent (The Verifier)**:
   - **Responsibility**: Performs "anti-hallucination" and "consistency" checks on the vulnerability candidates output by the Analysis Agent (ensuring that referenced files and line numbers actually exist, and the logical chain is closed). If configured, it can put the generated PoC Draft into a Docker Sandbox for dynamic execution verification.

### 3.2 Collaboration Flowchart (Agent State Transitions)

```mermaid
flowchart TD
    START --> RECON[Recon Agent]
    RECON -->|ProjectProfileHandoff| PLAN[Orchestrator Plan]
    PLAN --> DISPATCH{Dispatch by entry_symbol via Redis/Celery}
    
    DISPATCH -->|Task-1| ANALYSIS1[Analysis Subgraph Worker]
    DISPATCH -->|Task-2| ANALYSIS2[Analysis Subgraph Worker]
    DISPATCH -->|Task-N| ANALYSISN[Analysis Subgraph Worker]
    
    ANALYSIS1 -->|AnalysisResultHandoff| MERGE[Orchestrator Merge Findings]
    ANALYSIS2 -->|AnalysisResultHandoff| MERGE
    ANALYSISN -->|AnalysisResultHandoff| MERGE
    
    MERGE --> VERIFY[Verification Lite Agent]
    VERIFY --> REPORT[Build Final Report]
    REPORT --> END
```

## 4. Infrastructure Plane: Support Mechanism of Enterprise-Grade Backend

To support the LLM Agent's reasoning in long contexts, which may take minutes or even hours, the infrastructure layer provides critical guarantees:

### 4.1 Asynchronous Scheduling and High Concurrency (Redis + Celery)
* **Pain Point**: Deep analysis of a single entry point may require calling the LLM 5-10 times. If a project has 100 Controller endpoints, serial scanning will take an extremely long time.
* **Solution**: The `Orchestrator Agent` packages the scan of each endpoint into an independent task and puts it into Redis. Multiple Celery Workers in the backend can scale horizontally and consume these tasks concurrently, exponentially reducing the project-level scan time.

### 4.2 Replayable Event Sourcing (PostgreSQL)
* **Design**: Abandon simple JSON file recording and introduce PostgreSQL.
* **Data Model (ERD)**:
  - `Project`: Stores project metadata and index configurations.
  - `ScanTask`: Records the lifecycle of a single scan.
  - `AgentTrace`: **(Core)** Adopts the Event Sourcing pattern to save every state transition (Thought, Tool Call, Observation) of LangGraph into the database, supporting real-time playback in the UI layer and historical auditing.
  - `ScanFinding`: Stores structured vulnerability results.

### 4.3 Security Isolation (Docker Sandbox)
* **Design**: When the `Verification Agent` attempts to verify a BAC vulnerability, it may generate an automated test script (like Python requests code). To prevent code escape or accidental damage to the host machine, the verification execution is strictly limited within an ephemeral Docker container with no external network access.

## 5. Inter-Agent Handoff Contracts Example

Drawing inspiration from DeepAudit's `TaskHandoff` design, we have abandoned the primitive approach of merely passing a single function name. When the Orchestrator dispatches a task to an Analysis Worker, it injects extremely rich context and audit suggestions.

**Orchestrator -> Analysis (AnalysisTaskHandoff)**
```json
{
  "scan_id": "uuid-1234",
  "task_id": "task-5678",
  "selected_entry_symbol": "org.example.UserController#deleteUser",
  "tech_stack": ["Java", "Spring Boot"],
  "auth_frameworks": ["Spring Security"],
  "global_security_policies": [
    "JWT Filter mapped to /*",
    "Admin paths require ROLE_ADMIN"
  ],
  "attention_points": [
    "This is a destructive operation (delete). Check for missing @PreAuthorize.",
    "Verify if the ID parameter is checked against the current logged-in user."
  ],
  "budget_hint": {
    "max_rounds": 10,
    "max_tool_calls": 20
  }
}
```
Through this structured Handoff, the Analysis Agent possesses the "global context" and the "attention point suggestions" from the upstream agent upon startup, drastically reducing the false positive rate and ineffective exploration.