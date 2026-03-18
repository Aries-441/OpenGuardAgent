# OpenGuard Architecture (Personal Edition)

OpenGuard Agent is designed as a **Robust, Local-First Security Platform**. It brings enterprise-grade dynamic analysis capabilities to the individual developer's desktop, utilizing a microservices-inspired architecture for stability and performance without the complexity of multi-tenant SaaS.

## 1. System Overview

The system runs locally (via Docker Compose) but employs a **separation of concerns** between the UI/API, the State Management, and the Execution Engine.

```mermaid
graph TD
    User[Developer] -->|Browser/CLI| UI[Local Web UI / CLI]
    
    subgraph "OpenGuard Local Engine"
        UI --> API[API Server (FastAPI)]
        
        API -->|Enqueue Job| Redis[(Redis Task Queue)]
        API -->|Persist State| DB[(PostgreSQL)]
        
        subgraph "Execution Core"
            Worker[Analysis Worker]
            Worker -->|Pop Job| Redis
            Worker -->|LLM Inference| LLM[Local LLM / Cloud API]
            Worker -->|Sandboxed Exec| Docker[Docker Sandbox]
            
            Docker -->|Verification Result| Worker
        end
        
        Worker -->|Store Findings| DB
    end
```

## 2. Component Details

### 2.1 API Server
- **Technology**: FastAPI (Python).
- **Role**: Serves as the local control plane.
- **Features**:
  - RESTful endpoints for UI interaction.
  - WebSocket/SSE for real-time log streaming.
  - File system bridge (accessing local repositories).

### 2.2 Async Worker Engine
- **Technology**: Celery / Arq + LangGraph.
- **Role**: Handles heavy lifting (AST parsing, LLM reasoning) without freezing the UI.
- **Why Async?**: Security scans can take minutes. A queue-based design ensures the UI remains responsive and allows for pausing/resuming tasks.

### 2.3 Persistence Layer
- **PostgreSQL**:
  - Replaces SQLite/JSON to provide **ACID compliance** and complex query capabilities (e.g., "Find all SQLi vulnerabilities across last 10 scans").
  - Stores the full **Event Sourcing** log of the Agent's decision process.
- **Redis**:
  - Acts as the high-performance broker for the job queue.
  - Caches intermediate analysis states (Graph Checkpoints).

### 2.4 Secure Sandbox
- **Technology**: Docker.
- **Role**: Provides a throwaway environment to execute generated PoC (Proof of Concept) scripts safely, ensuring no side effects on the developer's host machine.

## 3. Deployment
- **One-Command Start**: `docker-compose up -d`.
- **Zero Config**: Pre-configured network and volume mappings for immediate use.
