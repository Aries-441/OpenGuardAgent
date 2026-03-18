# OpenGuardAgent 架构设计蓝图 (AI Core + Heavy Backend)

## 1. 架构愿景
OpenGuardAgent 是一个面向 **Java 访问控制漏洞（IDOR / BAC / Auth Bypass）** 的项目级自动化审计引擎。
在架构设计上，它采用了 **"AI Agent Core (四层 Agent 协作) + Heavy Backend Infra (重型后端基础设施)"** 的融合形态。这既保证了作为个人专业工具的易用性，又具备了企业级产品所需的高并发、持久化与隔离验证能力，展现了极深的技术工程化水平。

## 2. 系统全景架构图 (Control Plane & Infra Plane)

整个系统由前端/API网关、任务队列调度层、以及基于 LangGraph 的 AI Agent 核心层组成。

```mermaid
graph TD
    User[Security Researcher] -->|REST API / CLI| API[FastAPI Gateway]
    
    subgraph "Infrastructure Plane (后端基础设施)"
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

    subgraph "Control Plane (AI Agent 核心层 - 基于 LangGraph)"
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

## 3. Control Plane: 四大 Agent 的协作模型 (母子状态图)

AI 层并非简单的扁平结构，而是采用了 **Project Graph (母图)** 嵌套 **Analysis Subgraph (子图)** 的模式。

### 3.1 核心角色职责
1. **Recon Agent (侦察兵)**:
   - **职责**: 读取项目代码，解析 AST 和配置文件 (如 `pom.xml`, `SecurityConfig.java`)。识别技术栈、鉴权框架，并输出高风险入口点列表 (Controllers/Routes) 以及全局安全策略摘要。
   - **输出协议**: `ProjectProfileHandoff`。

2. **Orchestrator Agent (调度器)**:
   - **职责**: 接收 Recon 产物，生成审计计划。它将项目级的扫描拆解为多个针对特定入口 (`entry_symbol`) 的独立任务，通过 Redis/Celery 推送到工作队列，实现**分布式并行扫描**。任务完成后负责回收和去重。
   - **输出协议**: 多个 `AnalysisTaskHandoff`。

3. **Analysis Agent (分析专家 - 核心重型武器)**:
   - **职责**: 这是一个独立的 LangGraph 子图，针对**单一入口**执行深度的 ReAct 检索与逻辑推断。包含 `evidence_bootstrap`, `context_retrieval`, `semantic_prepare`, `agent_decide`, `tool_execute` 等复杂节点。
   - **输出协议**: `AnalysisResultHandoff` (包含漏洞判定、风险等级、利用依据)。

4. **Verification Lite Agent (验证官)**:
   - **职责**: 对 Analysis Agent 输出的漏洞候选进行“反幻觉”与“一致性”校验（确保引用的文件和行号真实存在，逻辑链条闭环）。若配置允许，可将生成的 PoC Draft 放入 Docker 沙箱中进行动态执行验证。

### 3.2 协作流图 (Agent 间状态流转)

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

## 4. Infrastructure Plane: 企业级后端的支撑机制

为了支撑 LLM Agent 在长上下文中可能长达数分钟甚至数小时的推理，基础设施层提供了关键保障：

### 4.1 异步调度与高并发 (Redis + Celery)
* **痛点**: 单一入口的深度分析可能需要调用 LLM 5-10 次，如果项目有 100 个 Controller 接口，串行扫描将耗时极长。
* **解决方案**: `Orchestrator Agent` 将每个接口的扫描打包成独立任务放入 Redis。后端的多个 Celery Worker 可以横向扩展，并发消费这些任务，成倍缩短项目级扫描时间。

### 4.2 可回放的事件溯源 (PostgreSQL)
* **设计**: 放弃简单的 JSON 文件记录，引入 PostgreSQL。
* **数据模型 (ERD)**:
  - `Project`: 存储项目元数据与索引配置。
  - `ScanTask`: 记录单次扫描的生命周期。
  - `AgentTrace`: **(核心)** 采用 Event Sourcing（事件溯源）模式，将 LangGraph 每次状态流转（Thought, Tool Call, Observation）落库，支持 UI 层的实时回放和历史审计。
  - `ScanFinding`: 存储结构化漏洞结果。

### 4.3 安全隔离 (Docker Sandbox)
* **设计**: 当 `Verification Agent` 尝试验证某个越权漏洞时，可能会生成自动化测试脚本（如 Python requests 代码）。为了防止代码逃逸或意外破坏宿主机，验证执行严格限制在无外部网络的短暂 Docker 容器内。

## 5. Agent 间交接协议 (Handoff Contracts) 示例

借鉴了 DeepAudit 的 `TaskHandoff` 设计，我们摒弃了过去只传递单个函数名的简陋做法。在 Orchestrator 下发任务给 Analysis Worker 时，会注入极其丰富的上下文和审计建议。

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
通过这种结构化的 Handoff，Analysis Agent 启动时就拥有了“全局上下文”以及上级 Agent 的“关注点建议”，大幅降低了误报率和无效探索。