# OpenGuard 技术设计 (个人专业版)

## 1. 简介

OpenGuard Agent (个人版) 为个人安全研究员提供了一个强大的后端分析平台。它借鉴了“重型后端”的设计模式（持久化、队列、隔离），以确保分析的可靠性和深度，同时剔除了多租户和复杂用户管理的冗余部分。

## 2. 数据模型 (ERD)

核心关注点在于项目配置、扫描历史以及详细的漏洞追踪。

```mermaid
erDiagram
    Project ||--|{ ScanTask : "runs"
    ScanTask ||--|{ ScanFinding : "detects"
    ScanTask ||--|{ AgentTrace : "records"
    
    Project {
        uuid id PK
        string name
        string path "本地路径或 Git URL"
        string language "检测到的语言"
        jsonb scan_config "默认扫描配置"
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
        jsonb metrics "Tokens, 耗时, 工具调用数"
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
        text poc_code "生成的验证脚本"
        boolean verified "沙箱执行结果"
    }
    
    AgentTrace {
        uuid id PK
        uuid scan_task_id FK
        int step_index
        string node_name "LangGraph 节点"
        jsonb thought_process "思考过程"
        jsonb tool_io "工具输入输出"
    }
```

## 3. API 设计 (Local-First)

API 针对单用户访问进行了简化（无需 RBAC，仅需简单的 Token 或无认证）。

### 3.1 核心端点

#### 项目管理
- `POST /api/v1/projects`: 注册本地文件夹或 Git 仓库。
- `GET /api/v1/projects`: 列出已追踪的项目。
- `PUT /api/v1/projects/{id}/config`: 更新扫描设置（如排除路径、自定义规则）。

#### 扫描操作
- `POST /api/v1/scans`: 启动新扫描。
  - 载荷: `{ "project_id": "...", "mode": "DEEP|FAST", "sandbox": true }`
- `GET /api/v1/scans/{id}/status`: 轮询完成状态。
- `GET /api/v1/scans/{id}/logs`: 实时流式传输 Agent 思考日志 (SSE)。

#### 分析结果
- `GET /api/v1/scans/{id}/findings`: 获取结构化的漏洞列表。
- `POST /api/v1/findings/{id}/reverify`: 手动触发沙箱重新验证漏洞。
- `GET /api/v1/scans/{id}/report`: 下载 PDF/HTML 报告。

## 4. 执行流程 (异步 Worker)

我们使用 `Redis` + `Celery/Arq` 确保即使在长时间的 LLM 推理过程中，UI 也不会卡死。

1.  **提交**: 用户点击“扫描”。API 将作业推送到 Redis `scan_queue`。
2.  **获取**: Worker 进程取出作业。
3.  **初始化**:
    *   从 DB 加载项目配置。
    *   初始化 LangGraph 状态机。
    *   (可选) 更新本地 Git 仓库。
4.  **Agent 循环**:
    *   **推理**: 调用 LLM (本地 Ollama 或云端 API)。
    *   **工具使用**: 执行 `grep`, `ast_parse` 等。
    *   **持久化**: 将每一步保存到 `AgentTrace` 表 (事件溯源)。
    *   **验证**: 如果怀疑存在漏洞，启动 Docker 容器运行 PoC。
5.  **完成**: 更新 `ScanTask` 状态并通过 WebSocket/SSE 通知 UI。

## 5. 安全考量

- **本地执行**: 代码通过本地处理，除非使用云端 LLM，否则数据不出域。
- **沙箱隔离**: 动态代码执行严格限制在临时 Docker 容器内，无网络访问（或仅限白名单）。
- **资源限制**: 可配置分析 Worker 的 CPU/RAM 限制，防止系统变慢。
