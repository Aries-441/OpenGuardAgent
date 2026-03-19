# AccessGuard OrchestratorAgent 设计草稿 (v1.0)

## 1. 核心定位 (The Dispatcher & State Manager)
Orchestrator 是整个系统的“大脑”，作为**“宏观探索 (Recon)”**与**“微观分析 (Analysis)”**之间的桥梁。
其核心职责包括：
1. **接收全局画像**：拿到 ReconAgent 产出的 `ProjectProfileHandoff`。
2. **状态初始化**：在 PostgreSQL 中建立并维护扫描的生命周期。
3. **任务切片与排队**：将候选入口点（`entry_candidates`）转化为独立的 `AnalysisTask`，并推送到 Redis 队列中，供后续的 Analysis 节点异步消费。

## 2. 基础设施集成方案 (单机工业级适配)
虽然定位为个人电脑单机使用（不考虑多租户），但为了体现求职所需的**重型后端基础设施能力**，架构必须具备横向扩展的潜力。

### 🐘 PostgreSQL (持久化状态)
采用关系型数据库保证审计状态的 ACID 属性，极简但正规的表结构设计：
*   **`scans` 表**：记录全局状态。
    *   字段：`scan_id` (UUID, 主键), `project_path`, `status` (PENDING/RUNNING/COMPLETED/FAILED), `total_tasks`, `completed_tasks`, `created_at`。
*   **`analysis_tasks` 表**：记录每个微观分析任务的生命周期。
    *   字段：`task_id` (UUID, 主键), `scan_id` (外键), `entry_symbol` (如 `Controller#update`), `risk_score`, `status`, `result_summary` (漏洞确证摘要)。

### 🟥 Redis (消息与共享总线)
*   **Task Queue (任务队列)**：
    *   使用 Redis List (`LPUSH/BRPOP`) 模拟简单的生产者-消费者模型。
    *   Orchestrator 往 `ag:queue:analysis_tasks` 中塞入序列化后的任务 JSON。
*   **Pub/Sub (事件广播)**：
    *   通过频道 `ag:events:scan_<scan_id>` 实时推送任务进度（例如 `Task 1/20 Started`）。便于前端或终端 CLI 订阅并渲染动态进度条。
*   **Global Blackboard (全局黑板)**：
    *   借鉴 DeepAudit 理念，使用 Redis Hash 存储全局已验证的安全组件（如：`ag:blackboard:guard_cache`）。
    *   **优势**：如果某个 Analysis 任务验证了某拦截器是安全的，写回 Redis，后续其他任务遇到同类拦截器直接查缓存，避免 LLM 重复消耗 Token。

### 🔄 Analysis 节点适配方案 (Global Blackboard 联动)
为了让“全局黑板”真正发挥作用，微观分析（Analysis）节点必须进行相应的适配，形成**“先查后写”**的闭环机制：

1. **查黑板 (Read-Before-Analyze)**：
   * 在 Analysis 节点的 `knowledge_retrieval` 或 `semantic_prepare` 阶段，当 Agent 发现入口点依赖于某个全局组件（例如 `AuthInterceptor` 或 `SecurityConfig`）时。
   * **拦截查询**：增加一个工具 `check_blackboard(component_name)`。在让 LLM 消耗 Token 去深度分析这个拦截器的源码前，先查 Redis 的 `ag:blackboard:guard_cache`。
   * **短路分析**：如果黑板中已有该组件的分析结论（例如 `{"status": "SAFE", "reason": "Verifies JWT token securely"}`），则直接将此结论注入 Prompt，跳过对该组件的重复阅读和分析。

2. **写黑板 (Write-After-Verify)**：
   * 在 Analysis 节点的 `agent_decide` 阶段或 `tool_execute` 后，如果 Agent 完整分析了一个此前未见过的全局守卫组件。
   * **记录结论**：增加一个工具 `update_blackboard(component_name, status, reason)`。将该组件的安全性结论（SAFE / VULNERABLE / UNKNOWN）及判定依据写回 Redis。
   * **范围限制**：黑板仅用于缓存**全局/公共组件**（如拦截器、过滤器、公共 Auth Util），不应缓存针对特定业务逻辑的特化守卫（如仅针对 `updateOrder` 的鉴权代码）。

## 3. OrchestratorAgent 工作流 (Workflow)

```mermaid
graph TD
    A[Recon Output: ProjectProfileHandoff] --> B[Orchestrator Agent]
    B -->|1. DB Init| C[(PostgreSQL: scans 表)]
    B -->|2. 任务组装| D[遍历 entry_candidates, 注入 global_security_policies]
    D -->|3. 任务落库| E[(PostgreSQL: analysis_tasks 表)]
    D -->|4. 异步分发| F[(Redis Queue: ag:queue:analysis_tasks)]
    F -->|5. Pop Task| G((后台 Worker / 本地事件循环))
    G --> H[启动 AnalysisAgent]
```

## 4. 伪代码结构预研

在 `orchestrator_agent.py` 中，核心分发逻辑的预演：

```python
def plan_and_dispatch(self, profile: ProjectProfileHandoff) -> str:
    # 1. 创建 DB Scan 记录
    scan_id = db.create_scan(profile.project_id)
    
    tasks_to_dispatch = []
    # 2. 基于 risk_score 排序（高危优先分发）
    sorted_candidates = sorted(profile.recon_context.entry_candidates, 
                               key=lambda x: x.risk_score, reverse=True)
    
    for candidate in sorted_candidates:
        # 3. 组装契约 (DeepAudit Handoff Protocol)
        task = AnalysisTaskHandoff(
            scan_id=scan_id,
            entry_candidate=candidate,
            global_security_policies=profile.recon_context.global_security_policies
        )
        # 4. 落库并推队列
        task_id = db.create_analysis_task(task)
        redis_client.lpush("ag:queue:analysis_tasks", task.to_json())
        tasks_to_dispatch.append(task)
        
    # 5. 发布事件
    redis_client.publish(f"ag:events:scan_{scan_id}", "DISPATCH_COMPLETE")
    return scan_id
```

---

## 5. Git 协作与开发规划

根据 `.trae/项目 Git 协作与版本规范.md`，本次引入重型后端组件属于明确的**新功能开发**，且涉及基础设施变动，建议采用以下 Git 工作流：

### 第一步：创建 Feature 分支
严禁在 `main` 分支直接堆砌代码。
```bash
git checkout main
git pull origin main
git checkout -b feature/orchestrator-backend-infra
```

### 第二步：分步骤提交 (Atomic Commits)
为了保持代码审查的清晰度，开发过程应拆分为几个独立的 Commit：
1. **基础设施桩代码**：
   - 增加 `db_client.py` (PostgreSQL 基础操作)
   - 增加 `redis_client.py` (Queue/PubSub 封装)
   - `git commit -m "feat: add PostgreSQL and Redis client stubs"`
2. **重构 Orchestrator 契约**：
   - 修改 `contracts.py` 增加 `AnalysisTaskHandoff` 数据类。
   - `git commit -m "feat: define AnalysisTaskHandoff protocol"`
3. **实现 Orchestrator 核心逻辑**：
   - 编写 `orchestrator_agent.py` 的 `plan_and_dispatch` 逻辑。
   - `git commit -m "feat: implement orchestrator task dispatching with Redis/PG"`

### 第三步：合并与打 Tag
- 跑通单机分发测试后，切回主分支合并：
  ```bash
  git checkout main
  git merge feature/orchestrator-backend-infra
  ```
- 如果此节点标志着整个“扫描分发闭环”的完成，可考虑打上小版本 Tag：
  ```bash
  git tag -a v0.3.0 -m "feat: Orchestrator dispatching with PG & Redis"
  ```