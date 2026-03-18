# OpenGuardAgent Architecture

OpenGuardAgent leverages **LangGraph** to orchestrate an advanced, multi-step analysis pipeline capable of uncovering complex logic vulnerabilities (IDOR/BAC) that traditional SAST tools miss.

## The Agentic State Machine

The core of OpenGuardAgent is defined in `openguard.graph`. The execution flows through several distinct nodes:

```mermaid
graph TD
    START((Start)) --> Bootstrap[Evidence Bootstrap]
    Bootstrap --> AuthRetrieval[Auth First Retrieval]
    AuthRetrieval --> Knowledge[Knowledge Base Retrieval]
    Knowledge --> SemanticPrep[Semantic Prepare]
    SemanticPrep --> RelationInfer[Relation Infer]
    RelationInfer --> Gating[Gating Node]
    Gating --> AgentDecide{Agent Decide}
    
    AgentDecide -- Tool Request --> ToolExecute[Tool Execute]
    ToolExecute --> SemanticRefreshDecide{Refresh Decide}
    SemanticRefreshDecide -- Refresh --> SemanticPrepDelta[Semantic Prepare Delta]
    SemanticRefreshDecide -- Skip --> BudgetGuard
    SemanticPrepDelta --> RelationInfer
    
    AgentDecide -- Finalize --> Critic[Critic Node]
    AgentDecide -- Fallback --> Fallback[Fallback Mode]
    
    Critic --> Report[Report Generation]
    Fallback --> Report
    Report --> END((End))
```

### Key Components

1. **Evidence Bootstrap (`evidence_bootstrap_node`)**
   Instead of immediately dumping the entire file to the LLM, the bootstrap node extracts the precise entry symbol and performs a lightweight pre-scan to identify obvious guards (e.g., `@PreAuthorize`).

2. **Context Retrieval (`context_retrieval_auth_first_node`)**
   Queries the local `.openguard_unified_index.json` to trace cross-file dependencies. It prioritizes finding authentication filters, custom interceptors, and database query implementations.

3. **Semantic Prepare (`semantic_prepare_node`)**
   Acts as the "compiler" for the LLM context. It takes scattered code snippets and organizes them logically so the LLM understands the exact control flow from the API Controller down to the Service layer.

4. **Agent Decide (`agent_decide_node`)**
   The "brain" of the operation. The LLM acts as an autonomous auditor. If it lacks evidence, it will request tool invocations (e.g., `read_symbol_batch`, `auth_lookup`). Once confident, it outputs a `final` action.

5. **Critic & Fallback (`critic_node`, `fallback_mode_node`)**
   To combat hallucination, the Critic node performs a strict double-check on the Agent's decision. If the agent runs out of its configured `tool_budget` or `max_rounds`, the system gracefully degrades to the Fallback Mode, utilizing heuristic rules to enforce safety.
