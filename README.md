# OpenGuardAgent

![Python Version](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**OpenGuardAgent** is an agentic, automated logic vulnerability auditor built on top of [LangGraph](https://github.com/langchain-ai/langgraph). It is specifically designed to detect **Broken Access Control (BAC)** and **Insecure Direct Object Reference (IDOR)** vulnerabilities by deeply analyzing the access control logic, role guards, and data flows within modern web applications.

Traditional SAST tools often fail to detect logic vulnerabilities because they lack semantic understanding of custom role-based access control (RBAC) and object-level ownership checks. OpenGuardAgent solves this by using LLMs as autonomous agents that perform "evidence bootstrapping", "semantic retrieval", and "gating logic inference".

## Features

- **Agentic Workflow**: Driven by a sophisticated LangGraph state machine (`evidence_bootstrap` → `context_retrieval` → `semantic_prepare` → `agent_decide`).
- **Semantic Code Retrieval**: Extracts context beyond lexical matching, dynamically tracing symbols, interfaces, and role annotations.
- **Local & Cloud LLM Support**: Out-of-the-box support for local models via Ollama (e.g., `qwen3:8b`) and cloud providers.
- **Low False Positives**: Built-in budget guards and critique nodes that cross-verify the evidence before raising an alert.

## Quick Start

### 1. Installation

Clone the repository and install the dependencies:

```bash
git clone https://github.com/yourusername/OpenGuardAgent.git
cd OpenGuardAgent
pip install -e .
```

### 2. Configuration

Create a `.env` file in the root directory to configure your LLM provider. OpenGuardAgent supports any OpenAI-compatible API (e.g., OpenAI, DeepSeek, Qwen, Kimi, etc.) as well as local Ollama instances.

**Example for Local Ollama:**
```env
OPENGUARD_PROVIDER=ollama
OPENGUARD_BASE_URL=http://127.0.0.1:11434
OPENGUARD_DEFAULT_MODEL=qwen2.5:7b
```

**Example for DeepSeek:**
```env
OPENGUARD_PROVIDER=deepseek
OPENGUARD_BASE_URL=https://api.deepseek.com/v1
OPENGUARD_API_KEY=sk-your-api-key-here
OPENGUARD_DEFAULT_MODEL=deepseek-chat
```

**Example for Qwen (DashScope):**
```env
OPENGUARD_PROVIDER=qwen
OPENGUARD_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
OPENGUARD_API_KEY=sk-your-api-key-here
OPENGUARD_DEFAULT_MODEL=qwen-plus
```

### 3. Build Index

Before scanning, build a unified symbol index for your target project:

```bash
openguard index build --project-root ./examples --output .openguard_unified_index.json
```

### 4. Scan for Vulnerabilities

Scan a specific file or an entire directory:

```bash
# Scan a single file
openguard scan --file examples/VulnerableUserController.java

# Scan a directory
openguard scan --dir examples/ --output report.json
```

## Architecture

OpenGuardAgent operates as a state graph:

1. **Evidence Bootstrap**: Extracts the entry point and initial context.
2. **Context Retrieval**: Retrieves related symbols, interfaces, and implementations from the project index.
3. **Semantic Prepare**: Reconstructs the code logic into a human-readable and LLM-friendly context.
4. **Agent Decide**: The core LLM decides whether a vulnerability exists or if more tools (retrieval) are needed.
5. **Critic**: A second-pass evaluation to prevent hallucinations.

For more details, see [docs/architecture.md](docs/architecture.md).

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
