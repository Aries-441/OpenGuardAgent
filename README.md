# OpenGuardAgent - Agentic Security Auditor for Java Applications 🛡️

<div align="center">

[![Version](https://img.shields.io/badge/version-0.1.0-blue.svg)]()
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10+-3776ab.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688.svg)](https://fastapi.tiangolo.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Agentic-orange.svg)](https://github.com/langchain-ai/langgraph)

<p align="center">
  <strong>English</strong> | <a href="docs/design_zh.md">简体中文 (架构设计)</a>
</p>

</div>

---

## ⚡ Overview

**OpenGuardAgent** is an intelligent, agentic logic vulnerability auditor built on top of **LangGraph**. Unlike traditional SAST tools that rely on static pattern matching, OpenGuardAgent simulates the reasoning process of a human security expert.

It employs a sophisticated **Multi-Agent** architecture (`Recon` → `Orchestrator` → `Analysis` → `Verification`) to deeply understand code semantics, trace data flows across files, and detect high-context vulnerabilities like **Broken Access Control (BAC)** and **Insecure Direct Object Reference (IDOR)**.

> **Core Philosophy**: "Evidence First, Explainability Always." — We don't just flag lines; we provide the full reasoning chain.

---

## 💡 Why OpenGuardAgent?

<div align="center">

| 😫 Traditional SAST Pain Points | 💡 OpenGuardAgent Solutions |
| :--- | :--- |
| **High False Positives**<br>Flags every `request.getParameter` as a vulnerability without context. | **🤖 Agentic Reasoning**<br>LLM agents verify if a parameter is actually used in a sensitive sink without protection. |
| **Logic Blindness**<br>Cannot understand complex RBAC logic or custom security filters. | **🧠 Semantic Understanding**<br>Parses annotations (`@PreAuthorize`) and custom middleware to understand your specific security model. |
| **Fragmented Context**<br>Analyzes files in isolation, missing cross-file dependencies. | **🔍 Deep Context Retrieval**<br>Uses RAG and symbol indexing to trace calls across the entire project structure. |
| **Cloud Privacy Concerns**<br>Sensitive code sent to public cloud APIs. | **🔒 Local & Private**<br>Full support for **Ollama** and local models (e.g., Qwen2.5-Coder), keeping your code on-prem. |

</div>

---

## 🏗️ System Architecture

OpenGuardAgent follows a modular, hexagonal architecture designed for extensibility.

```mermaid
graph TD
    User([User/Client]) --> CLI[CLI Interface]
    User --> API[REST API - FastAPI]
    
    subgraph "Core Domain - OpenGuard"
        CLI --> Orchestrator[Orchestrator Agent]
        API --> Orchestrator
        
        Orchestrator --> Analysis[Analysis Agent]
        Analysis --> Semantic[Semantic Engine]
        Semantic --> RAG[RAG Retrieval]
        
        Analysis --> Tools[Tool Registry]
        Tools --> Index[Symbol Indexer]
        Tools --> LLM[LLM Gateway]
    end
    
    LLM --> Providers[OpenAI / Qwen / DeepSeek / Ollama]
    Index --> Codebase[Target Codebase]
```

👉 **[Deep Dive into Architecture (English)](docs/design_en.md)**
👉 **[深度架构设计文档 (中文)](docs/design_zh.md)**

---

## 🚀 Quick Start

### 1. Installation

Clone the repository and install the dependencies:

```bash
git clone https://github.com/yourusername/OpenGuardAgent.git
cd OpenGuardAgent
pip install -e .
```

### 2. Configuration

Create a `.env` file in the root directory. We support any OpenAI-compatible API (DeepSeek, Qwen, Kimi, etc.) and local Ollama.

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
OPENGUARD_API_KEY=sk-your-api-key
OPENGUARD_DEFAULT_MODEL=deepseek-chat
```

### 3. Build Index

Before scanning, build a unified symbol index for your target project:

```bash
openguard index build --project-root ./examples --output .openguard_unified_index.json
```

### 4. Run Scan

**CLI Mode:**
```bash
# Scan a single file
openguard scan --file examples/VulnerableUserController.java

# Scan a directory (auto-discovery)
openguard scan --dir examples/ --output report.json
```

**Server Mode (Microservice):**
```bash
# Start the API server
openguard-server

# Access Swagger UI at http://localhost:8000/docs
```

---

## 🎯 Key Features

- **Agentic Workflow**: Driven by a state machine (`evidence_bootstrap` → `context_retrieval` → `semantic_prepare` → `agent_decide`).
- **Semantic Code Retrieval**: Extracts context beyond lexical matching, dynamically tracing symbols, interfaces, and role annotations.
- **Budget Guard**: Prevents infinite loops and excessive token usage with strict budget enforcement.
- **Dual Mode**: Run as a standalone CLI tool or deploy as a scalable REST API microservice.

---

## 🤝 Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for details on how to get started.

## 🤝 Acknowledgements

OpenGuardAgent stands on the shoulders of giants. We would like to express our gratitude to the following open-source projects:

* **[DeepAudit](https://github.com/xxxx/DeepAudit)**: The architecture of our Docker-based verification sandbox and the multi-agent orchestration pattern were heavily inspired by DeepAudit. We thank the original authors for their pioneering work in AI-driven code auditing.
* **[LangGraph](https://github.com/langchain-ai/langgraph)**: For providing the robust state machine framework that powers our core agentic loop.

## 📄 License

This project is licensed under the AGPL-3.0 License - see the [LICENSE](LICENSE) file for details.

---

<div align="center">
  <strong>Made with ❤️ by OpenGuardAgent Team</strong>
</div>
