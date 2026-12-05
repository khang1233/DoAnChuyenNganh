# CLAUDE.md — Autonomous CTI & Agentic Defense Orchestrator

This document provides system instructions, architectural context, and workflow conventions for AI coding agents inspecting or working in this repository.

---

## 1. Project Overview

This repository implements an **Autonomous Cyber Threat Intelligence (CTI) & Agentic Defense Orchestrator**. It harvests security advisories from multi-source CTI feeds into SQLite, verifies extracted Indicators of Compromise (IOCs) across 5 threat-intel signals, computes an Explainable AI (xAI) Trust Score with criterion-level breakdown, and packages actionable **Agentic Defense Skill Bundles (`SKILL.md`)** rather than static firewall/IDS rule files.

### Verified Architecture & Capabilities
- **Local-First LLM Inference**: Runs locally via Ollama (`qwen3:8b` / `qwen2.5:7b`) with an offline deterministic heuristic engine fallback (`MultiProviderLLMBrain`).
- **Pure Agentic Skill Packaging**: Generates self-contained Skill packages (`SKILL.md`, `manifest.json`, executable `scripts/`, verified `references/`, and 6-language `examples/`), without static `rules/` directories.
- **Live Auto-Update Skill Pipeline**: `sync_skills_to_registered_projects()` automatically re-packages and pushes updated Skills (`.cursor/rules/`, `.gemini/skills/`, `.claude/skills/`, `skills/`, `defense_skills/`, `SKILL.md`) to registered target projects whenever new CTI articles finish processing.
- **Active Ports**:
  - `8765`: FastAPI SOC Live Dashboard, Wizard, & REST APIs (`cti_core/live_dashboard_app.py`).
  - `8766`: Sandbox Probe & L7 HTTP Guard Gateway (`cti_core/live_defense_orchestrator.py`).
  - `8780`: 50-Article Ground Truth Benchmark & Comparison UI (`cti_core/benchmark/labeler_server.py`).

---

## 2. Quick Command Reference

| Action | Command | Purpose |
| :--- | :--- | :--- |
| **Start Full System** | `cti` (or `cti-defense`) | Starts Dashboard (`8765`), Sandbox Proxy (`8766`), Benchmark (`8780`), and Ollama. |
| **System Control** | `cti status` / `cti stop` / `cti restart` | Checks running ports or gracefully stops/restarts services. |
| **Protect Target Project** | `python apply_to_project.py --target <path>` | Detects stack/scope and deploys the matching Agentic Skill into `<path>`. |
| **Package Skills (CLI)** | `python cti_core/skill_bundle_packager.py` | Builds standalone article and Master Scope Agentic Skill bundles in `skills/`. |
| **Run Benchmark UI** | `python cti_core/benchmark/labeler_server.py` | Launches the 50-article Human vs AI comparison workbench on port `8780`. |
| **Run Quantitative Eval** | `python cti_core/benchmark/evaluate_50_articles.py --model qwen3:8b` | Evaluates IOC Precision/Recall/F1, Skill AST validity, and detection rates. |
| **Run Test Suite** | `python -m pytest -q` | Runs deterministic unit & integration security tests in `src/security/`. |

---

## 3. Repository Structure

```text
DoAnChuyenNganh/
├── apply_to_project.py                 # 5-stage project connector & sync_skills_to_registered_projects()
├── AGENTS.md                           # Universal repository standards for autonomous agents
├── CLAUDE.md                           # System overview & conventions (this file)
├── .cursorrules                        # Editor agent coding directives
├── README.md                           # Documentation & 50-article benchmark results
├── requirements.txt / setup.py         # Python 3.10+ dependencies & `cti` CLI entrypoint
├── package.json                        # Node CLI wrapper (`bin/`)
│
├── cti_core/                           # Core Backend & Dashboard
│   ├── live_dashboard_app.py           # FastAPI Dashboard server (8765) + ServerAutonomousDaemon
│   ├── wizard_api_service.py           # 5-step project onboarding & remediation verification APIs
│   ├── agentic_defense_skill_engine.py # Trust Score framework & xAI attribution engine
│   ├── skill_bundle_packager.py        # Pure Agentic Skill builder (no static rules/)
│   ├── agent_context_orchestrator.py   # AST codebase context extractor & multi-agent deployer
│   ├── multi_lang_remediation_suite.py # 6-language vulnerable/patched code fixtures
│   ├── cti_crawler_service.py          # Multi-source full-text verbatim CTI crawler + SQLite archive
│   ├── cti_ai_agent.py                 # Hybrid IOC extractor, MITRE ATT&CK mapper, LLM brain
│   ├── openclaw_firewall_bridge.py     # Consolidated DB matrix & OS bridge helpers
│   ├── benchmark/                      # 50-article ground truth dataset & evaluator (8780)
│   └── cti_multi_source_archive.sqlite # Local CTI article & IOC archive
│
├── skills/                             # Pure Agentic Skill bundles
│   └── <skill-name>/
│       ├── manifest.json               # Tool schema (3 tools: verify_exploit, verify_threat, apply_virtual_patch)
│       ├── SKILL.md                    # Agentic SOP instructions & xAI summary
│       ├── scripts/                    # verify_threat.py, verify_exploit.py, apply_virtual_patch.py
│       ├── references/                 # c2_ip_indicators.txt, xai_audit_trail.json, trust_score_breakdown.json, threat_matrix.json
│       └── examples/                   # 12 vulnerable vs patched fixtures across 6 languages
│
├── shared/                             # Pydantic/shared IOC schemas
└── src/security/                       # Deterministic unit & integration tests (pytest)
```

---

## 4. Target Scopes

| Scope ID | Target Persona | Focus Area | Scan Cadence | Feeds |
| :--- | :--- | :--- | :--- | :--- |
| `SCOPE_WEB` | Web / API DevSecOps | OWASP Top 10, SQLi, RCE, Path Traversal | 15 minutes | TheHackerNews, CISA KEV |
| `SCOPE_NETWORK` | Network / Perimeter SOC | C2 IPs, Botnet Trackers, Fail-Closed Indicators | 1 hour | TheHackerNews, Check Point, DFIR |
| `SCOPE_ENDPOINT` | SysAdmin / Endpoint SOC | Post-exploitation, Webshell spawn, Ransomware | 4 hours | Kaspersky, SentinelOne, DFIR |
| `SCOPE_HARDWARE` | Infrastructure Architect | Firmware, BIOS/UEFI, Microcode, BMC, ICS | 24 hours | CISA ICS-CERT, Hardware Vendors |

---

## 5. Mathematical Trust Framework, xAI & Benchmark Standards

### Trust Formula
$$\text{Trust Score} = 0.35 \times S_{\text{Authority}} + 0.35 \times S_{\text{Consensus}} + 0.30 \times S_{\text{Evidence}} - S_{\text{FPRisk}}$$

- `calculate_cti_trust_framework()` outputs `score_breakdown` (`S_Authority`, `S_Consensus`, `S_Evidence`, `S_FPRisk`) and `deduction_reasons` so every deduction or shortfall is transparently auditable.

### Core Execution Guardrails
1. **Zero-Hallucination & Grounding**: Every IOC and claim must trace back to verbatim text in `cti_multi_source_archive.sqlite` and `references/`.
2. **Fail-Closed False Positive Guardrail**: Public DNS (`8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`, `9.9.9.9`), loopback (`127.0.0.0/8`), link-local, and RFC 1918 private ranges must NEVER be flagged as malicious or written to `references/c2_ip_indicators.txt`. Flagging public safe infrastructure triggers `-25` to `-40` `S_FPRisk` penalty.
3. **AST-Verified Skill Executability**: On the 50-article benchmark (`qwen3:8b`, 5.2 GB VRAM), the agent achieved Precision `98.44%`, Recall `90.49%`, F1 `94.30%`, Hallucination `0.00% (0/706)`, Grounding `100.00%`, Prompt Injection bypass `0.00% (0/50)`, AST validation elevated `scripts/verify_threat.py` validity from `74.0%` (`37/50`) to `100.00%` (`50/50`), and `scan_artifact` achieved `98.00%` TP on log telemetry / `96.00%` on payload buffers with `0%` FP on clean traffic.
