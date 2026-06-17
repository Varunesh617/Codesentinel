# CodeSentinel Architecture

## Overview

CodeSentinel is a modular, plugin-based static analysis tool designed for local-first codebase auditing. It follows a pipeline architecture where each stage transforms and enriches the data.

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                         CLI Layer                            │
│  ┌─────────┐ ┌──────────┐ ┌─────────┐ ┌────────┐ ┌──────┐  │
│  │  scan   │ │  report  │ │  watch  │ │baseline│ │export│  │
│  └────┬────┘ └────┬─────┘ └────┬────┘ └────┬───┘ └──┬───┘  │
└───────┼───────────┼────────────┼───────────┼─────────┼──────┘
        │           │            │           │         │
┌───────▼───────────▼────────────▼───────────▼─────────▼──────┐
│                      Config Layer                            │
│           pyproject.toml / CLI args / ScanConfig             │
└───────────────────────────┬──────────────────────────────────┘
                            │
┌───────────────────────────▼──────────────────────────────────┐
│                    Scanner Pipeline                           │
│                                                               │
│  ┌──────────────┐    ┌──────────────┐    ┌─────────────────┐ │
│  │ RepoDiscovery ├───►│ FileWalker   ├───►│  SecurityAnalyzer│ │
│  │ .gitignore    │    │ by_language  │    │  11 detectors   │ │
│  │ file metadata │    │ filter()     │    └────────┬────────┘ │
│  └──────────────┘    └──────────────┘             │           │
│                                          ┌────────▼────────┐  │
│                                          │ QualityAnalyzer  │  │
│                                          │  7 detectors     │  │
│                                          └────────┬────────┘  │
│                                                   │           │
│                                          ┌────────▼────────┐  │
│                                          │ ArchitectureAna  │  │
│                                          │  4 detectors     │  │
│                                          └────────┬────────┘  │
│                                                   │           │
│                                          ┌────────▼────────┐  │
│                                          │ SecretDetector   │  │
│                                          │  16 patterns     │  │
│                                          └────────┬────────┘  │
│                                                   │           │
│                                          ┌────────▼────────┐  │
│                                          │DependencyAuditor │  │
│                                          │  6 file formats  │  │
│                                          └────────┬────────┘  │
│                                                   │           │
│                                          ┌────────▼────────┐  │
│                                          │ PluginManager    │  │
│                                          │ user plugins     │  │
│                                          └─────────────────┘  │
└───────────────────────────┬──────────────────────────────────┘
                            │
┌───────────────────────────▼──────────────────────────────────┐
│                    Report Pipeline                            │
│                                                               │
│  ┌──────────────┐ ┌──────────────┐ ┌───────────────────────┐ │
│  │ JSONReporter │ │MarkdownRep.  │ │    HTMLReporter        │ │
│  │ findings.json│ │vulnerability │ │    summary.html        │ │
│  └──────────────┘ │ .md          │ └───────────────────────┘ │
│                   └──────────────┘                            │
│  ┌──────────────┐ ┌──────────────┐                            │
│  │MetricsRep.   │ │  Console     │                            │
│  │ metrics.csv  │ │ Output       │                            │
│  └──────────────┘ └──────────────┘                            │
└──────────────────────────────────────────────────────────────┘
```

## Data Flow

1. **Input** — CLI receives path + flags → creates `ScanConfig`
2. **Discovery** — `RepoDiscovery` walks filesystem, respects `.gitignore`, collects metadata
3. **Analysis** — Files are passed through analyzer pipeline:
   - Security analysis (pattern matching)
   - Quality analysis (complexity, duplication, etc.)
   - Architecture analysis (import graph, coupling)
   - Secret detection (regex patterns)
   - Dependency audit (package parsing)
4. **Reporting** — Findings are collected into a `Report` object, then rendered by reporters
5. **Caching** — File hashes stored in SQLite for incremental scans

## Key Design Decisions

- **Pydantic models** throughout for type safety and serialization
- **Plugin architecture** via `BasePlugin` abstract class
- **SQLite cache** for incremental scanning performance
- **Rich terminal output** using the `rich` library
- **Thread-safety** via concurrent.futures for multi-threaded scanning

## Plugin System

Plugins extend `BasePlugin` and implement:
- `initialize()` — setup hook
- `analyze_file(file_info, content)` — per-file analysis
- `finalize()` — post-scan analysis

Plugins are auto-discovered from `.codesentinel/plugins/` directory.
