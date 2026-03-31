# 0xrev

**AI-powered malware reverse engineering for everyone.**

0xrev is an agentic AI system that ingests binaries, performs unified static + dynamic analysis, and produces human-readable intelligence reports. It bridges three domains that remain separate today: disassembly/decompilation (Ghidra), dynamic analysis (sandboxes), and AI-assisted code understanding (LLMs).

## Quick Start

```bash
# Install
uv sync --all-extras

# Quick triage
0xrev triage ./sample.exe

# Full analysis
0xrev analyze ./sample.exe

# Start API server
0xrev serve --port 8080
```

## Development

```bash
make install    # Install all dependencies
make lint       # Run ruff linter
make typecheck  # Run pyright
make test       # Run pytest
make format     # Auto-format code
```

## Architecture

The system operates as a five-layer agentic pipeline:

1. **Ingest** — Format detection (LIEF), hashing, YARA/capa/FLOSS triage
2. **Static Analysis** — Ghidra headless decompilation, angr symbolic execution, call graph construction
3. **Dynamic Analysis** — CAPE sandbox execution, behavioral profiling, IOC extraction
4. **AI Orchestration** — Four-stage agentic pipeline: triage hypothesis, bottom-up function analysis, deobfuscation, cross-function synthesis
5. **Report & Knowledge** — Structured reports (JSON/MD/PDF/STIX), YARA generation, MITRE ATT&CK mapping, knowledge graph

## License

BSL 1.1 with 3-year Apache 2.0 conversion.
