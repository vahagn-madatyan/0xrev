"""Application configuration via environment variables and .env files."""

from pydantic_settings import BaseSettings


class AgentConfig(BaseSettings):
    """All configuration via env vars or .env file."""

    model_config = {"env_prefix": "MWRE_", "env_file": ".env"}

    # ── LLM ─────────────────────────────────────
    llm_provider: str = "ollama"  # "ollama" | "nim" | "anthropic" | "openai"
    llm_model: str = "nemotron-nano"
    llm_api_key: str = ""
    llm_base_url: str = "http://localhost:11434"
    llm_temperature: float = 0.1
    llm_max_tokens: int = 4096

    # ── Ghidra ──────────────────────────────────
    ghidra_install_dir: str = "/opt/ghidra"
    ghidra_project_dir: str = "/tmp/ghidra_projects"
    ghidra_max_analysis_seconds: int = 600

    # ── Sandbox ─────────────────────────────────
    sandbox_provider: str = "cape"  # "cape" | "anyrun" | "none"
    cape_api_url: str = "http://localhost:8000/api"
    cape_api_key: str = ""
    anyrun_api_key: str = ""
    sandbox_timeout_seconds: int = 180

    # ── Analysis ────────────────────────────────
    max_functions_per_sample: int = 500
    confidence_threshold: float = 0.6
    deobfuscation_max_iterations: int = 3
    skip_stdlib_functions: bool = True

    # ── Storage ─────────────────────────────────
    database_url: str = "sqlite:///mwre.db"
    sample_storage_path: str = "./samples"
    vector_db_url: str = ""  # empty = disabled
    neo4j_url: str = ""  # empty = disabled
    elasticsearch_url: str = ""  # empty = disabled

    # ── NVIDIA ──────────────────────────────────
    nim_endpoint: str = ""  # empty = not using NIM
    nat_enabled: bool = False
    morpheus_enabled: bool = False

    # ── Server ──────────────────────────────────
    api_host: str = "0.0.0.0"
    api_port: int = 8080
    api_workers: int = 4
