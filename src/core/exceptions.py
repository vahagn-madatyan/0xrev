"""Custom exception hierarchy for 0xrev."""


class ZeroXRevError(Exception):
    """Base exception for all 0xrev errors."""


class AnalysisError(ZeroXRevError):
    """Raised when the analysis pipeline encounters a fatal error."""


class TriageError(ZeroXRevError):
    """Raised when triage/ingestion fails."""


class StaticAnalysisError(ZeroXRevError):
    """Raised when static analysis (Ghidra/angr) fails."""


class SandboxError(ZeroXRevError):
    """Raised when dynamic analysis sandbox interaction fails."""


class LLMError(ZeroXRevError):
    """Raised when LLM inference fails after retries."""


class LLMTimeoutError(LLMError):
    """Raised when LLM inference exceeds timeout."""


class ConfigurationError(ZeroXRevError):
    """Raised when configuration is invalid or missing."""


class SampleNotFoundError(ZeroXRevError):
    """Raised when a sample SHA256 is not found in the database."""


class CheckpointError(ZeroXRevError):
    """Raised when checkpoint save/restore fails."""
