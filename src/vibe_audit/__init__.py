"""vibe-audit: Pre-ship security & production readiness CLI for AI-coded apps."""

from vibe_audit.models import Finding, ScanResult, Severity
from vibe_audit.scanner import scan_repository

__version__ = "0.1.0"
__all__ = ["Finding", "ScanResult", "Severity", "scan_repository", "__version__"]
