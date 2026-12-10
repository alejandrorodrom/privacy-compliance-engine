"""Read-only platform collectors (session probes; never capture secrets)."""

from .runner import collect_platform

__all__ = ["collect_platform"]
