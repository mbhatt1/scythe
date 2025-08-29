"""
VulnHunter: AI-powered vulnerability mining agent

A production-grade application for discovering security vulnerabilities
at global scale using AI-driven analysis and pattern recognition.
"""

__version__ = "1.0.0"
__author__ = "VulnHunter Team"

from .core.agent import VulnerabilityMiningAgent
from .core.config import Config

__all__ = ['VulnerabilityMiningAgent', 'Config']