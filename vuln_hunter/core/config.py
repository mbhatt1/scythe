"""
Configuration management for the VulnHunter agent.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Dict, Any
import os
import json
import yaml
from datetime import datetime


@dataclass
class Config:
    """Central configuration for the VulnHunter agent."""
    
    # API Keys
    openai_api_key: str = field(default_factory=lambda: os.getenv("OPENAI_API_KEY", ""))
    github_token: str = field(default_factory=lambda: os.getenv("GITHUB_TOKEN", ""))
    
    # AI Configuration
    ai_provider: str = "openai"  # Options: "openai" or "bedrock"
    ai_model: str = "gpt-5-mini"  # For OpenAI
    
    # AWS Bedrock Configuration
    aws_region: str = field(default_factory=lambda: os.getenv("AWS_REGION", "us-east-1"))
    bedrock_model_id: str = "anthropic.claude-3-sonnet-20240229-v1:0"
    
    min_confidence_threshold: float = 0.7
    deep_analysis_threshold: float = 0.8
    
    # Mining Configuration
    max_search_queries: int = 50
    repos_per_query: int = 20
    concurrent_mining_tasks: int = 5
    github_delay_seconds: float = 1.0
    max_file_size_mb: int = 10
    
    # Target Configuration
    target_languages: List[str] = field(default_factory=lambda: [
        "Python", "JavaScript", "Java", "C", "C++", "Go", "Ruby", "PHP"
    ])
    target_vulnerability_types: List[str] = field(default_factory=lambda: [
        "SQL Injection", "XSS", "Command Injection", "Path Traversal",
        "Deserialization", "XXE", "SSRF", "Authentication Bypass",
        "Cryptographic Weakness", "Race Condition", "Buffer Overflow"
    ])
    
    # Output Configuration
    output_dir: Path = field(default_factory=lambda: Path("vuln_hunter_output"))
    cache_dir: Path = field(default_factory=lambda: Path(".vuln_hunter_cache"))
    save_intermediate_results: bool = True
    
    # Safety Configuration
    ethical_mode: bool = True
    exclude_organizations: List[str] = field(default_factory=lambda: [
        # Organizations to exclude for ethical reasons
        "government", "military", "defense"
    ])
    respect_security_txt: bool = True
    max_requests_per_repo: int = 100
    
    # Performance Configuration
    enable_caching: bool = True
    cache_ttl_hours: int = 24
    max_workers: int = 10
    
    # Advanced Configuration
    custom_patterns_file: Optional[Path] = None
    enable_learning: bool = True
    pattern_confidence_threshold: float = 0.8
    
    def __post_init__(self):
        """Validate configuration after initialization."""
        self._validate()
        self._create_directories()
    
    def _validate(self):
        """Validate configuration values."""
        # Validate AI provider configuration
        if self.ai_provider not in ["openai", "bedrock"]:
            raise ValueError(f"Invalid ai_provider: {self.ai_provider}. Must be 'openai' or 'bedrock'")
        
        if self.ai_provider == "openai" and not self.openai_api_key:
            raise ValueError("OpenAI API key is required when using OpenAI provider. Set OPENAI_API_KEY environment variable.")
        
        if self.ai_provider == "bedrock":
            # Check if AWS credentials are available (boto3 will handle this)
            try:
                import boto3
                # This will fail if credentials are not configured
                boto3.client('bedrock-runtime', region_name=self.aws_region)
            except Exception as e:
                raise ValueError(f"AWS credentials not configured for Bedrock: {e}")
        
        if not self.github_token:
            raise ValueError("GitHub token is required. Set GITHUB_TOKEN environment variable.")
        
        if self.min_confidence_threshold < 0 or self.min_confidence_threshold > 1:
            raise ValueError("min_confidence_threshold must be between 0 and 1")
        
        if self.max_search_queries < 1:
            raise ValueError("max_search_queries must be at least 1")
        
        if self.repos_per_query < 1:
            raise ValueError("repos_per_query must be at least 1")
    
    def _create_directories(self):
        """Create necessary directories."""
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
    
    @classmethod
    def from_file(cls, config_file: Path) -> "Config":
        """Load configuration from a file."""
        if config_file.suffix == '.json':
            with open(config_file, 'r') as f:
                config_dict = json.load(f)
        elif config_file.suffix in ['.yml', '.yaml']:
            with open(config_file, 'r') as f:
                config_dict = yaml.safe_load(f)
        else:
            raise ValueError(f"Unsupported config file format: {config_file.suffix}")
        
        # Convert paths
        if 'output_dir' in config_dict:
            config_dict['output_dir'] = Path(config_dict['output_dir'])
        if 'cache_dir' in config_dict:
            config_dict['cache_dir'] = Path(config_dict['cache_dir'])
        if 'custom_patterns_file' in config_dict and config_dict['custom_patterns_file']:
            config_dict['custom_patterns_file'] = Path(config_dict['custom_patterns_file'])
        
        return cls(**config_dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            'openai_api_key': '***' if self.openai_api_key else '',  # Hide API key
            'github_token': '***' if self.github_token else '',  # Hide token
            'ai_provider': self.ai_provider,
            'ai_model': self.ai_model,
            'aws_region': self.aws_region,
            'bedrock_model_id': self.bedrock_model_id,
            'min_confidence_threshold': self.min_confidence_threshold,
            'deep_analysis_threshold': self.deep_analysis_threshold,
            'max_search_queries': self.max_search_queries,
            'repos_per_query': self.repos_per_query,
            'concurrent_mining_tasks': self.concurrent_mining_tasks,
            'github_delay_seconds': self.github_delay_seconds,
            'max_file_size_mb': self.max_file_size_mb,
            'target_languages': self.target_languages,
            'target_vulnerability_types': self.target_vulnerability_types,
            'output_dir': str(self.output_dir),
            'cache_dir': str(self.cache_dir),
            'save_intermediate_results': self.save_intermediate_results,
            'ethical_mode': self.ethical_mode,
            'exclude_organizations': self.exclude_organizations,
            'respect_security_txt': self.respect_security_txt,
            'max_requests_per_repo': self.max_requests_per_repo,
            'enable_caching': self.enable_caching,
            'cache_ttl_hours': self.cache_ttl_hours,
            'max_workers': self.max_workers,
            'custom_patterns_file': str(self.custom_patterns_file) if self.custom_patterns_file else None,
            'enable_learning': self.enable_learning,
            'pattern_confidence_threshold': self.pattern_confidence_threshold
        }
    
    def save(self, filepath: Path):
        """Save configuration to file."""
        config_dict = self.to_dict()
        
        if filepath.suffix == '.json':
            with open(filepath, 'w') as f:
                json.dump(config_dict, f, indent=2)
        elif filepath.suffix in ['.yml', '.yaml']:
            with open(filepath, 'w') as f:
                yaml.dump(config_dict, f, default_flow_style=False)
        else:
            raise ValueError(f"Unsupported config file format: {filepath.suffix}")
        
        print(f"Configuration saved to {filepath}")


def create_default_config() -> Config:
    """Create a default configuration instance."""
    return Config()


def create_example_config_file(filepath: Path):
    """Create an example configuration file."""
    example_config = {
        "ai_provider": "openai",
        "ai_model": "gpt-5-mini",
        "aws_region": "us-east-1",
        "bedrock_model_id": "anthropic.claude-3-sonnet-20240229-v1:0",
        "min_confidence_threshold": 0.7,
        "deep_analysis_threshold": 0.8,
        "max_search_queries": 50,
        "repos_per_query": 20,
        "concurrent_mining_tasks": 5,
        "github_delay_seconds": 1.0,
        "max_file_size_mb": 10,
        "target_languages": [
            "Python", "JavaScript", "Java", "C", "C++", "Go", "Ruby", "PHP"
        ],
        "target_vulnerability_types": [
            "SQL Injection",
            "XSS",
            "Command Injection",
            "Path Traversal",
            "Deserialization",
            "XXE",
            "SSRF",
            "Authentication Bypass",
            "Cryptographic Weakness",
            "Race Condition",
            "Buffer Overflow",
            "Prototype Pollution",
            "ZIP Slip",
            "Template Injection"
        ],
        "output_dir": "vuln_hunter_output",
        "cache_dir": ".vuln_hunter_cache",
        "save_intermediate_results": True,
        "ethical_mode": True,
        "exclude_organizations": [
            "government",
            "military",
            "defense"
        ],
        "respect_security_txt": True,
        "max_requests_per_repo": 100,
        "enable_caching": True,
        "cache_ttl_hours": 24,
        "max_workers": 10,
        "custom_patterns_file": None,
        "enable_learning": True,
        "pattern_confidence_threshold": 0.8
    }
    
    if filepath.suffix == '.json':
        with open(filepath, 'w') as f:
            json.dump(example_config, f, indent=2)
    elif filepath.suffix in ['.yml', '.yaml']:
        with open(filepath, 'w') as f:
            yaml.dump(example_config, f, default_flow_style=False)
    
    print(f"Example configuration file created at {filepath}")
    print("Remember to set OPENAI_API_KEY and GITHUB_TOKEN environment variables!")