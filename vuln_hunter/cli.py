#!/usr/bin/env python3
"""
VulnHunter CLI - Command-line interface for the AI-powered vulnerability mining agent.
"""

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import List, Optional
import json

from .core.agent import VulnerabilityMiningAgent
from .core.config import Config, create_example_config_file


def setup_logging(verbose: bool = False):
    """Configure logging for the application."""
    level = logging.DEBUG if verbose else logging.INFO
    
    # Create logs directory
    logs_dir = Path("logs")
    logs_dir.mkdir(exist_ok=True)
    
    # Configure logging format
    log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(logging.Formatter(log_format))
    
    # File handler
    file_handler = logging.FileHandler(logs_dir / 'vuln_hunter.log')
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(logging.Formatter(log_format))
    
    # Configure root logger
    logging.basicConfig(
        level=logging.DEBUG,
        handlers=[console_handler, file_handler]
    )
    
    # Reduce noise from some libraries
    logging.getLogger('urllib3').setLevel(logging.WARNING)
    logging.getLogger('aiohttp').setLevel(logging.WARNING)


def create_parser() -> argparse.ArgumentParser:
    """Create and configure argument parser."""
    parser = argparse.ArgumentParser(
        description='VulnHunter - AI-powered vulnerability mining at global scale',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic scan for SQL injection vulnerabilities in Python
  vuln_hunter --types "SQL Injection" --languages Python

  # Comprehensive scan with custom config
  vuln_hunter --config config.yaml --duration 12

  # Generate example config file
  vuln_hunter --generate-config

  # Scan specific organization (requires appropriate permissions)
  vuln_hunter --org apache --types XSS --max-repos 50

Environment Variables:
  GITHUB_TOKEN      GitHub personal access token (required)
  OPENAI_API_KEY    OpenAI API key (required when using OpenAI provider)
  AWS_REGION        AWS region for Bedrock (default: us-east-1)
  AWS_ACCESS_KEY_ID AWS access key (required when using Bedrock)
  AWS_SECRET_ACCESS_KEY AWS secret key (required when using Bedrock)
        """
    )
    
    # Mode selection
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        '--scan', 
        action='store_true',
        default=True,
        help='Run vulnerability scan (default mode)'
    )
    mode_group.add_argument(
        '--generate-config',
        action='store_true',
        help='Generate example configuration file'
    )
    
    # Configuration
    parser.add_argument(
        '-c', '--config',
        type=Path,
        help='Path to configuration file (YAML or JSON)'
    )
    
    # Target selection
    target_group = parser.add_argument_group('Target Selection')
    target_group.add_argument(
        '-t', '--types',
        nargs='+',
        help='Vulnerability types to search for (e.g., "SQL Injection" XSS "Command Injection")'
    )
    target_group.add_argument(
        '-l', '--languages',
        nargs='+',
        help='Programming languages to target (e.g., Python JavaScript Java)'
    )
    target_group.add_argument(
        '--org',
        help='Target specific GitHub organization'
    )
    target_group.add_argument(
        '--target-mode',
        choices=['bounty', 'critical', 'fresh', 'popular', 'supply-chain'],
        help='Smart targeting mode: bounty (bug bounty programs), critical (auth/payment code), '
             'fresh (recently updated), popular (high-impact), supply-chain (packages/libraries)'
    )
    
    # Scan parameters
    scan_group = parser.add_argument_group('Scan Parameters')
    scan_group.add_argument(
        '-d', '--duration',
        type=int,
        default=24,
        help='Maximum scan duration in hours (default: 24)'
    )
    scan_group.add_argument(
        '--max-repos',
        type=int,
        help='Maximum repositories to analyze'
    )
    scan_group.add_argument(
        '--max-queries',
        type=int,
        help='Maximum search queries to generate'
    )
    scan_group.add_argument(
        '--confidence',
        type=float,
        help='Minimum confidence threshold (0-1)'
    )
    
    # AI Provider options
    ai_group = parser.add_argument_group('AI Provider Options')
    ai_group.add_argument(
        '--provider',
        choices=['openai', 'bedrock'],
        default='openai',
        help='AI provider to use (default: openai)'
    )
    ai_group.add_argument(
        '--model',
        help='Model to use (e.g., gpt-4-turbo-preview for OpenAI, anthropic.claude-3-sonnet-20240229-v1:0 for Bedrock)'
    )
    ai_group.add_argument(
        '--aws-region',
        help='AWS region for Bedrock (default: us-east-1)'
    )
    
    # Output options
    output_group = parser.add_argument_group('Output Options')
    output_group.add_argument(
        '-o', '--output',
        type=Path,
        help='Output directory for results'
    )
    output_group.add_argument(
        '--no-report',
        action='store_true',
        help='Skip report generation'
    )
    
    # Safety and ethics
    safety_group = parser.add_argument_group('Safety and Ethics')
    safety_group.add_argument(
        '--no-ethical-mode',
        action='store_true',
        help='Disable ethical constraints (use with caution)'
    )
    safety_group.add_argument(
        '--exclude-orgs',
        nargs='+',
        help='Additional organizations to exclude'
    )
    
    # Operational
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose logging'
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Show configuration without running scan'
    )
    parser.add_argument(
        '--version',
        action='version',
        version='VulnHunter v1.0.0'
    )
    
    return parser


async def run_scan(config: Config, args: argparse.Namespace):
    """Run the vulnerability scan with given configuration."""
    # Override config with command-line arguments
    if args.types:
        config.target_vulnerability_types = args.types
    if args.languages:
        config.target_languages = args.languages
    if args.output:
        config.output_dir = args.output
    if args.max_repos:
        config.repos_per_query = args.max_repos
    if args.max_queries:
        config.max_search_queries = args.max_queries
    if args.confidence:
        config.min_confidence_threshold = args.confidence
    if args.exclude_orgs:
        config.exclude_organizations.extend(args.exclude_orgs)
    if args.no_ethical_mode:
        config.ethical_mode = False
    
    # Override AI provider settings
    if args.provider:
        config.ai_provider = args.provider
    if args.model:
        if args.provider == 'openai':
            config.ai_model = args.model
        else:
            config.bedrock_model_id = args.model
    if args.aws_region:
        config.aws_region = args.aws_region
    
    # Show configuration
    print("\n=== VulnHunter Configuration ===")
    print(f"AI Provider: {config.ai_provider.upper()}")
    if config.ai_provider == 'openai':
        print(f"Model: {config.ai_model}")
    else:
        print(f"Model: {config.bedrock_model_id}")
        print(f"AWS Region: {config.aws_region}")
    print(f"Target Languages: {', '.join(config.target_languages)}")
    print(f"Target Vulnerabilities: {', '.join(config.target_vulnerability_types[:5])}{'...' if len(config.target_vulnerability_types) > 5 else ''}")
    if args.target_mode:
        print(f"Target Mode: {args.target_mode.upper()} - ", end='')
        mode_descriptions = {
            'bounty': 'Bug bounty programs',
            'critical': 'Critical auth/payment code',
            'fresh': 'Recently updated code',
            'popular': 'High-impact projects',
            'supply-chain': 'Packages and libraries'
        }
        print(mode_descriptions.get(args.target_mode, ''))
    print(f"Output Directory: {config.output_dir}")
    print(f"Ethical Mode: {'Enabled' if config.ethical_mode else 'Disabled'}")
    print(f"Max Duration: {args.duration} hours")
    print("================================\n")
    
    if args.dry_run:
        print("Dry run mode - configuration shown above. Exiting.")
        return
    
    # Confirm before starting
    if not args.no_ethical_mode:
        response = input("This tool will scan public GitHub repositories for vulnerabilities. Continue? [y/N]: ")
        if response.lower() != 'y':
            print("Scan cancelled.")
            return
    
    print("\nStarting vulnerability scan...")
    
    # Create and run agent
    agent = VulnerabilityMiningAgent(config)
    
    try:
        await agent.run(
            target_vuln_types=config.target_vulnerability_types,
            target_languages=config.target_languages,
            max_duration_hours=args.duration,
            target_mode=args.target_mode
        )
        
        print(f"\n✓ Scan completed successfully!")
        print(f"  Found {agent.stats['vulnerabilities_found']} vulnerabilities")
        print(f"  Reports saved to: {config.output_dir}/reports/")
        
    except KeyboardInterrupt:
        print("\n\nScan interrupted by user. Saving progress...")
        agent._save_agent_state()
        print("Progress saved. You can resume later.")
    except Exception as e:
        logging.error(f"Scan failed: {e}", exc_info=True)
        print(f"\n✗ Scan failed: {e}")
        sys.exit(1)


def main():
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.verbose)
    
    # Handle config generation
    if args.generate_config:
        config_path = Path("vuln_hunter_config.yaml")
        create_example_config_file(config_path)
        print(f"✓ Example configuration saved to: {config_path}")
        print("\nNext steps:")
        print("1. Set environment variables:")
        print("   export OPENAI_API_KEY='your-key-here'")
        print("   export GITHUB_TOKEN='your-token-here'")
        print("2. Edit the config file as needed")
        print("3. Run: vuln_hunter --config vuln_hunter_config.yaml")
        return
    
    # Check required environment variables
    if not os.getenv("OPENAI_API_KEY"):
        print("Error: OPENAI_API_KEY environment variable not set")
        print("Get your API key from: https://platform.openai.com/api-keys")
        sys.exit(1)
    
    if not os.getenv("GITHUB_TOKEN"):
        print("Error: GITHUB_TOKEN environment variable not set")
        print("Create a token at: https://github.com/settings/tokens")
        print("Required scopes: public_repo")
        sys.exit(1)
    
    # Load or create configuration
    if args.config:
        if not args.config.exists():
            print(f"Error: Configuration file not found: {args.config}")
            sys.exit(1)
        try:
            config = Config.from_file(args.config)
            logging.info(f"Loaded configuration from {args.config}")
        except Exception as e:
            print(f"Error loading configuration: {e}")
            sys.exit(1)
    else:
        config = Config()
        logging.info("Using default configuration")
    
    # Handle organization-specific scan
    if args.org:
        # Modify search queries to target specific org
        print(f"Targeting organization: {args.org}")
        # This will be handled by the agent's query generation
    
    # Run the scan
    try:
        asyncio.run(run_scan(config, args))
    except KeyboardInterrupt:
        print("\nExiting...")
        sys.exit(0)
    except Exception as e:
        logging.error(f"Fatal error: {e}", exc_info=True)
        print(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()