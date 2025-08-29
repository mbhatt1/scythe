# VulnHunter - AI-Powered Vulnerability Mining Agent

An entirely AI-driven security vulnerability discovery system that autonomously mines GitHub repositories at global scale using advanced AI models (OpenAI GPT-4 or AWS Bedrock).

## Overview

VulnHunter is a production-grade vulnerability mining agent that leverages AI for:
- **Intelligent Query Generation**: AI generates optimized search queries
- **Code Analysis**: Deep learning models analyze code for security vulnerabilities  
- **Pattern Learning**: System learns from discoveries to improve detection
- **Autonomous Decision Making**: All vulnerability identification is AI-driven
- **Ethical Constraints**: Built-in safety measures and responsible disclosure

## Features

- 🤖 **100% AI-Driven Analysis** - Uses GPT-4 or Claude for all vulnerability detection
- 🌍 **Global Scale Mining** - Scans thousands of repositories efficiently
- 🎯 **Smart Targeting** - AI optimizes search queries for maximum effectiveness
- 📊 **Comprehensive Reports** - Detailed markdown reports with remediation advice
- 🛡️ **Ethical by Design** - Respects security.txt, excludes sensitive organizations
- 🔄 **Continuous Learning** - AI learns patterns from discoveries
- ⚡ **Async Architecture** - High-performance concurrent scanning
- 🔌 **Multi-Provider Support** - Works with OpenAI or AWS Bedrock

## Supported Vulnerability Types

- SQL Injection (CWE-89)
- Cross-Site Scripting (XSS) (CWE-79)
- Command Injection (CWE-77)
- Path Traversal (CWE-22)
- Insecure Deserialization (CWE-502)
- XML External Entity (XXE) (CWE-611)
- Server-Side Request Forgery (SSRF) (CWE-918)
- Authentication Bypass (CWE-287)
- Cryptographic Weaknesses (CWE-326)
- Race Conditions (CWE-362)
- Buffer Overflow (CWE-120)
- And many more...

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/vulnhunter.git
cd vulnhunter

# Install dependencies
pip install -r requirements.txt

# Set up environment variables
# For OpenAI:
export OPENAI_API_KEY="your-openai-api-key"

# For AWS Bedrock (optional):
export AWS_ACCESS_KEY_ID="your-aws-access-key"
export AWS_SECRET_ACCESS_KEY="your-aws-secret-key"
export AWS_REGION="us-east-1"
export GITHUB_TOKEN="your-github-token"
```

## Quick Start

```bash
# Basic scan for SQL injection in Python code
python vuln_hunter_main.py --types "SQL Injection" --languages Python

# Comprehensive scan with multiple vulnerability types
python vuln_hunter_main.py --types "SQL Injection" XSS "Command Injection" --languages Python JavaScript

# Generate configuration file
python vuln_hunter_main.py --generate-config

# Run with custom configuration
python vuln_hunter_main.py --config vuln_hunter_config.yaml
```

## Configuration

Create a configuration file to customize the agent:

```yaml
# vuln_hunter_config.yaml
ai_model: "gpt-5-mini"
min_confidence_threshold: 0.7
max_search_queries: 100
repos_per_query: 50

target_languages:
  - Python
  - JavaScript
  - Java

target_vulnerability_types:
  - SQL Injection
  - XSS
  - Command Injection
  - Path Traversal

ethical_mode: true
exclude_organizations:
  - government
  - military
  - defense
```

## Usage Examples

### Target Specific Organization
```bash
python vuln_hunter_main.py --org apache --types XSS --max-repos 100
```

### Long-Running Deep Scan
```bash
python vuln_hunter_main.py --duration 48 --types all --languages all
```

### High-Confidence Only
```bash
python vuln_hunter_main.py --confidence 0.9 --types "SQL Injection" "Command Injection"
```

## Output

VulnHunter generates comprehensive reports in the output directory:

```
vuln_hunter_output/
├── reports/
│   ├── vulnerability_report_20240829_120000.md
│   └── vulnerability_report_20240829_120000.json
├── candidates/
│   └── [individual vulnerability files]
├── patterns/
│   └── learned_patterns_20240829_120000.json
└── agent_state.json
```

### Sample Report

The markdown report includes:
- Executive summary with risk assessment
- Vulnerability statistics by severity and type
- Detailed findings with code snippets
- AI-generated remediation recommendations
- Repository-level summaries

## Ethical Considerations

VulnHunter implements several ethical safeguards:

1. **Respects security.txt** - Honors do-not-scan requests
2. **Organization Exclusions** - Avoids sensitive organizations
3. **Rate Limiting** - Prevents API abuse
4. **Responsible Disclosure** - Does not publish exploits
5. **Educational Purpose** - Designed for security improvement

## Architecture

```
VulnHunter/
├── core/
│   ├── agent.py          # Main orchestration agent
│   ├── ai_brain.py       # AI decision engine
│   └── config.py         # Configuration management
├── mining/
│   └── github_miner.py   # GitHub repository mining
├── reporting/
│   └── report_generator.py # AI-powered report generation
└── cli.py                # Command-line interface
```

## Requirements

- Python 3.8+
- OpenAI API key (GPT-4 access recommended)
- GitHub personal access token
- 8GB+ RAM for optimal performance

## Performance

- Analyzes 100-500 repositories per hour
- Processes 1000+ files per hour
- AI makes intelligent decisions to prioritize high-risk code
- Learns patterns to improve detection over time

## Limitations

- Static analysis only (no runtime testing)
- Requires code to be publicly accessible
- Detection accuracy depends on AI model quality
- API rate limits may affect scan speed

## Contributing

Contributions are welcome! Please ensure:
- Code follows Python best practices
- Ethical constraints are maintained
- Tests are included for new features
- Documentation is updated

## License

MIT License - See LICENSE file for details

## Disclaimer

This tool is for educational and security improvement purposes only. Users are responsible for:
- Obtaining proper authorization before scanning
- Respecting intellectual property rights
- Following responsible disclosure practices
- Complying with all applicable laws

## Support

- Issues: GitHub Issues
- Documentation: Wiki
- Security: security@vulnhunter.ai

---

**Note**: VulnHunter is an AI-driven tool. All findings should be manually verified before taking action. The tool's effectiveness depends on the quality of the AI model and available data.