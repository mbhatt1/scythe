# VulnHunter Quick Start Guide

## Prerequisites

1. **Python 3.8+** installed
2. **OpenAI API Key** with GPT-4 access
3. **GitHub Personal Access Token** with `public_repo` scope

## Setup Steps

### 1. Load Environment Variables

If your tokens are in `.bashrc`, source it first:

```bash
source ~/.bashrc
```

### 2. Install Dependencies

```bash
# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install requirements
pip install -r requirements.txt
```

### 3. Verify Environment Variables

```bash
# Check if tokens are loaded
echo $OPENAI_API_KEY  # Should show your key (or partial)
echo $GITHUB_TOKEN    # Should show your token (or partial)
```

### 4. Run Your First Scan

```bash
# Basic scan for SQL injection in Python code
python3 vuln_hunter_main.py --types "SQL Injection" --languages Python

# Multiple vulnerability types
python3 vuln_hunter_main.py --types "SQL Injection" XSS "Command Injection" --languages Python JavaScript

# Quick test scan (limited scope)
python3 vuln_hunter_main.py --types XSS --languages JavaScript --max-repos 10 --duration 1
```

## Common Commands

```bash
# Show help
python3 vuln_hunter_main.py --help

# Generate config file
python3 vuln_hunter_main.py --generate-config

# Run with config
python3 vuln_hunter_main.py --config vuln_hunter_config.yaml

# Verbose mode for debugging
python3 vuln_hunter_main.py --types XSS --languages Python -v

# Dry run to check configuration
python3 vuln_hunter_main.py --types XSS --languages Python --dry-run
```

## Using AWS Bedrock (Alternative to OpenAI)

VulnHunter supports AWS Bedrock as an alternative AI provider:

```bash
# Basic scan using Bedrock
python3 vuln_hunter_main.py --provider bedrock --types "SQL Injection" --languages Python

# Use a specific Bedrock model
python3 vuln_hunter_main.py --provider bedrock --model anthropic.claude-3-haiku-20240307-v1:0 --types XSS

# Specify AWS region
python3 vuln_hunter_main.py --provider bedrock --aws-region eu-west-1 --types "Command Injection"
```

For detailed Bedrock setup instructions, see [BEDROCK_SETUP.md](BEDROCK_SETUP.md).

## Output

Results will be saved in:
- `vuln_hunter_output/reports/` - Markdown and JSON reports
- `vuln_hunter_output/candidates/` - Individual vulnerability findings
- `vuln_hunter_output/patterns/` - Learned patterns

## Tips

1. **Start Small**: Begin with focused scans (single vuln type, one language)
2. **Monitor Progress**: Use `-v` flag for verbose output
3. **Check Logs**: See `logs/vuln_hunter.log` for detailed information
4. **API Limits**: Be mindful of GitHub API rate limits (5000/hour)

## Troubleshooting

### OpenAI API Error
If you get OpenAI API errors, ensure:
- Your API key has GPT-4 access
- You have sufficient credits
- The key is correctly set in environment

### GitHub Rate Limiting
If you hit rate limits:
- The agent will automatically wait
- Consider using `--max-repos` to limit scope
- Check your token has proper permissions

### No Results Found
- Try broader search terms
- Increase `--max-repos` or `--duration`
- Check logs for any errors