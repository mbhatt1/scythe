#!/bin/bash

# VulnHunter Setup Script
# This script helps set up the VulnHunter environment

echo "======================================"
echo "   VulnHunter Setup Script v1.0"
echo "======================================"
echo ""

# Check Python version
python_version=$(python3 --version 2>&1)
if [[ $? -ne 0 ]]; then
    echo "Error: Python 3 is not installed"
    echo "Please install Python 3.8 or higher"
    exit 1
fi

echo "✓ Found $python_version"

# Create virtual environment
echo ""
echo "Creating virtual environment..."
python3 -m venv venv
if [[ $? -ne 0 ]]; then
    echo "Error: Failed to create virtual environment"
    exit 1
fi

# Activate virtual environment
source venv/bin/activate

echo "✓ Virtual environment created"

# Install dependencies
echo ""
echo "Installing dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

if [[ $? -ne 0 ]]; then
    echo "Error: Failed to install dependencies"
    exit 1
fi

echo "✓ Dependencies installed"

# Create necessary directories
echo ""
echo "Creating directories..."
mkdir -p logs
mkdir -p vuln_hunter_output/reports
mkdir -p vuln_hunter_output/candidates
mkdir -p vuln_hunter_output/patterns

echo "✓ Directories created"

# Check for API keys
echo ""
echo "Checking API keys..."

if [ -z "$OPENAI_API_KEY" ]; then
    echo ""
    echo "⚠️  OPENAI_API_KEY not found in environment"
    echo "   Get your API key from: https://platform.openai.com/api-keys"
    echo "   Then run: export OPENAI_API_KEY='your-key-here'"
fi

if [ -z "$GITHUB_TOKEN" ]; then
    echo ""
    echo "⚠️  GITHUB_TOKEN not found in environment"
    echo "   Create a token at: https://github.com/settings/tokens"
    echo "   Required scopes: public_repo"
    echo "   Then run: export GITHUB_TOKEN='your-token-here'"
fi

# Create example .env file
if [ ! -f .env ]; then
    echo ""
    echo "Creating example .env file..."
    cat > .env << EOF
# VulnHunter Environment Variables
# Copy this to .env and fill in your values

OPENAI_API_KEY=your-openai-api-key-here
GITHUB_TOKEN=your-github-token-here
EOF
    echo "✓ Created .env file (remember to add your API keys)"
fi

# Make main script executable
chmod +x vuln_hunter_main.py

echo ""
echo "======================================"
echo "   Setup Complete!"
echo "======================================"
echo ""
echo "Next steps:"
echo "1. Set your API keys:"
echo "   export OPENAI_API_KEY='your-key'"
echo "   export GITHUB_TOKEN='your-token'"
echo ""
echo "2. Activate the virtual environment:"
echo "   source venv/bin/activate"
echo ""
echo "3. Run VulnHunter:"
echo "   python vuln_hunter_main.py --help"
echo ""
echo "Example scan:"
echo "   python vuln_hunter_main.py --types 'SQL Injection' --languages Python"
echo ""