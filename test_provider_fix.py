#!/usr/bin/env python3
"""
Test the provider initialization fix.
"""

import os
os.environ['OPENAI_API_KEY'] = 'test-key'
os.environ['GITHUB_TOKEN'] = 'test-token'

from vuln_hunter.core.config import Config
from vuln_hunter.core.agent import VulnerabilityMiningAgent

try:
    # Create config
    config = Config()
    print(f"Config created with AI provider: {config.ai_provider}")
    
    # Create agent
    agent = VulnerabilityMiningAgent(config)
    print("✅ Agent initialized successfully!")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()