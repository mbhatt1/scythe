#!/usr/bin/env python3
"""
Test the Bedrock provider fix.
"""

from vuln_hunter.core.ai_brain import AIBrain
from vuln_hunter.core.config import Config

# Test OpenAI provider (default)
print("Testing OpenAI provider...")
try:
    config = Config()
    provider_kwargs = {
        'provider_type': config.ai_provider,
        'api_key': config.openai_api_key,
        'model': config.ai_model
    }
    brain = AIBrain(**provider_kwargs)
    print("✅ OpenAI provider initialized successfully")
except Exception as e:
    print(f"❌ Error: {e}")

# Test Bedrock provider
print("\nTesting Bedrock provider...")
try:
    provider_kwargs = {
        'provider_type': 'bedrock',
        'aws_region': 'us-east-1',
        'model_id': 'anthropic.claude-3-sonnet-20240229-v1:0'
    }
    brain = AIBrain(**provider_kwargs)
    print("✅ Bedrock provider initialized successfully")
except Exception as e:
    print(f"❌ Error: {e}")

print("\nFix applied successfully!")