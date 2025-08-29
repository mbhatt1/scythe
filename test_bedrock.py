#!/usr/bin/env python3
"""
Test script for AWS Bedrock provider integration.
"""

import asyncio
import os
from vuln_hunter.core.ai_providers import BedrockProvider

async def test_bedrock():
    """Test Bedrock provider functionality."""
    # Create Bedrock provider
    provider = BedrockProvider(
        aws_region=os.getenv("AWS_REGION", "us-east-1"),
        model_id="anthropic.claude-3-sonnet-20240229-v1:0"
    )
    
    # Validate configuration
    if not provider.validate_config():
        print("❌ Bedrock configuration is invalid. Please check AWS credentials.")
        return
    
    print("✅ Bedrock configuration is valid")
    
    # Test a simple completion
    messages = [
        {"role": "system", "content": "You are a security expert analyzing code."},
        {"role": "user", "content": "What are the main types of SQL injection vulnerabilities?"}
    ]
    
    try:
        print("\n🔄 Testing Bedrock completion...")
        response = await provider.chat_completion(messages,  max_tokens=200)
        print(f"\n✅ Bedrock response:\n{response}")
    except Exception as e:
        print(f"\n❌ Bedrock test failed: {e}")

if __name__ == "__main__":
    asyncio.run(test_bedrock())