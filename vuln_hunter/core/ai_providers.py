"""
AI Provider abstraction layer - supports multiple LLM providers.
Currently supports OpenAI and AWS Bedrock.
"""

import logging
import json
from typing import List, Dict, Any, Optional
from abc import ABC, abstractmethod
import os

logger = logging.getLogger(__name__)


class AIProvider(ABC):
    """Abstract base class for AI providers."""
    
    @abstractmethod
    async def chat_completion(self, messages: List[Dict[str, str]],
                            temperature: float = 0.1,
                            max_completion_tokens: int = 4000) -> str:
        """Make a chat completion request."""
        pass
    
    @abstractmethod
    async def batch_chat_completion(self, requests: List[Dict[str, Any]],
                                  temperature: float = 0.1,
                                  max_completion_tokens: int = 4000) -> List[str]:
        """Make batch chat completion requests."""
        pass
    
    @abstractmethod
    def validate_config(self) -> bool:
        """Validate provider configuration."""
        pass


class OpenAIProvider(AIProvider):
    """OpenAI GPT provider implementation."""
    
    def __init__(self, api_key: str, model: str = "gpt-4-turbo-preview"):
        from openai import OpenAI
        self.api_key = api_key
        self.model = model
        self.client = OpenAI(api_key=api_key)
        
    async def chat_completion(self, messages: List[Dict[str, str]],
                            temperature: float = 0.1,
                            max_completion_tokens: int = 4000) -> str:
        """Make OpenAI chat completion request."""
        try:
            # Use appropriate parameter based on model
            completion_params = {
                'model': self.model,
                'messages': messages,
            }
            
            # Don't include temperature for gpt-5 models - they only support default
            if 'gpt-5' not in self.model:
                completion_params['temperature'] = temperature
            
            # All current models use max_completion_tokens
            completion_params['max_completion_tokens'] = max_completion_tokens
                
            response = self.client.chat.completions.create(**completion_params)
            return response.choices[0].message.content.strip()
        except Exception as e:
            logger.error(f"OpenAI API error: {e}")
            raise
    
    async def batch_chat_completion(self, requests: List[Dict[str, Any]],
                                  temperature: float = 0.1,
                                  max_completion_tokens: int = 4000) -> List[str]:
        """Make batch OpenAI chat completion requests."""
        try:
            import asyncio
            
            # Process in parallel with rate limiting
            batch_size = 5  # Process 5 requests at a time
            results = []
            
            for i in range(0, len(requests), batch_size):
                batch = requests[i:i + batch_size]
                
                # Create tasks for parallel execution
                tasks = []
                for req in batch:
                    messages = req.get('messages', [])
                    task = self.chat_completion(messages, temperature, max_completion_tokens)
                    tasks.append(task)
                
                # Execute batch in parallel
                batch_results = await asyncio.gather(*tasks, return_exceptions=True)
                
                # Process results
                for result in batch_results:
                    if isinstance(result, Exception):
                        logger.error(f"Batch request failed: {result}")
                        results.append("")  # Empty string for failed requests
                    else:
                        results.append(result)
                
                # Small delay between batches to avoid rate limits
                if i + batch_size < len(requests):
                    await asyncio.sleep(0.5)
            
            return results
            
        except Exception as e:
            logger.error(f"Batch OpenAI API error: {e}")
            raise
    
    def validate_config(self) -> bool:
        """Validate OpenAI configuration."""
        if not self.api_key:
            logger.error("OpenAI API key not configured")
            return False
        return True


class BedrockProvider(AIProvider):
    """AWS Bedrock provider implementation."""
    
    def __init__(self, aws_region: str = None, model_id: str = "anthropic.claude-3-sonnet-20240229-v1:0"):
        import boto3
        
        self.aws_region = aws_region or os.getenv("AWS_REGION", "us-east-1")
        self.model_id = model_id
        
        # Initialize Bedrock client
        self.bedrock = boto3.client(
            service_name='bedrock-runtime',
            region_name=self.aws_region
        )
        
    async def chat_completion(self, messages: List[Dict[str, str]], 
                            temperature: float = 0.1,
                            max_completion_tokens: int = 4000) -> str:
        """Make Bedrock chat completion request."""
        try:
            # Convert messages to Bedrock format
            # Handle different model formats (Claude vs Llama vs Titan)
            if "claude" in self.model_id.lower():
                return await self._claude_completion(messages, temperature, max_completion_tokens)
            elif "llama" in self.model_id.lower():
                return await self._llama_completion(messages, temperature, max_completion_tokens)
            else:
                raise ValueError(f"Unsupported Bedrock model: {self.model_id}")
                
        except Exception as e:
            logger.error(f"Bedrock API error: {e}")
            raise
    
    async def batch_chat_completion(self, requests: List[Dict[str, Any]],
                                  temperature: float = 0.1,
                                  max_completion_tokens: int = 4000) -> List[str]:
        """Make batch Bedrock chat completion requests."""
        try:
            import asyncio
            
            # Bedrock doesn't have native batch support, so we simulate it
            results = []
            
            for req in requests:
                messages = req.get('messages', [])
                try:
                    result = await self.chat_completion(messages, temperature, max_completion_tokens)
                    results.append(result)
                except Exception as e:
                    logger.error(f"Batch request failed: {e}")
                    results.append("")  # Empty string for failed requests
                
                # Small delay to avoid overwhelming the service
                await asyncio.sleep(0.1)
            
            return results
            
        except Exception as e:
            logger.error(f"Batch Bedrock API error: {e}")
            raise
    
    async def _claude_completion(self, messages: List[Dict[str, str]],
                               temperature: float, max_completion_tokens: int) -> str:
        """Claude model completion."""
        # Convert to Claude format
        prompt = self._convert_to_claude_prompt(messages)
        
        body = json.dumps({
            "prompt": prompt,
            "max_tokens_to_sample": max_completion_tokens,
            "temperature": temperature,
            "top_p": 0.9,
            "anthropic_version": "bedrock-2023-05-31"
        })
        
        response = self.bedrock.invoke_model(
            body=body,
            modelId=self.model_id,
            accept='application/json',
            contentType='application/json'
        )
        
        response_body = json.loads(response.get('body').read())
        return response_body.get('completion', '').strip()
    
    async def _llama_completion(self, messages: List[Dict[str, str]], 
                              temperature: float, max_completion_tokens: int) -> str:
        """Llama model completion."""
        # Convert to Llama format
        prompt = self._convert_to_llama_prompt(messages)
        
        body = json.dumps({
            "prompt": prompt,
            "max_gen_len": max_completion_tokens,
            "temperature": temperature,
            "top_p": 0.9
        })
        
        response = self.bedrock.invoke_model(
            body=body,
            modelId=self.model_id,
            accept='application/json',
            contentType='application/json'
        )
        
        response_body = json.loads(response.get('body').read())
        return response_body.get('generation', '').strip()
    
    def _convert_to_claude_prompt(self, messages: List[Dict[str, str]]) -> str:
        """Convert chat messages to Claude prompt format."""
        prompt = ""
        
        for msg in messages:
            if msg['role'] == 'system':
                prompt += f"\n\nHuman: {msg['content']}\n\nAssistant: I understand. "
            elif msg['role'] == 'user':
                prompt += f"\n\nHuman: {msg['content']}"
            elif msg['role'] == 'assistant':
                prompt += f"\n\nAssistant: {msg['content']}"
        
        # Claude expects the prompt to end with Assistant:
        if not prompt.endswith("Assistant:"):
            prompt += "\n\nAssistant:"
            
        return prompt
    
    def _convert_to_llama_prompt(self, messages: List[Dict[str, str]]) -> str:
        """Convert chat messages to Llama prompt format."""
        prompt = ""
        
        for msg in messages:
            if msg['role'] == 'system':
                prompt += f"<<SYS>>\n{msg['content']}\n<</SYS>>\n\n"
            elif msg['role'] == 'user':
                prompt += f"[INST] {msg['content']} [/INST]\n"
            elif msg['role'] == 'assistant':
                prompt += f"{msg['content']}\n"
                
        return prompt
    
    def validate_config(self) -> bool:
        """Validate AWS Bedrock configuration."""
        try:
            import boto3
            # Check AWS credentials
            session = boto3.Session()
            credentials = session.get_credentials()
            if not credentials:
                logger.error("AWS credentials not configured")
                return False
            return True
        except Exception as e:
            logger.error(f"AWS configuration error: {e}")
            return False


class AIProviderFactory:
    """Factory for creating AI providers."""
    
    @staticmethod
    def create_provider(provider_type: str, **kwargs) -> AIProvider:
        """Create an AI provider instance."""
        if provider_type.lower() == "openai":
            api_key = kwargs.get('api_key') or os.getenv("OPENAI_API_KEY")
            model = kwargs.get('model', 'gpt-4-turbo-preview')
            return OpenAIProvider(api_key=api_key, model=model)
            
        elif provider_type.lower() == "bedrock":
            aws_region = kwargs.get('aws_region') or os.getenv("AWS_REGION", "us-east-1")
            model_id = kwargs.get('model_id', 'anthropic.claude-3-sonnet-20240229-v1:0')
            return BedrockProvider(aws_region=aws_region, model_id=model_id)
            
        else:
            raise ValueError(f"Unsupported AI provider: {provider_type}")