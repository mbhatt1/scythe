"""
AI Brain: The core intelligence module that drives all vulnerability mining decisions.
Uses OpenAI's GPT models for advanced pattern recognition and autonomous decision-making.
"""

import json
import logging
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime
import asyncio
from concurrent.futures import ThreadPoolExecutor
from tenacity import retry, stop_after_attempt, wait_exponential
from .ai_providers import AIProvider, AIProviderFactory

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityPattern:
    """Represents an AI-discovered vulnerability pattern."""
    pattern_id: str
    name: str
    description: str
    severity: str  # critical, high, medium, low
    confidence: float  # 0-1
    detection_logic: str
    example_code: str
    exploitation_vector: Optional[str] = None
    cwe_ids: List[str] = None
    discovered_at: datetime = None


@dataclass
class AnalysisResult:
    """Result from AI vulnerability analysis."""
    is_vulnerable: bool
    confidence: float
    vulnerability_types: List[str]
    severity: str
    explanation: str
    remediation_suggestions: List[str]
    affected_lines: List[Tuple[int, int]]  # start, end line tuples
    risk_score: float  # 0-100


class AIBrain:
    """
    The AI brain that powers autonomous vulnerability discovery.
    Uses GPT-4 for sophisticated code analysis and pattern recognition.
    """
    
    def __init__(self, provider: AIProvider = None, **provider_kwargs):
        """
        Initialize AI Brain with specified provider.
        
        Args:
            provider: AIProvider instance (optional, will create from kwargs if not provided)
            provider_kwargs: Arguments for creating provider (provider_type, api_key, model, etc.)
        """
        if provider:
            self.provider = provider
        else:
            # Create provider from kwargs
            provider_type = provider_kwargs.pop('provider_type', 'openai')
            self.provider = AIProviderFactory.create_provider(provider_type, **provider_kwargs)
        
        self.learned_patterns: List[VulnerabilityPattern] = []
        self.analysis_cache = {}
        self.executor = ThreadPoolExecutor(max_workers=10)
        
        # System prompts for different AI tasks
        self.prompts = {
            "vulnerability_discovery": self._get_vuln_discovery_prompt(),
            "code_analysis": self._get_code_analysis_prompt(),
            "pattern_generation": self._get_pattern_generation_prompt(),
            "query_optimization": self._get_query_optimization_prompt(),
            "report_generation": self._get_report_generation_prompt(),
        }
    
    def _get_vuln_discovery_prompt(self) -> str:
        """System prompt for vulnerability discovery."""
        return """You are an elite security researcher with deep expertise in finding vulnerabilities.
        Your task is to analyze code and identify security vulnerabilities with high precision.
        
        Focus on:
        1. Input validation vulnerabilities (XSS, SQLi, command injection, etc.)
        2. Authentication and authorization flaws
        3. Cryptographic weaknesses
        4. Path traversal and file inclusion vulnerabilities
        5. Deserialization vulnerabilities
        6. Race conditions and TOCTOU bugs
        7. Memory safety issues (buffer overflows, use-after-free)
        8. Business logic flaws
        9. API security issues
        10. Supply chain vulnerabilities
        
        For each finding, provide:
        - Vulnerability type and CWE ID
        - Severity (critical/high/medium/low)
        - Confidence score (0-1)
        - Exact location in code
        - Proof of concept if applicable
        - Remediation advice
        
        Be precise and avoid false positives. Only report actual vulnerabilities."""
    
    def _get_code_analysis_prompt(self) -> str:
        """System prompt for deep code analysis."""
        return """You are a code analysis expert specializing in security.
        Analyze the provided code for:
        1. Data flow from sources to sinks
        2. Security control presence and effectiveness
        3. Dangerous function usage
        4. Input sanitization and validation
        5. Authentication/authorization checks
        6. Cryptographic implementations
        7. Error handling and information disclosure
        8. Third-party dependencies and their risks
        
        Provide structured analysis with clear vulnerability indicators."""
    
    def _get_pattern_generation_prompt(self) -> str:
        """System prompt for generating new vulnerability patterns."""
        return """You are a vulnerability pattern designer.
        Based on discovered vulnerabilities, create reusable detection patterns that can find similar issues.
        
        Each pattern should include:
        1. Pattern name and unique ID
        2. Detection logic (regex, AST patterns, or semantic rules)
        3. False positive reduction strategies
        4. Example vulnerable and secure code
        5. Severity classification rules
        6. Related CWE IDs
        
        Make patterns specific enough to avoid false positives but general enough to catch variants."""
    
    def _get_query_optimization_prompt(self) -> str:
        """System prompt for optimizing search queries."""
        return """You are a search optimization expert for finding vulnerable code at scale.
        
        Generate effective GitHub search queries that:
        1. Target repositories likely to contain vulnerabilities
        2. Focus on specific vulnerability classes
        3. Use advanced search operators effectively
        4. Balance precision and recall
        5. Avoid rate limiting by being strategic
        
        Consider language-specific patterns, framework indicators, and common vulnerability locations."""
    
    def _get_report_generation_prompt(self) -> str:
        """System prompt for generating vulnerability reports."""
        return """You are a security report writer creating actionable vulnerability reports.
        
        Your reports should:
        1. Clearly explain the vulnerability and its impact
        2. Provide proof-of-concept when appropriate
        3. Include remediation steps with code examples
        4. Assess business risk and exploitability
        5. Reference relevant security standards (CWE, OWASP)
        6. Be accessible to both developers and management
        
        Structure reports for maximum clarity and actionability."""
    
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=4, max=10))
    async def analyze_code_for_vulnerabilities(self, code: str, context: Dict[str, Any]) -> AnalysisResult:
        """
        Analyze code for vulnerabilities using AI.
        
        Args:
            code: The code to analyze
            context: Additional context (file path, language, framework, etc.)
            
        Returns:
            AnalysisResult with vulnerability findings
        """
        try:
            # Check cache first
            cache_key = f"{hash(code)}_{hash(str(context))}"
            if cache_key in self.analysis_cache:
                return self.analysis_cache[cache_key]
            
            # Prepare the analysis request
            messages = [
                {"role": "system", "content": self.prompts["code_analysis"]},
                {"role": "user", "content": f"""Analyze this code for security vulnerabilities:

File: {context.get('file_path', 'unknown')}
Language: {context.get('language', 'unknown')}
Framework: {context.get('framework', 'unknown')}

Code:
```{context.get('language', '')}
{code}
```

Provide your analysis in JSON format with this structure:
{{
    "is_vulnerable": boolean,
    "confidence": float (0-1),
    "vulnerability_types": [list of vulnerability names],
    "severity": "critical|high|medium|low",
    "explanation": "detailed explanation",
    "remediation_suggestions": [list of fixes],
    "affected_lines": [[start, end], ...],
    "risk_score": float (0-100)
}}"""}
            ]
            
            response = await self._async_openai_call(messages)
            result_json = json.loads(response)
            
            result = AnalysisResult(
                is_vulnerable=result_json["is_vulnerable"],
                confidence=result_json["confidence"],
                vulnerability_types=result_json["vulnerability_types"],
                severity=result_json["severity"],
                explanation=result_json["explanation"],
                remediation_suggestions=result_json["remediation_suggestions"],
                affected_lines=[tuple(line) for line in result_json["affected_lines"]],
                risk_score=result_json["risk_score"]
            )
            
            # Cache the result
            self.analysis_cache[cache_key] = result
            
            return result
            
        except Exception as e:
            logger.error(f"Error analyzing code: {e}")
            # Return safe default
            return AnalysisResult(
                is_vulnerable=False,
                confidence=0.0,
                vulnerability_types=[],
                severity="low",
                explanation=f"Analysis failed: {str(e)}",
                remediation_suggestions=[],
                affected_lines=[],
                risk_score=0.0
            )
    
    async def batch_analyze_code(self, code_files: List[Dict[str, Any]],
                               batch_size: int = 5) -> List[AnalysisResult]:
        """
        Analyze multiple code files for vulnerabilities in batch.
        
        Args:
            code_files: List of dicts with 'code' and 'context' keys
            batch_size: Number of files to analyze in parallel
            
        Returns:
            List of AnalysisResult objects
        """
        results = []
        
        # Prepare batch requests
        requests = []
        for file_data in code_files:
            code = file_data.get('code', '')
            context = file_data.get('context', {})
            
            # Check cache first
            cache_key = f"{hash(code)}_{hash(str(context))}"
            if cache_key in self.analysis_cache:
                results.append(self.analysis_cache[cache_key])
                continue
            
            messages = [
                {"role": "system", "content": self.prompts["code_analysis"]},
                {"role": "user", "content": f"""Analyze this code for security vulnerabilities:

File: {context.get('file_path', 'unknown')}
Language: {context.get('language', 'unknown')}
Framework: {context.get('framework', 'unknown')}

Code:
```{context.get('language', '')}
{code}
```

Provide your analysis in JSON format with this structure:
{{
    "is_vulnerable": boolean,
    "confidence": float (0-1),
    "vulnerability_types": [list of vulnerability names],
    "severity": "critical|high|medium|low",
    "explanation": "detailed explanation",
    "remediation_suggestions": [list of fixes],
    "affected_lines": [[start, end], ...],
    "risk_score": float (0-100)
}}"""}
            ]
            
            requests.append({
                'messages': messages,
                'cache_key': cache_key,
                'file_index': len(results)
            })
            results.append(None)  # Placeholder
        
        if not requests:
            return results  # All cached
        
        try:
            # Batch process requests
            responses = await self.provider.batch_chat_completion(requests)
            
            # Process responses
            for i, (request, response) in enumerate(zip(requests, responses)):
                file_index = request['file_index']
                cache_key = request['cache_key']
                
                if not response:
                    # Failed request, use safe default
                    result = AnalysisResult(
                        is_vulnerable=False,
                        confidence=0.0,
                        vulnerability_types=[],
                        severity="low",
                        explanation="Batch analysis failed",
                        remediation_suggestions=[],
                        affected_lines=[],
                        risk_score=0.0
                    )
                else:
                    # Parse response
                    try:
                        # Handle potential JSON parsing issues
                        if "```json" in response:
                            start = response.find("```json") + 7
                            end = response.find("```", start)
                            response = response[start:end].strip()
                        elif "```" in response:
                            start = response.find("```") + 3
                            end = response.find("```", start)
                            response = response[start:end].strip()
                        
                        result_json = json.loads(response)
                        
                        result = AnalysisResult(
                            is_vulnerable=result_json.get("is_vulnerable", False),
                            confidence=result_json.get("confidence", 0.0),
                            vulnerability_types=result_json.get("vulnerability_types", []),
                            severity=result_json.get("severity", "low"),
                            explanation=result_json.get("explanation", "Analysis completed"),
                            remediation_suggestions=result_json.get("remediation_suggestions", []),
                            affected_lines=[tuple(line) for line in result_json.get("affected_lines", [])],
                            risk_score=result_json.get("risk_score", 0.0)
                        )
                        
                        # Cache the result
                        self.analysis_cache[cache_key] = result
                        
                    except (json.JSONDecodeError, KeyError) as e:
                        logger.error(f"Failed to parse batch analysis response: {e}")
                        result = AnalysisResult(
                            is_vulnerable=False,
                            confidence=0.0,
                            vulnerability_types=[],
                            severity="low",
                            explanation="Analysis failed due to parsing error",
                            remediation_suggestions=["Review code manually"],
                            affected_lines=[],
                            risk_score=0.0
                        )
                
                results[file_index] = result
            
            return results
            
        except Exception as e:
            logger.error(f"Batch analysis error: {e}")
            # Return safe defaults for all
            return [AnalysisResult(
                is_vulnerable=False,
                confidence=0.0,
                vulnerability_types=[],
                severity="low",
                explanation=f"Batch analysis failed: {str(e)}",
                remediation_suggestions=[],
                affected_lines=[],
                risk_score=0.0
            ) for _ in code_files]
    
    async def generate_search_queries(self, target_vuln_types: List[str],
                                    languages: List[str],
                                    max_queries: int = 50) -> List[Dict[str, Any]]:
        """
        AI generates optimal search queries for finding vulnerabilities.
        
        Args:
            target_vuln_types: Types of vulnerabilities to search for
            languages: Programming languages to target
            max_queries: Maximum number of queries to generate
            
        Returns:
            List of search query dictionaries
        """
        try:
            messages = [
                {"role": "system", "content": self.prompts["query_optimization"]},
                {"role": "user", "content": f"""Generate {max_queries} GitHub search queries to find these vulnerabilities:
Vulnerability types: {', '.join(target_vuln_types)}
Languages: {', '.join(languages)}

Consider:
- Language-specific vulnerability patterns
- Common vulnerable functions and libraries
- Framework-specific issues
- File patterns that often contain vulnerabilities

Return ONLY a valid JSON array of query objects, no other text:
[
    {{
        "query": "GitHub search query string",
        "description": "what this query targets",
        "expected_vuln_types": ["list of expected vulnerabilities"],
        "priority": 1-10
    }}
]"""}
            ]
            
            response = await self._async_openai_call(messages)
            
            # Log the raw response for debugging
            logger.debug(f"Raw OpenAI response: {response[:500]}...")
            
            if not response:
                logger.error("Empty response from OpenAI")
                return self._get_fallback_queries(target_vuln_types, languages)
            
            # Try to extract JSON from the response
            try:
                # Sometimes the model wraps JSON in markdown code blocks
                if "```json" in response:
                    start = response.find("```json") + 7
                    end = response.find("```", start)
                    response = response[start:end].strip()
                elif "```" in response:
                    start = response.find("```") + 3
                    end = response.find("```", start)
                    response = response[start:end].strip()
                
                queries = json.loads(response)
                
                # Validate the structure
                if not isinstance(queries, list):
                    logger.error(f"Invalid response format: expected list, got {type(queries)}")
                    return self._get_fallback_queries(target_vuln_types, languages)
                
                # Sort by priority
                queries.sort(key=lambda x: x.get('priority', 5), reverse=True)
                
                return queries[:max_queries]
                
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse OpenAI response as JSON: {e}")
                logger.error(f"Response was: {response[:500]}...")
                return self._get_fallback_queries(target_vuln_types, languages)
                
        except Exception as e:
            logger.error(f"Error generating search queries: {e}")
            return self._get_fallback_queries(target_vuln_types, languages)
    
    def _get_fallback_queries(self, target_vuln_types: List[str],
                             languages: List[str]) -> List[Dict[str, Any]]:
        """Generate fallback queries if AI fails."""
        logger.info("Using fallback query generation")
        queries = []
        
        # Common vulnerable patterns for each language
        patterns = {
            "Python": ["exec(", "eval(", "subprocess", "os.system", "__import__"],
            "JavaScript": ["eval(", "innerHTML", "dangerouslySetInnerHTML", "document.write"],
            "Java": ["executeQuery", "PreparedStatement", "Runtime.exec", "ProcessBuilder"],
            "PHP": ["mysql_query", "$_GET", "$_POST", "exec(", "system("],
            "Ruby": ["eval", "system", "`", "exec", "open("],
            "C": ["strcpy", "gets", "sprintf", "strcat", "scanf"],
            "C++": ["strcpy", "gets", "sprintf", "strcat", "system"],
            "Go": ["exec.Command", "template.HTML", "fmt.Sprintf", "sql.Query"]
        }
        
        for lang in languages:
            if lang in patterns:
                for pattern in patterns[lang][:3]:  # Top 3 patterns per language
                    for vuln_type in target_vuln_types[:2]:  # Top 2 vuln types
                        queries.append({
                            "query": f'language:{lang} "{pattern}"',
                            "description": f"Search for {pattern} usage in {lang} (potential {vuln_type})",
                            "expected_vuln_types": [vuln_type],
                            "priority": 7
                        })
        
        # Add some generic queries
        for vuln_type in target_vuln_types[:3]:
            vuln_keywords = {
                "SQL Injection": ["sql", "query", "database"],
                "XSS": ["script", "html", "dom"],
                "Command Injection": ["exec", "system", "shell"],
                "Path Traversal": ["file", "path", "../"],
                "Deserialization": ["pickle", "unserialize", "yaml"],
            }
            
            keywords = vuln_keywords.get(vuln_type, [vuln_type.lower()])
            for keyword in keywords[:2]:
                queries.append({
                    "query": f'"{keyword}" stars:>10',
                    "description": f"Popular repos with {keyword} (potential {vuln_type})",
                    "expected_vuln_types": [vuln_type],
                    "priority": 5
                })
        
        return queries[:50]  # Limit fallback queries
    
    async def learn_from_vulnerability(self, vuln_code: str, 
                                     vuln_type: str, 
                                     context: Dict[str, Any]) -> VulnerabilityPattern:
        """
        Learn from a discovered vulnerability to create reusable patterns.
        
        Args:
            vuln_code: The vulnerable code snippet
            vuln_type: Type of vulnerability
            context: Additional context about the vulnerability
            
        Returns:
            A new VulnerabilityPattern
        """
        messages = [
            {"role": "system", "content": self.prompts["pattern_generation"]},
            {"role": "user", "content": f"""Create a reusable vulnerability detection pattern from this example:

Vulnerability Type: {vuln_type}
Context: {json.dumps(context, indent=2)}

Vulnerable Code:
```
{vuln_code}
```

Generate a pattern in JSON format:
{{
    "pattern_id": "unique_id",
    "name": "pattern name",
    "description": "detailed description",
    "severity": "critical|high|medium|low",
    "confidence": float (0-1),
    "detection_logic": "regex or semantic pattern",
    "example_code": "example vulnerable code",
    "exploitation_vector": "how to exploit",
    "cwe_ids": ["CWE-XX", ...]
}}"""}
        ]
        
        response = await self._async_openai_call(messages)
        pattern_data = json.loads(response)
        
        pattern = VulnerabilityPattern(
            pattern_id=pattern_data["pattern_id"],
            name=pattern_data["name"],
            description=pattern_data["description"],
            severity=pattern_data["severity"],
            confidence=pattern_data["confidence"],
            detection_logic=pattern_data["detection_logic"],
            example_code=pattern_data["example_code"],
            exploitation_vector=pattern_data.get("exploitation_vector"),
            cwe_ids=pattern_data.get("cwe_ids", []),
            discovered_at=datetime.utcnow()
        )
        
        self.learned_patterns.append(pattern)
        return pattern
    
    async def generate_vulnerability_report(self, findings: List[Dict[str, Any]], 
                                          output_format: str = "markdown") -> str:
        """
        Generate a comprehensive vulnerability report.
        
        Args:
            findings: List of vulnerability findings
            output_format: Output format (markdown, json, html)
            
        Returns:
            Formatted vulnerability report
        """
        messages = [
            {"role": "system", "content": self.prompts["report_generation"]},
            {"role": "user", "content": f"""Generate a comprehensive vulnerability report from these findings:

{json.dumps(findings, indent=2)}

Format: {output_format}

Include:
1. Executive summary with risk assessment
2. Detailed findings with proof-of-concept
3. Remediation recommendations with code examples
4. Risk prioritization matrix
5. References to security standards

Make it actionable and professional."""}
        ]
        
        return await self._async_openai_call(messages)
    
    async def _async_openai_call(self, messages: List[Dict[str, str]],
                                temperature: float = 0.1) -> str:
        """Make async AI provider call."""
        return await self.provider.chat_completion(
            messages=messages,
            temperature=temperature,
            max_completion_tokens=4000
        )
    
    def _sync_openai_call(self, messages: List[Dict[str, str]],
                         temperature: float = 0.1) -> str:
        """Synchronous AI provider call (for backward compatibility)."""
        # Run the async method in a new event loop
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(
                self.provider.chat_completion(
                    messages=messages,
                    temperature=temperature,
                    max_completion_tokens=4000
                )
            )
        finally:
            loop.close()
    
    def get_learned_patterns(self) -> List[VulnerabilityPattern]:
        """Get all learned vulnerability patterns."""
        return self.learned_patterns
    
    def export_patterns(self, filepath: str):
        """Export learned patterns to a file."""
        patterns_data = [
            {
                "pattern_id": p.pattern_id,
                "name": p.name,
                "description": p.description,
                "severity": p.severity,
                "confidence": p.confidence,
                "detection_logic": p.detection_logic,
                "example_code": p.example_code,
                "exploitation_vector": p.exploitation_vector,
                "cwe_ids": p.cwe_ids,
                "discovered_at": p.discovered_at.isoformat() if p.discovered_at else None
            }
            for p in self.learned_patterns
        ]
        
        with open(filepath, 'w') as f:
            json.dump(patterns_data, f, indent=2)
        
        logger.info(f"Exported {len(patterns_data)} patterns to {filepath}")
