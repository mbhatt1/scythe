"""
Vulnerability Verifier - Checks if vulnerabilities are externally reachable.
Uses AI to analyze exploitability and attack surface for any language/framework.
"""

import logging
from typing import Dict, Any, List, Tuple, Optional
from dataclasses import dataclass
import json

logger = logging.getLogger(__name__)


@dataclass
class ExploitabilityAssessment:
    """Results of exploitability verification."""
    is_externally_reachable: bool
    exploitability_score: float  # 0-1
    attack_vector: str  # network, adjacent, local, physical
    authentication_required: bool
    user_interaction_required: bool
    entry_points: List[str]  # External entry points (APIs, URLs, etc.)
    mitigating_factors: List[str]
    exploitation_steps: List[str]
    exploitation_complexity: str  # low, medium, high
    confidence: float
    explanation: str


class VulnerabilityVerifier:
    """
    Verifies if vulnerabilities are externally reachable and exploitable.
    Uses AI to trace data flow and identify attack surfaces for any programming language.
    """
    
    def __init__(self, ai_brain):
        self.ai_brain = ai_brain
        
    async def verify_exploitability(self, 
                                  vulnerability: Dict[str, Any],
                                  full_code: str,
                                  repo_context: Dict[str, Any]) -> ExploitabilityAssessment:
        """
        Verify if a vulnerability is externally reachable.
        
        Args:
            vulnerability: Vulnerability details
            full_code: Full code of the file
            repo_context: Repository context (framework, dependencies, etc.)
            
        Returns:
            ExploitabilityAssessment with verification results
        """
        try:
            # Prepare verification prompt
            messages = [
                {"role": "system", "content": self._get_verification_prompt()},
                {"role": "user", "content": f"""Analyze if this vulnerability is externally reachable:

Repository: {vulnerability.get('repo_name')}
File: {vulnerability.get('file_path')}
Vulnerability Type: {vulnerability.get('vulnerability_type')}
Severity: {vulnerability.get('severity')}
Language: {repo_context.get('language', 'Unknown')}

Vulnerable Code:
```{repo_context.get('language', '').lower()}
{vulnerability.get('code_snippet', '')}
```

Full File Context (truncated):
```{repo_context.get('language', '').lower()}
{full_code[:8000]}
```

Repository Info:
- Type/Framework: {repo_context.get('framework', 'Unknown')}
- Description: {repo_context.get('description', 'No description')}
- Topics: {repo_context.get('topics', [])}

Analyze:
1. Can external input (network requests, files, CLI args, etc.) reach this vulnerable code?
2. What are ALL possible entry points to trigger this vulnerability?
3. Are there security controls (auth, validation, sandboxing) that prevent exploitation?
4. What specific steps would an attacker need to exploit this?
5. Consider the specific vulnerability type and language-specific attack vectors.

Return a JSON object with your analysis:
{{
    "is_externally_reachable": boolean,
    "exploitability_score": float (0-1),
    "attack_vector": "network|adjacent|local|physical",
    "authentication_required": boolean,
    "user_interaction_required": boolean,
    "entry_points": ["specific entry points found in code"],
    "mitigating_factors": ["security controls that prevent exploitation"],
    "exploitation_steps": ["step-by-step exploitation process"],
    "exploitation_complexity": "low|medium|high",
    "confidence": float (0-1),
    "explanation": "detailed analysis of reachability and exploitability"
}}

Be thorough but conservative - only mark as externally reachable if there's a clear attack path."""}
            ]
            
            response = await self.ai_brain._async_openai_call(messages)
            
            # Parse response
            if "```json" in response:
                start = response.find("```json") + 7
                end = response.find("```", start)
                response = response[start:end].strip()
            elif "```" in response:
                start = response.find("```") + 3
                end = response.find("```", start)
                response = response[start:end].strip()
            
            result = json.loads(response)
            
            assessment = ExploitabilityAssessment(
                is_externally_reachable=result.get("is_externally_reachable", False),
                exploitability_score=result.get("exploitability_score", 0.0),
                attack_vector=result.get("attack_vector", "local"),
                authentication_required=result.get("authentication_required", True),
                user_interaction_required=result.get("user_interaction_required", True),
                entry_points=result.get("entry_points", []),
                mitigating_factors=result.get("mitigating_factors", []),
                exploitation_steps=result.get("exploitation_steps", []),
                exploitation_complexity=result.get("exploitation_complexity", "high"),
                confidence=result.get("confidence", 0.0),
                explanation=result.get("explanation", "")
            )
            
            logger.info(f"Exploitability assessment for {vulnerability.get('vulnerability_type')} in {vulnerability.get('file_path')}: "
                       f"reachable={assessment.is_externally_reachable}, score={assessment.exploitability_score:.2f}")
            
            return assessment
            
        except Exception as e:
            logger.error(f"Error verifying exploitability: {e}", exc_info=True)
            # Return safe defaults
            return ExploitabilityAssessment(
                is_externally_reachable=False,
                exploitability_score=0.0,
                attack_vector="local",
                authentication_required=True,
                user_interaction_required=True,
                entry_points=[],
                mitigating_factors=["Verification failed"],
                exploitation_steps=[],
                exploitation_complexity="high",
                confidence=0.0,
                explanation=f"Verification error: {str(e)}"
            )
    
    def _get_verification_prompt(self) -> str:
        """Get the system prompt for vulnerability verification."""
        return """You are an expert security researcher analyzing if vulnerabilities are exploitable from external attack vectors.

Your analysis must be:
1. **Language-agnostic**: Work with any programming language (Python, JavaScript, Java, C/C++, Go, Ruby, PHP, Rust, etc.)
2. **Framework-aware**: Understand common frameworks and their security models
3. **Comprehensive**: Consider all possible attack vectors
4. **Conservative**: Only mark as reachable if there's a clear exploitation path

For EACH vulnerability type and language, consider:

**Entry Points by Language/Framework:**
- Web frameworks: HTTP endpoints, APIs, webhooks, WebSockets
- CLI applications: Command-line arguments, environment variables, stdin
- Libraries: Public API functions, callbacks, event handlers
- System programs: Sockets, pipes, signals, shared memory
- Mobile apps: Intents, URL schemes, IPC mechanisms
- Desktop apps: File associations, plugins, extensions

**Attack Vectors to Analyze:**
1. **Network**: Can be exploited over network (HTTP, TCP/IP, etc.)
2. **Adjacent**: Requires local network access (same subnet)
3. **Local**: Requires local system access
4. **Physical**: Requires physical device access

**Security Controls to Check:**
- Authentication/authorization mechanisms
- Input validation and sanitization
- Framework security features (CSRF protection, etc.)
- Sandboxing and isolation
- Rate limiting and DoS protection

**Vulnerability-Specific Considerations:**
- SQL Injection: Database query construction
- XSS: HTML/JavaScript output contexts
- Command Injection: Shell command execution
- Path Traversal: File system access
- Deserialization: Object reconstruction
- XXE: XML parsing contexts
- SSRF: Outbound request handling
- Buffer Overflow: Memory management
- Race Conditions: Concurrent access
- Logic Flaws: Business logic errors

Always trace the data flow from external input to the vulnerable code point."""
    
    async def analyze_attack_surface(self, 
                                   repo_name: str,
                                   files: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Analyze the overall attack surface of a repository.
        
        Args:
            repo_name: Repository name
            files: List of files with their content
            
        Returns:
            Attack surface analysis
        """
        try:
            # Prepare file summary for AI
            file_summary = []
            for f in files[:20]:  # Limit to top 20 files
                file_summary.append({
                    "path": f.get("path", ""),
                    "size": f.get("size", 0),
                    "language": self._detect_language(f.get("path", ""))
                })
            
            messages = [
                {"role": "system", "content": "You are a security expert analyzing application attack surfaces."},
                {"role": "user", "content": f"""Analyze the attack surface of this repository:

Repository: {repo_name}

Files in repository:
{json.dumps(file_summary, indent=2)}

Identify:
1. Primary application type (web app, CLI tool, library, etc.)
2. External interfaces (APIs, file processing, network services)
3. Authentication mechanisms
4. Data input points
5. Third-party integrations

Return a JSON object with the attack surface analysis."""}
            ]
            
            response = await self.ai_brain._async_openai_call(messages)
            
            if "```json" in response:
                start = response.find("```json") + 7
                end = response.find("```", start)
                response = response[start:end].strip()
            
            return json.loads(response)
            
        except Exception as e:
            logger.error(f"Error analyzing attack surface: {e}")
            return {
                "application_type": "unknown",
                "external_interfaces": [],
                "authentication": "unknown",
                "input_points": [],
                "integrations": []
            }
    
    def _detect_language(self, file_path: str) -> str:
        """Detect programming language from file extension."""
        import os
        
        ext = os.path.splitext(file_path)[1].lower()
        
        language_map = {
            '.py': 'Python',
            '.js': 'JavaScript',
            '.ts': 'TypeScript',
            '.java': 'Java',
            '.c': 'C',
            '.cpp': 'C++',
            '.cc': 'C++',
            '.cxx': 'C++',
            '.h': 'C/C++',
            '.hpp': 'C++',
            '.cs': 'C#',
            '.go': 'Go',
            '.rs': 'Rust',
            '.rb': 'Ruby',
            '.php': 'PHP',
            '.swift': 'Swift',
            '.kt': 'Kotlin',
            '.scala': 'Scala',
            '.r': 'R',
            '.m': 'Objective-C',
            '.lua': 'Lua',
            '.pl': 'Perl',
            '.sh': 'Shell',
            '.sql': 'SQL',
            '.jsx': 'JavaScript',
            '.tsx': 'TypeScript',
            '.vue': 'Vue',
            '.dart': 'Dart'
        }
        
        return language_map.get(ext, 'Unknown')
    
    def calculate_cvss_score(self, assessment: ExploitabilityAssessment) -> float:
        """
        Calculate a CVSS-like score based on the exploitability assessment.
        
        Args:
            assessment: ExploitabilityAssessment object
            
        Returns:
            CVSS-like score (0-10)
        """
        base_score = 0.0
        
        # Attack Vector (AV)
        av_scores = {
            'network': 0.85,
            'adjacent': 0.62,
            'local': 0.55,
            'physical': 0.2
        }
        base_score += av_scores.get(assessment.attack_vector, 0.55) * 2
        
        # Attack Complexity (AC)
        ac_scores = {
            'low': 0.77,
            'medium': 0.44,
            'high': 0.22
        }
        base_score += ac_scores.get(assessment.exploitation_complexity, 0.44) * 2
        
        # Privileges Required (PR)
        if assessment.authentication_required:
            base_score += 0.27 * 2  # High privileges
        else:
            base_score += 0.85 * 2  # None
        
        # User Interaction (UI)
        if assessment.user_interaction_required:
            base_score += 0.62  # Required
        else:
            base_score += 0.85  # None
        
        # Exploitability factor
        base_score *= assessment.exploitability_score
        
        # Confidence adjustment
        base_score *= (0.5 + assessment.confidence * 0.5)
        
        return min(10.0, max(0.0, base_score))