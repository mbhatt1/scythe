"""
Smart Targeting Module - Focuses vulnerability scanning on high-value targets.
Uses AI to identify and prioritize repositories based on different criteria.
"""

import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime, timedelta
import re

logger = logging.getLogger(__name__)


@dataclass
class TargetingStrategy:
    """Defines a targeting strategy for vulnerability scanning."""
    mode: str  # bounty, critical, fresh, popular, supply-chain
    priority_keywords: List[str]
    repo_filters: Dict[str, Any]
    scoring_weights: Dict[str, float]
    description: str


class SmartTargeting:
    """
    Implements intelligent targeting strategies to focus on high-value repositories.
    """
    
    def __init__(self, ai_brain):
        self.ai_brain = ai_brain
        
        # Define targeting strategies
        self.strategies = {
            "bounty": TargetingStrategy(
                mode="bounty",
                priority_keywords=[
                    "bug bounty", "security", "responsible disclosure",
                    "security policy", "security.md", "bounty program",
                    "hackerone", "bugcrowd", "security@"
                ],
                repo_filters={
                    "min_stars": 100,
                    "has_security_policy": True,
                    "topics": ["security", "bug-bounty"]
                },
                scoring_weights={
                    "has_bounty": 10.0,
                    "stars": 0.001,
                    "security_mentions": 2.0,
                    "recent_activity": 1.5
                },
                description="Targets repositories with bug bounty programs"
            ),
            
            "critical": TargetingStrategy(
                mode="critical",
                priority_keywords=[
                    "authentication", "authorization", "auth", "login",
                    "payment", "billing", "crypto", "encryption",
                    "password", "token", "session", "api key",
                    "infrastructure", "core", "framework"
                ],
                repo_filters={
                    "min_stars": 500,
                    "language": ["JavaScript", "Python", "Java", "Go"],
                    "topics": ["authentication", "security", "framework", "infrastructure"]
                },
                scoring_weights={
                    "criticality_score": 5.0,
                    "stars": 0.001,
                    "auth_code": 3.0,
                    "framework": 2.0
                },
                description="Targets critical infrastructure and authentication code"
            ),
            
            "fresh": TargetingStrategy(
                mode="fresh",
                priority_keywords=[
                    "new feature", "experimental", "beta", "alpha",
                    "work in progress", "wip", "draft", "poc",
                    "prototype", "unstable"
                ],
                repo_filters={
                    "pushed_after": (datetime.utcnow() - timedelta(days=30)).isoformat(),
                    "created_after": (datetime.utcnow() - timedelta(days=180)).isoformat(),
                    "min_commits_per_month": 10
                },
                scoring_weights={
                    "recency": 3.0,
                    "commit_frequency": 2.0,
                    "new_code_ratio": 2.5,
                    "experimental_mentions": 1.5
                },
                description="Targets recently updated code with active development"
            ),
            
            "popular": TargetingStrategy(
                mode="popular",
                priority_keywords=[
                    "trending", "popular", "widely used",
                    "production", "stable", "release"
                ],
                repo_filters={
                    "min_stars": 1000,
                    "min_forks": 100,
                    "min_watchers": 50
                },
                scoring_weights={
                    "stars": 0.01,
                    "forks": 0.02,
                    "impact_score": 5.0,
                    "download_stats": 3.0
                },
                description="Targets popular repositories with wide usage"
            ),
            
            "supply-chain": TargetingStrategy(
                mode="supply-chain",
                priority_keywords=[
                    "package", "library", "module", "dependency",
                    "npm", "pip", "gem", "cargo", "maven",
                    "plugin", "extension", "addon"
                ],
                repo_filters={
                    "is_package": True,
                    "has_manifest": True,
                    "topics": ["library", "package", "module", "plugin"]
                },
                scoring_weights={
                    "dependency_count": 4.0,
                    "download_count": 3.0,
                    "stars": 0.001,
                    "supply_chain_risk": 5.0
                },
                description="Targets packages and libraries in the software supply chain"
            )
        }
    
    async def generate_targeted_queries(self, 
                                      target_mode: str,
                                      languages: List[str],
                                      vuln_types: List[str],
                                      max_queries: int = 50) -> List[Dict[str, Any]]:
        """
        Generate search queries based on targeting strategy.
        
        Args:
            target_mode: Targeting mode (bounty, critical, fresh, etc.)
            languages: Programming languages to target
            vuln_types: Vulnerability types to search for
            max_queries: Maximum number of queries to generate
            
        Returns:
            List of targeted search queries
        """
        strategy = self.strategies.get(target_mode)
        if not strategy:
            logger.warning(f"Unknown targeting mode: {target_mode}. Using default.")
            return await self._generate_default_queries(languages, vuln_types, max_queries)
        
        logger.info(f"Using {target_mode} targeting: {strategy.description}")
        
        # Ask AI to generate targeted queries
        messages = [
            {"role": "system", "content": self._get_targeting_prompt()},
            {"role": "user", "content": f"""Generate GitHub search queries for {target_mode} targeting:

Strategy: {strategy.description}
Priority Keywords: {', '.join(strategy.priority_keywords[:10])}
Languages: {', '.join(languages)}
Vulnerability Types: {', '.join(vuln_types)}

Requirements:
1. Focus on repositories that match the {target_mode} criteria
2. Use GitHub search operators effectively
3. Target code patterns likely to have vulnerabilities
4. Consider the specific keywords and filters for this strategy

Generate {max_queries} search queries optimized for finding vulnerabilities in {target_mode} repositories.

Return a JSON array of queries:
[
    {{
        "query": "GitHub search query",
        "description": "what this targets",
        "priority": 1-10,
        "expected_impact": "high|medium|low"
    }}
]"""}
        ]
        
        response = await self.ai_brain._async_openai_call(messages)
        
        # Parse and enhance queries with strategy-specific terms
        queries = await self._parse_and_enhance_queries(response, strategy)
        
        return queries[:max_queries]
    
    async def score_repository(self, repo: Dict[str, Any], target_mode: str) -> float:
        """
        Score a repository based on the targeting strategy.
        
        Args:
            repo: Repository information
            target_mode: Active targeting mode
            
        Returns:
            Score (higher = better target)
        """
        strategy = self.strategies.get(target_mode)
        if not strategy:
            return 1.0  # Default score
        
        score = 0.0
        
        # Check for bounty programs
        if target_mode == "bounty":
            if await self._has_bug_bounty(repo):
                score += strategy.scoring_weights["has_bounty"]
            
            # Check for security policy
            if self._has_security_policy(repo):
                score += strategy.scoring_weights.get("security_mentions", 0)
        
        # Check for critical code indicators
        elif target_mode == "critical":
            description = (repo.get("description") or "").lower()
            for keyword in ["auth", "payment", "security", "framework"]:
                if keyword in description:
                    score += strategy.scoring_weights.get("auth_code", 0)
        
        # Check freshness
        elif target_mode == "fresh":
            pushed_at = repo.get("pushed_at")
            if pushed_at:
                days_ago = (datetime.utcnow() - datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))).days
                if days_ago < 7:
                    score += strategy.scoring_weights["recency"] * (7 - days_ago)
        
        # Add common scoring factors
        score += repo.get("stargazers_count", 0) * strategy.scoring_weights.get("stars", 0.001)
        
        return score
    
    async def filter_repositories(self, 
                                repos: List[Dict[str, Any]], 
                                target_mode: str,
                                top_k: int = 100) -> List[Dict[str, Any]]:
        """
        Filter and rank repositories based on targeting strategy.
        
        Args:
            repos: List of repositories
            target_mode: Active targeting mode
            top_k: Number of top repositories to return
            
        Returns:
            Filtered and ranked repositories
        """
        # Score all repositories
        scored_repos = []
        for repo in repos:
            score = await self.score_repository(repo, target_mode)
            scored_repos.append((score, repo))
        
        # Sort by score
        scored_repos.sort(key=lambda x: x[0], reverse=True)
        
        # Return top repositories
        return [repo for _, repo in scored_repos[:top_k]]
    
    async def identify_high_value_files(self, 
                                      repo: Dict[str, Any],
                                      target_mode: str) -> List[str]:
        """
        Identify high-value files within a repository based on targeting mode.
        
        Args:
            repo: Repository information
            target_mode: Active targeting mode
            
        Returns:
            List of file patterns to prioritize
        """
        strategy = self.strategies.get(target_mode, self.strategies["critical"])
        
        file_patterns = {
            "bounty": [
                "security.md", "security.txt", ".well-known/security.txt",
                "bug-bounty.md", "responsible-disclosure.md"
            ],
            "critical": [
                "**/auth*", "**/login*", "**/security*", "**/crypto*",
                "**/payment*", "**/billing*", "**/session*", "**/token*",
                "**/*middleware*", "**/*handler*", "**/*controller*"
            ],
            "fresh": [
                "**/*new*", "**/*beta*", "**/*experimental*",
                "**/*wip*", "**/*draft*", "**/*unstable*"
            ],
            "popular": [
                "**/api/*", "**/core/*", "**/main*", "**/index*",
                "**/app*", "**/server*", "**/client*"
            ],
            "supply-chain": [
                "package.json", "setup.py", "Gemfile", "Cargo.toml",
                "pom.xml", "build.gradle", "requirements.txt",
                "**/plugin*", "**/extension*", "**/addon*"
            ]
        }
        
        return file_patterns.get(target_mode, file_patterns["critical"])
    
    def _get_targeting_prompt(self) -> str:
        """Get the system prompt for targeted query generation."""
        return """You are a security expert optimizing vulnerability search queries for specific targeting strategies.

Consider:
1. **Bounty Mode**: Focus on repos with bug bounty programs, security policies
2. **Critical Mode**: Target authentication, payment, crypto, infrastructure code
3. **Fresh Mode**: Find recently updated, experimental, or beta code
4. **Popular Mode**: High-impact widely-used projects
5. **Supply Chain Mode**: Packages, libraries, plugins that affect many projects

Use GitHub search operators effectively:
- language:X
- stars:>N
- pushed:>YYYY-MM-DD
- topic:X
- org:X
- filename:X
- extension:X
- path:X

Combine targeting criteria with vulnerability-prone patterns."""
    
    async def _has_bug_bounty(self, repo: Dict[str, Any]) -> bool:
        """Check if repository likely has a bug bounty program."""
        # Check repository description
        description = (repo.get("description") or "").lower()
        bounty_indicators = ["bounty", "security", "responsible disclosure", "hackerone", "bugcrowd"]
        
        for indicator in bounty_indicators:
            if indicator in description:
                return True
        
        # Check topics
        topics = repo.get("topics", [])
        if any("bounty" in topic or "security" in topic for topic in topics):
            return True
        
        return False
    
    def _has_security_policy(self, repo: Dict[str, Any]) -> bool:
        """Check if repository has a security policy."""
        # GitHub API provides this information
        return repo.get("has_security_policy", False)
    
    async def _parse_and_enhance_queries(self, 
                                       response: str,
                                       strategy: TargetingStrategy) -> List[Dict[str, Any]]:
        """Parse AI response and enhance queries with strategy-specific terms."""
        import json
        
        try:
            # Extract JSON from response
            if "```json" in response:
                start = response.find("```json") + 7
                end = response.find("```", start)
                response = response[start:end].strip()
            
            queries = json.loads(response)
            
            # Enhance each query with strategy keywords
            enhanced_queries = []
            for query in queries:
                # Add strategy-specific keywords to some queries
                if len(enhanced_queries) < len(queries) // 2:
                    keywords_to_add = strategy.priority_keywords[:2]
                    for keyword in keywords_to_add:
                        if keyword not in query["query"]:
                            query["query"] += f' "{keyword}"'
                
                enhanced_queries.append(query)
            
            return enhanced_queries
            
        except Exception as e:
            logger.error(f"Error parsing targeted queries: {e}")
            # Return fallback queries
            return await self._generate_default_queries([], [], 10)
    
    async def _generate_default_queries(self, 
                                      languages: List[str],
                                      vuln_types: List[str],
                                      max_queries: int) -> List[Dict[str, Any]]:
        """Generate default queries as fallback."""
        queries = []
        
        for lang in languages[:3]:
            for vuln in vuln_types[:3]:
                queries.append({
                    "query": f'language:{lang} stars:>50',
                    "description": f"General {lang} repositories",
                    "priority": 5,
                    "expected_impact": "medium"
                })
        
        return queries[:max_queries]