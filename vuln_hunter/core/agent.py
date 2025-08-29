"""
Main Vulnerability Mining Agent - Orchestrates AI-driven vulnerability discovery at global scale.
"""

import asyncio
import logging
import os
import re
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
import json
from pathlib import Path
import aiohttp
import base64

from .ai_brain import AIBrain, AnalysisResult, VulnerabilityPattern
from .config import Config
from .verifier import VulnerabilityVerifier, ExploitabilityAssessment
from .targeting import SmartTargeting
from ..mining.github_miner import GitHubMiner
from ..reporting.report_generator import ReportGenerator

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityCandidate:
    """Represents a potential vulnerability discovered by the agent."""
    repo_name: str
    file_path: str
    vulnerability_type: str
    severity: str
    confidence: float
    code_snippet: str
    line_numbers: List[Tuple[int, int]]
    explanation: str
    remediation: List[str]
    discovered_at: datetime = field(default_factory=datetime.utcnow)
    verified: bool = False
    false_positive: bool = False
    github_url: Optional[str] = None
    commit_sha: Optional[str] = None
    # Exploitability fields
    is_externally_reachable: bool = False
    exploitability_score: float = 0.0
    attack_vector: str = "local"
    entry_points: List[str] = field(default_factory=list)
    exploitation_complexity: str = "high"
    cvss_score: float = 0.0


class VulnerabilityMiningAgent:
    """
    Autonomous AI agent that discovers vulnerabilities at global scale.
    Uses AI for all decision-making, pattern recognition, and analysis.
    """
    
    def __init__(self, config: Config):
        self.config = config
        
        # Create AI brain with appropriate provider
        provider_kwargs = {
            'provider_type': config.ai_provider,
            'api_key': config.openai_api_key if config.ai_provider == 'openai' else None,
            'model': config.ai_model,
            'aws_region': config.aws_region if config.ai_provider == 'bedrock' else None,
            'model_id': config.bedrock_model_id if config.ai_provider == 'bedrock' else None
        }
        self.ai_brain = AIBrain(**provider_kwargs)
        
        self.github_miner = GitHubMiner(
            token=config.github_token,
            ai_brain=self.ai_brain
        )
        self.verifier = VulnerabilityVerifier(self.ai_brain)
        self.targeting = SmartTargeting(self.ai_brain)
        self.report_generator = ReportGenerator(self.ai_brain)
        
        # Agent state
        self.discovered_vulnerabilities: List[VulnerabilityCandidate] = []
        self.processed_repos: Set[str] = set()
        self.search_queries_used: List[Dict[str, Any]] = []
        self.start_time: Optional[datetime] = None
        self.stats = {
            "repos_analyzed": 0,
            "files_scanned": 0,
            "vulnerabilities_found": 0,
            "false_positives": 0,
            "patterns_learned": 0,
            "ai_calls_made": 0
        }
        
        # Setup directories
        self.setup_directories()
    
    def setup_directories(self):
        """Create necessary directories for operation."""
        dirs = [
            self.config.output_dir,
            self.config.output_dir / "reports",
            self.config.output_dir / "patterns",
            self.config.output_dir / "candidates",
            self.config.cache_dir
        ]
        for d in dirs:
            d.mkdir(parents=True, exist_ok=True)
    
    async def run(self,
                  target_vuln_types: Optional[List[str]] = None,
                  target_languages: Optional[List[str]] = None,
                  max_duration_hours: int = 24,
                  target_mode: Optional[str] = None):
        """
        Main entry point - runs the vulnerability mining agent.
        
        Args:
            target_vuln_types: Specific vulnerability types to hunt for
            target_languages: Programming languages to target
            max_duration_hours: Maximum runtime in hours
            target_mode: Targeting mode (bounty, critical, fresh, popular, supply-chain)
        """
        self.start_time = datetime.utcnow()
        end_time = self.start_time + timedelta(hours=max_duration_hours)
        
        logger.info(f"Starting VulnHunter Agent - Targeting: {target_vuln_types or 'all'} vulns in {target_languages or 'all'} languages")
        
        # Default targets if not specified
        if not target_vuln_types:
            target_vuln_types = [
                "SQL Injection", "XSS", "Command Injection", "Path Traversal",
                "Deserialization", "XXE", "SSRF", "Authentication Bypass",
                "Cryptographic Weakness", "Race Condition", "Buffer Overflow",
                "Prototype Pollution", "ZIP Slip", "Template Injection"
            ]
        
        if not target_languages:
            target_languages = ["Python", "JavaScript", "Java", "C", "C++", "Go", "Ruby", "PHP"]
        
        try:
            # Phase 1: AI generates optimized search queries
            logger.info("Phase 1: AI generating search queries...")
            
            if target_mode:
                # Use smart targeting
                logger.info(f"Using smart targeting mode: {target_mode}")
                search_queries = await self.targeting.generate_targeted_queries(
                    target_mode=target_mode,
                    languages=target_languages,
                    vuln_types=target_vuln_types,
                    max_queries=self.config.max_search_queries
                )
            else:
                # Default query generation
                search_queries = await self.ai_brain.generate_search_queries(
                    target_vuln_types=target_vuln_types,
                    languages=target_languages,
                    max_queries=self.config.max_search_queries
                )
            
            self.search_queries_used = search_queries
            self.target_mode = target_mode
            
            # Phase 2: Mine GitHub using AI-generated queries
            logger.info("Phase 2: Mining GitHub repositories...")
            mining_tasks = []
            for query in search_queries:
                if datetime.utcnow() > end_time:
                    logger.warning("Reached time limit, stopping mining")
                    break
                
                task = self._mine_with_query(query)
                mining_tasks.append(task)
                
                # Batch process to avoid overwhelming APIs
                if len(mining_tasks) >= self.config.concurrent_mining_tasks:
                    await asyncio.gather(*mining_tasks)
                    mining_tasks = []
            
            # Process remaining tasks
            if mining_tasks:
                await asyncio.gather(*mining_tasks)
            
            # Phase 3: Deep analysis of high-confidence vulnerabilities
            logger.info("Phase 3: Deep analysis and verification...")
            await self._deep_analysis_phase()
            
            # Phase 4: Learn patterns from discoveries
            logger.info("Phase 4: AI learning from discoveries...")
            await self._learning_phase()
            
            # Phase 5: Generate reports
            logger.info("Phase 5: Generating reports...")
            await self._generate_reports()
            
            # Save state and stats
            self._save_agent_state()
            
            logger.info(f"VulnHunter completed. Found {self.stats['vulnerabilities_found']} vulnerabilities in {self.stats['repos_analyzed']} repos")
            
        except Exception as e:
            logger.error(f"Agent error: {e}", exc_info=True)
            raise
    
    async def _mine_with_query(self, query: Dict[str, Any]):
        """Mine repositories using a specific search query."""
        try:
            logger.info(f"Mining with query: {query['description']}")
            logger.info(f"Query string: {query['query']}")
            
            # Get repositories matching the query
            repos = await self.github_miner.search_repositories(
                query=query['query'],
                max_repos=self.config.repos_per_query
            )
            
            logger.info(f"Found {len(repos)} repositories for query: {query['description']}")
            
            # Apply smart targeting filters if enabled
            if self.target_mode:
                original_count = len(repos)
                repos = await self.targeting.filter_repositories(
                    repos=repos,
                    target_mode=self.target_mode,
                    top_k=self.config.repos_per_query
                )
                if original_count > len(repos):
                    logger.info(f"Smart targeting filtered {original_count} repos down to {len(repos)} high-value targets")
            
            # Analyze each repository
            for repo_idx, repo in enumerate(repos, 1):
                if repo['full_name'] in self.processed_repos:
                    logger.debug(f"Skipping already processed repo: {repo['full_name']}")
                    continue
                
                self.processed_repos.add(repo['full_name'])
                self.stats['repos_analyzed'] += 1
                
                logger.info(f"[{repo_idx}/{len(repos)}] Analyzing repository: {repo['full_name']} (⭐ {repo.get('stargazers_count', 0)})")
                
                # Get interesting files from the repo
                files = await self.github_miner.get_interesting_files(
                    repo=repo,
                    extensions=self._get_extensions_for_languages(query.get('languages', []))
                )
                
                # Prioritize files based on targeting mode
                if self.target_mode:
                    priority_patterns = await self.targeting.identify_high_value_files(repo, self.target_mode)
                    # Sort files to prioritize high-value targets
                    priority_files = []
                    other_files = []
                    for f in files:
                        if any(pattern in f['path'].lower() for pattern in priority_patterns):
                            priority_files.append(f)
                        else:
                            other_files.append(f)
                    files = priority_files + other_files
                
                logger.info(f"Found {len(files)} interesting files in {repo['full_name']}")
                
                # Process files in batches
                batch_size = 5  # Process 5 files at a time
                for batch_start in range(0, len(files), batch_size):
                    batch_end = min(batch_start + batch_size, len(files))
                    batch_files = files[batch_start:batch_end]
                    
                    logger.info(f"Processing batch {batch_start//batch_size + 1}/{(len(files) + batch_size - 1)//batch_size} ({len(batch_files)} files)")
                    
                    # Prepare batch data
                    batch_data = []
                    for file_info in batch_files:
                        content = await self.github_miner.get_file_content(
                            repo=repo,
                            file_path=file_info['path']
                        )
                        
                        if not content:
                            logger.warning(f"Empty or failed to fetch content for {file_info['path']}")
                            continue
                        
                        context = {
                            'file_path': file_info['path'],
                            'repo_name': repo['full_name'],
                            'language': self._detect_language(file_info['path']),
                            'expected_vulns': query['expected_vuln_types'],
                            'repo_stars': repo.get('stargazers_count', 0),
                            'repo_description': repo.get('description', ''),
                            'file_size': file_info.get('size', 0)
                        }
                        
                        batch_data.append({
                            'code': content,
                            'context': context,
                            'file_info': file_info,
                            'repo': repo
                        })
                    
                    if batch_data:
                        # Batch analyze
                        logger.info(f"Analyzing batch of {len(batch_data)} files...")
                        results = await self.ai_brain.batch_analyze_code(batch_data)
                        
                        # Process results
                        for data, result in zip(batch_data, results):
                            self.stats['files_scanned'] += 1
                            self.stats['ai_calls_made'] += 1
                            
                            if result and result.is_vulnerable and result.confidence >= self.config.min_confidence_threshold:
                                logger.info(f"🚨 Found vulnerability in {data['file_info']['path']}: {', '.join(result.vulnerability_types)}")
                                await self._process_vulnerability(
                                    repo=data['repo'],
                                    file_info=data['file_info'],
                                    result=result,
                                    content=data['code']
                                )
                    
                    # Small delay between batches
                    await asyncio.sleep(0.5)
                    
                # Respect rate limits
                await asyncio.sleep(self.config.github_delay_seconds)
                
        except Exception as e:
            logger.error(f"Error mining with query {query}: {e}", exc_info=True)
    
    async def _analyze_file(self, repo: Dict[str, Any],
                          file_info: Dict[str, Any],
                          expected_vulns: List[str]):
        """Analyze a single file for vulnerabilities using AI."""
        try:
            # Get file content
            logger.debug(f"Fetching content for {file_info['path']} from {repo['full_name']}")
            content = await self.github_miner.get_file_content(
                repo=repo,
                file_path=file_info['path']
            )
            
            if not content:
                logger.warning(f"Empty or failed to fetch content for {file_info['path']}")
                return
            
            logger.debug(f"Content fetched: {len(content)} characters")
            
            # Prepare context for AI analysis
            context = {
                'file_path': file_info['path'],
                'repo_name': repo['full_name'],
                'language': self._detect_language(file_info['path']),
                'expected_vulns': expected_vulns,
                'repo_stars': repo.get('stargazers_count', 0),
                'repo_description': repo.get('description', ''),
                'file_size': file_info.get('size', 0)
            }
            
            # AI analyzes the code
            logger.debug(f"Sending {file_info['path']} to AI for analysis...")
            self.stats['ai_calls_made'] += 1
            result = await self.ai_brain.analyze_code_for_vulnerabilities(
                code=content[:10000],  # Limit content size for AI
                context=context
            )
            
            logger.debug(f"AI analysis result: vulnerable={result.is_vulnerable}, confidence={result.confidence}, types={result.vulnerability_types}")
            
            # If vulnerabilities found, create candidates
            if result.is_vulnerable and result.confidence >= self.config.min_confidence_threshold:
                for vuln_type in result.vulnerability_types:
                    candidate = VulnerabilityCandidate(
                        repo_name=repo['full_name'],
                        file_path=file_info['path'],
                        vulnerability_type=vuln_type,
                        severity=result.severity,
                        confidence=result.confidence,
                        code_snippet=self._extract_snippet(content, result.affected_lines),
                        line_numbers=result.affected_lines,
                        explanation=result.explanation,
                        remediation=result.remediation_suggestions,
                        github_url=f"https://github.com/{repo['full_name']}/blob/{repo['default_branch']}/{file_info['path']}",
                        commit_sha=file_info.get('sha')
                    )
                    
                    self.discovered_vulnerabilities.append(candidate)
                    self.stats['vulnerabilities_found'] += 1
                    
                    logger.info(f"🚨 VULNERABILITY FOUND: {vuln_type} in {repo['full_name']}/{file_info['path']} (confidence: {result.confidence:.2f})")
                    
                    # Verify if it's externally reachable
                    logger.info(f"Verifying exploitability for {vuln_type}...")
                    exploitability = await self.verifier.verify_exploitability(
                        vulnerability={
                            'repo_name': repo['full_name'],
                            'file_path': file_info['path'],
                            'vulnerability_type': vuln_type,
                            'severity': result.severity,
                            'code_snippet': candidate.code_snippet
                        },
                        full_code=content,
                        repo_context=context
                    )
                    
                    # Update candidate with exploitability info
                    candidate.is_externally_reachable = exploitability.is_externally_reachable
                    candidate.exploitability_score = exploitability.exploitability_score
                    candidate.attack_vector = exploitability.attack_vector
                    candidate.entry_points = exploitability.entry_points
                    candidate.exploitation_complexity = exploitability.exploitation_complexity
                    candidate.cvss_score = self.verifier.calculate_cvss_score(exploitability)
                    
                    if exploitability.is_externally_reachable:
                        logger.warning(f"⚠️  EXTERNALLY REACHABLE: {vuln_type} can be exploited via {exploitability.attack_vector} "
                                     f"(score: {candidate.cvss_score:.1f}/10)")
                    else:
                        logger.info(f"✓ Not externally reachable - requires {exploitability.attack_vector} access")
                    
                    # Save candidate immediately
                    self._save_candidate(candidate)
            else:
                if result.is_vulnerable:
                    logger.debug(f"Vulnerability found but confidence {result.confidence} below threshold {self.config.min_confidence_threshold}")
                    
        except Exception as e:
            logger.error(f"Error analyzing file {file_info['path']} in {repo['full_name']}: {e}", exc_info=True)
    
    async def _deep_analysis_phase(self):
        """Perform deep analysis on high-confidence vulnerabilities."""
        high_confidence_vulns = [
            v for v in self.discovered_vulnerabilities 
            if v.confidence >= 0.8 and not v.verified
        ]
        
        logger.info(f"Performing deep analysis on {len(high_confidence_vulns)} high-confidence vulnerabilities")
        
        for vuln in high_confidence_vulns:
            try:
                # Get additional context (surrounding files, dependencies, etc.)
                context = await self.github_miner.get_extended_context(
                    repo_name=vuln.repo_name,
                    file_path=vuln.file_path
                )
                
                # Re-analyze with more context
                enhanced_result = await self.ai_brain.analyze_code_for_vulnerabilities(
                    code=vuln.code_snippet,
                    context={
                        **context,
                        'previous_analysis': vuln.explanation,
                        'deep_analysis': True
                    }
                )
                
                # Update vulnerability with enhanced analysis
                vuln.verified = enhanced_result.confidence >= 0.9
                vuln.false_positive = enhanced_result.confidence < 0.5
                
                if vuln.false_positive:
                    self.stats['false_positives'] += 1
                    
            except Exception as e:
                logger.error(f"Error in deep analysis: {e}")
    
    async def _learning_phase(self):
        """AI learns patterns from discovered vulnerabilities."""
        verified_vulns = [v for v in self.discovered_vulnerabilities if v.verified]
        
        logger.info(f"Learning patterns from {len(verified_vulns)} verified vulnerabilities")
        
        # Group by vulnerability type
        vuln_groups = {}
        for vuln in verified_vulns:
            if vuln.vulnerability_type not in vuln_groups:
                vuln_groups[vuln.vulnerability_type] = []
            vuln_groups[vuln.vulnerability_type].append(vuln)
        
        # Learn patterns for each type
        for vuln_type, vulns in vuln_groups.items():
            if len(vulns) >= 2:  # Need at least 2 examples to learn
                try:
                    # Select best examples
                    examples = sorted(vulns, key=lambda v: v.confidence, reverse=True)[:5]
                    
                    for example in examples:
                        pattern = await self.ai_brain.learn_from_vulnerability(
                            vuln_code=example.code_snippet,
                            vuln_type=vuln_type,
                            context={
                                'repo': example.repo_name,
                                'severity': example.severity,
                                'explanation': example.explanation
                            }
                        )
                        self.stats['patterns_learned'] += 1
                        
                except Exception as e:
                    logger.error(f"Error learning pattern for {vuln_type}: {e}")
        
        # Export learned patterns
        if self.ai_brain.get_learned_patterns():
            patterns_file = self.config.output_dir / "patterns" / f"learned_patterns_{self.start_time.strftime('%Y%m%d_%H%M%S')}.json"
            self.ai_brain.export_patterns(str(patterns_file))
    
    async def _generate_reports(self):
        """Generate comprehensive vulnerability reports."""
        # Prepare findings for report
        findings = []
        for vuln in self.discovered_vulnerabilities:
            if not vuln.false_positive:
                findings.append({
                    'repo': vuln.repo_name,
                    'file': vuln.file_path,
                    'type': vuln.vulnerability_type,
                    'severity': vuln.severity,
                    'confidence': vuln.confidence,
                    'verified': vuln.verified,
                    'explanation': vuln.explanation,
                    'remediation': vuln.remediation,
                    'github_url': vuln.github_url,
                    'discovered_at': vuln.discovered_at.isoformat()
                })
        
        # Generate markdown report
        timestamp = self.start_time.strftime('%Y%m%d_%H%M%S')
        
        md_report = await self.report_generator.generate_markdown_report(
            findings=findings,
            stats=self.stats,
            duration=(datetime.utcnow() - self.start_time).total_seconds() / 3600
        )
        
        report_path = self.config.output_dir / "reports" / f"vulnerability_report_{timestamp}.md"
        with open(report_path, 'w') as f:
            f.write(md_report)
        
        # Generate JSON report for programmatic access
        json_report = {
            'metadata': {
                'agent_version': '1.0.0',
                'start_time': self.start_time.isoformat(),
                'end_time': datetime.utcnow().isoformat(),
                'stats': self.stats,
                'config': {
                    'target_languages': self.config.target_languages,
                    'min_confidence': self.config.min_confidence_threshold
                }
            },
            'findings': findings,
            'learned_patterns': len(self.ai_brain.get_learned_patterns()),
            'search_queries': self.search_queries_used
        }
        
        json_path = self.config.output_dir / "reports" / f"vulnerability_report_{timestamp}.json"
        with open(json_path, 'w') as f:
            json.dump(json_report, f, indent=2)
        
        logger.info(f"Reports generated: {report_path} and {json_path}")
    
    def _extract_snippet(self, content: str, line_ranges: List[Tuple[int, int]], 
                        context_lines: int = 5) -> str:
        """Extract code snippet with context."""
        lines = content.split('\n')
        snippet_lines = []
        
        for start, end in line_ranges:
            # Add context before
            context_start = max(0, start - context_lines - 1)
            context_end = min(len(lines), end + context_lines)
            
            for i in range(context_start, context_end):
                line_num = i + 1
                if start <= line_num <= end:
                    snippet_lines.append(f">>> {line_num}: {lines[i]}")
                else:
                    snippet_lines.append(f"    {line_num}: {lines[i]}")
        
        return '\n'.join(snippet_lines)
    
    def _detect_language(self, file_path: str) -> str:
        """Detect programming language from file path."""
        ext_to_lang = {
            '.py': 'Python',
            '.js': 'JavaScript',
            '.ts': 'TypeScript',
            '.java': 'Java',
            '.c': 'C',
            '.cpp': 'C++',
            '.cc': 'C++',
            '.go': 'Go',
            '.rb': 'Ruby',
            '.php': 'PHP',
            '.cs': 'C#',
            '.swift': 'Swift',
            '.kt': 'Kotlin',
            '.rs': 'Rust',
            '.scala': 'Scala'
        }
        
        ext = Path(file_path).suffix.lower()
        return ext_to_lang.get(ext, 'Unknown')
    
    def _get_extensions_for_languages(self, languages: List[str]) -> List[str]:
        """Get file extensions for given languages."""
        lang_to_ext = {
            'Python': ['.py'],
            'JavaScript': ['.js', '.jsx'],
            'TypeScript': ['.ts', '.tsx'],
            'Java': ['.java'],
            'C': ['.c', '.h'],
            'C++': ['.cpp', '.cc', '.cxx', '.hpp'],
            'Go': ['.go'],
            'Ruby': ['.rb'],
            'PHP': ['.php'],
            'C#': ['.cs'],
            'Swift': ['.swift'],
            'Kotlin': ['.kt'],
            'Rust': ['.rs'],
            'Scala': ['.scala']
        }
        
        extensions = []
        for lang in languages:
            extensions.extend(lang_to_ext.get(lang, []))
        
        return extensions if extensions else ['.py', '.js', '.java', '.c', '.go']
    
    def _save_candidate(self, candidate: VulnerabilityCandidate):
        """Save a vulnerability candidate to disk."""
        # Sanitize filename - remove special characters
        safe_vuln_type = re.sub(r'[^\w\s-]', '', candidate.vulnerability_type).strip().replace(' ', '_')
        safe_repo_name = candidate.repo_name.replace('/', '_')
        timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S_%f')
        filename = f"{safe_vuln_type}_{safe_repo_name}_{timestamp}.json"
        filepath = self.config.output_dir / "candidates" / filename
        
        with open(filepath, 'w') as f:
            json.dump({
                'repo_name': candidate.repo_name,
                'file_path': candidate.file_path,
                'vulnerability_type': candidate.vulnerability_type,
                'severity': candidate.severity,
                'confidence': candidate.confidence,
                'code_snippet': candidate.code_snippet,
                'line_numbers': candidate.line_numbers,
                'explanation': candidate.explanation,
                'remediation': candidate.remediation,
                'discovered_at': candidate.discovered_at.isoformat(),
                'github_url': candidate.github_url,
                'commit_sha': candidate.commit_sha,
                'is_externally_reachable': candidate.is_externally_reachable,
                'exploitability_score': candidate.exploitability_score,
                'attack_vector': candidate.attack_vector,
                'entry_points': candidate.entry_points,
                'exploitation_complexity': candidate.exploitation_complexity,
                'cvss_score': candidate.cvss_score
            }, f, indent=2)
    
    def _save_agent_state(self):
        """Save agent state for resumption."""
        state = {
            'start_time': self.start_time.isoformat(),
            'processed_repos': list(self.processed_repos),
            'stats': self.stats,
            'search_queries_used': self.search_queries_used,
            'vulnerabilities_count': len(self.discovered_vulnerabilities)
        }
        
        state_file = self.config.output_dir / "agent_state.json"
        with open(state_file, 'w') as f:
            json.dump(state, f, indent=2)