"""
GitHub Mining Module - AI-driven repository and code discovery.
Implements ethical constraints and rate limiting.
"""

import asyncio
import aiohttp
import logging
import base64
import ssl
import certifi
from typing import List, Dict, Any, Optional, Set
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from urllib.parse import urlparse

from ..core.ai_brain import AIBrain

logger = logging.getLogger(__name__)


class GitHubMiner:
    """
    Mines GitHub repositories for vulnerability analysis.
    Respects rate limits and implements ethical constraints.
    """
    
    def __init__(self, token: str, ai_brain: AIBrain, ethical_mode: bool = True):
        self.token = token
        self.ai_brain = ai_brain
        self.ethical_mode = ethical_mode
        
        # API endpoints
        self.base_url = "https://api.github.com"
        self.search_repos_url = f"{self.base_url}/search/repositories"
        self.search_code_url = f"{self.base_url}/search/code"
        
        # Rate limiting
        self.rate_limit_remaining = 5000
        self.rate_limit_reset = datetime.utcnow()
        self.requests_made = 0
        
        # Cache for security.txt files
        self.security_txt_cache = {}
        
        # Headers for API requests
        self.headers = {
            "Authorization": f"token {self.token}",
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "VulnHunter/1.0 (Security Research Tool)"
        }
        
        # SSL context for macOS certificate issues
        self.ssl_context = ssl.create_default_context(cafile=certifi.where())
        
        # Ethical constraints
        self.excluded_orgs = {
            "government", "military", "defense", "police",
            "intelligence", "nsa", "cia", "fbi", "dod"
        }
        
        # File size limits (in bytes)
        self.max_file_size = 10 * 1024 * 1024  # 10MB
    
    async def search_repositories(self, query: str, 
                                max_repos: int = 100,
                                sort: str = "stars") -> List[Dict[str, Any]]:
        """
        Search GitHub repositories using AI-optimized queries.
        
        Args:
            query: Search query string
            max_repos: Maximum number of repositories to return
            sort: Sort order (stars, forks, updated)
            
        Returns:
            List of repository dictionaries
        """
        try:
            repos = []
            page = 1
            per_page = min(100, max_repos)
            
            while len(repos) < max_repos:
                # Check rate limit
                if not await self._check_rate_limit():
                    logger.warning("Rate limit reached, waiting...")
                    await self._wait_for_rate_limit_reset()
                
                # Make search request
                params = {
                    "q": query,
                    "sort": sort,
                    "order": "desc",
                    "per_page": per_page,
                    "page": page
                }
                
                logger.debug(f"Searching GitHub with query: {query}, page: {page}")
                
                connector = aiohttp.TCPConnector(ssl=self.ssl_context)
                async with aiohttp.ClientSession(connector=connector) as session:
                    async with session.get(self.search_repos_url,
                                         headers=self.headers,
                                         params=params) as response:
                        self.requests_made += 1
                        await self._update_rate_limits(response.headers)
                        
                        if response.status == 200:
                            data = await response.json()
                            items = data.get("items", [])
                            logger.info(f"Search returned {len(items)} repositories on page {page}")
                            
                            # Filter repositories based on ethical constraints
                            filtered_count = 0
                            for repo in items:
                                if await self._is_ethical_target(repo):
                                    repos.append(repo)
                                    logger.debug(f"Added repo: {repo['full_name']} (stars: {repo.get('stargazers_count', 0)})")
                                    if len(repos) >= max_repos:
                                        break
                                else:
                                    filtered_count += 1
                            
                            if filtered_count > 0:
                                logger.info(f"Filtered out {filtered_count} repos due to ethical constraints")
                            
                            # Check if there are more pages
                            if len(items) < per_page or len(repos) >= max_repos:
                                break
                            
                            page += 1
                        else:
                            error_text = await response.text()
                            logger.error(f"GitHub API error: {response.status} - {error_text}")
                            break
                
                # Rate limit delay
                await asyncio.sleep(0.5)
            
            logger.info(f"Found {len(repos)} repositories for query: {query}")
            return repos[:max_repos]
            
        except Exception as e:
            logger.error(f"Error searching repositories: {e}")
            return []
    
    async def get_interesting_files(self, repo: Dict[str, Any],
                                  extensions: List[str] = None,
                                  max_files: int = 50) -> List[Dict[str, Any]]:
        """
        Get interesting files from a repository that might contain vulnerabilities.
        Uses AI to identify high-value targets.
        
        Args:
            repo: Repository dictionary
            extensions: File extensions to look for
            max_files: Maximum files to return
            
        Returns:
            List of file information dictionaries
        """
        if not extensions:
            extensions = ['.py', '.js', '.java', '.c', '.cpp', '.go', '.rb', '.php']
        
        try:
            # Get repository tree
            tree_url = f"{self.base_url}/repos/{repo['full_name']}/git/trees/{repo['default_branch']}?recursive=1"
            
            connector = aiohttp.TCPConnector(ssl=self.ssl_context)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.get(tree_url, headers=self.headers) as response:
                    self.requests_made += 1
                    await self._update_rate_limits(response.headers)
                    
                    if response.status != 200:
                        logger.error(f"Failed to get tree for {repo['full_name']}")
                        return []
                    
                    data = await response.json()
                    tree = data.get("tree", [])
            
            # Filter files by extension and interest level
            interesting_files = []
            
            # High-priority file patterns (more likely to contain vulnerabilities)
            high_priority_patterns = [
                r'auth', r'login', r'security', r'crypto', r'password',
                r'token', r'session', r'upload', r'download', r'exec',
                r'eval', r'serialize', r'xml', r'sql', r'query',
                r'command', r'shell', r'process', r'file', r'path',
                r'config', r'settings', r'database', r'api', r'webhook'
            ]
            
            for item in tree:
                if item['type'] != 'blob':
                    continue
                
                # Check file extension
                file_path = item['path']
                if not any(file_path.endswith(ext) for ext in extensions):
                    continue
                
                # Check file size
                if item.get('size', 0) > self.max_file_size:
                    continue
                
                # Calculate interest score based on filename
                interest_score = 0
                file_lower = file_path.lower()
                
                for pattern in high_priority_patterns:
                    if re.search(pattern, file_lower):
                        interest_score += 10
                
                # Boost score for certain directories
                if any(dir in file_path.lower() for dir in ['src/', 'lib/', 'core/', 'utils/', 'handlers/']):
                    interest_score += 5
                
                # Penalty for test/doc files
                if any(dir in file_path.lower() for dir in ['test/', 'tests/', 'docs/', 'examples/']):
                    interest_score -= 5
                
                interesting_files.append({
                    'path': file_path,
                    'sha': item['sha'],
                    'size': item.get('size', 0),
                    'interest_score': interest_score
                })
            
            # Sort by interest score and return top files
            interesting_files.sort(key=lambda x: x['interest_score'], reverse=True)
            
            # Use AI to further prioritize files if we have too many
            if len(interesting_files) > max_files * 2:
                prioritized = await self._ai_prioritize_files(
                    repo=repo,
                    files=interesting_files[:max_files * 2]
                )
                return prioritized[:max_files]
            
            return interesting_files[:max_files]
            
        except Exception as e:
            logger.error(f"Error getting files from {repo['full_name']}: {e}")
            return []
    
    async def get_file_content(self, repo: Dict[str, Any], 
                             file_path: str) -> Optional[str]:
        """
        Get the content of a specific file from a repository.
        
        Args:
            repo: Repository dictionary
            file_path: Path to the file in the repository
            
        Returns:
            File content as string, or None if failed
        """
        try:
            # Check rate limit
            if not await self._check_rate_limit():
                await self._wait_for_rate_limit_reset()
            
            content_url = f"{self.base_url}/repos/{repo['full_name']}/contents/{file_path}"
            
            connector = aiohttp.TCPConnector(ssl=self.ssl_context)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.get(content_url, headers=self.headers) as response:
                    self.requests_made += 1
                    await self._update_rate_limits(response.headers)
                    
                    if response.status == 200:
                        data = await response.json()
                        
                        # Decode base64 content
                        if data.get('encoding') == 'base64':
                            content = base64.b64decode(data['content']).decode('utf-8', errors='ignore')
                            return content
                        else:
                            logger.warning(f"Unknown encoding: {data.get('encoding')}")
                            return None
                    else:
                        logger.error(f"Failed to get content for {file_path}: {response.status}")
                        return None
                        
        except Exception as e:
            logger.error(f"Error getting file content: {e}")
            return None
    
    async def get_extended_context(self, repo_name: str, 
                                 file_path: str) -> Dict[str, Any]:
        """
        Get extended context about a file for deeper analysis.
        Includes dependencies, imports, related files, etc.
        
        Args:
            repo_name: Full repository name (owner/repo)
            file_path: Path to the file
            
        Returns:
            Extended context dictionary
        """
        context = {
            'repo_name': repo_name,
            'file_path': file_path,
            'related_files': [],
            'dependencies': [],
            'recent_commits': [],
            'security_config': None
        }
        
        try:
            # Get repository info for more context
            repo_url = f"{self.base_url}/repos/{repo_name}"
            connector = aiohttp.TCPConnector(ssl=self.ssl_context)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.get(repo_url, headers=self.headers) as response:
                    if response.status == 200:
                        repo_data = await response.json()
                        context['language'] = repo_data.get('language')
                        context['topics'] = repo_data.get('topics', [])
                        context['has_issues'] = repo_data.get('has_issues')
                        context['archived'] = repo_data.get('archived')
            
            # Check for security.txt or SECURITY.md
            security_files = ['SECURITY.md', 'security.txt', '.github/SECURITY.md']
            for sec_file in security_files:
                content = await self.get_file_content({'full_name': repo_name}, sec_file)
                if content:
                    context['security_config'] = {
                        'file': sec_file,
                        'content': content[:1000]  # First 1000 chars
                    }
                    break
            
            # Get related files in the same directory
            file_dir = str(Path(file_path).parent)
            if file_dir != '.':
                tree_url = f"{self.base_url}/repos/{repo_name}/contents/{file_dir}"
                connector = aiohttp.TCPConnector(ssl=self.ssl_context)
                async with aiohttp.ClientSession(connector=connector) as session:
                    async with session.get(tree_url, headers=self.headers) as response:
                        if response.status == 200:
                            files = await response.json()
                            context['related_files'] = [
                                f['path'] for f in files 
                                if f['type'] == 'file' and f['path'] != file_path
                            ][:10]  # Limit to 10 related files
            
        except Exception as e:
            logger.error(f"Error getting extended context: {e}")
        
        return context
    
    async def _ai_prioritize_files(self, repo: Dict[str, Any], 
                                  files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Use AI to prioritize files based on vulnerability likelihood.
        
        Args:
            repo: Repository information
            files: List of file dictionaries
            
        Returns:
            Prioritized list of files
        """
        try:
            # Prepare file information for AI
            file_info = [
                {
                    'path': f['path'],
                    'size': f['size'],
                    'initial_score': f['interest_score']
                }
                for f in files
            ]
            
            # Ask AI to prioritize
            prompt = f"""Given this repository: {repo['full_name']} ({repo.get('description', 'No description')})
Language: {repo.get('language', 'Unknown')}

Prioritize these files by likelihood of containing security vulnerabilities:
{json.dumps(file_info, indent=2)}

Return a JSON array of file paths ordered by vulnerability likelihood (highest first).
Consider: authentication code, input handling, file operations, network operations, crypto, serialization."""

            messages = [
                {"role": "system", "content": "You are a security expert prioritizing files for vulnerability analysis."},
                {"role": "user", "content": prompt}
            ]
            
            response = await self.ai_brain._async_openai_call(messages)
            
            # Extract JSON from response
            try:
                # Clean up response if wrapped in code blocks
                if "```json" in response:
                    start = response.find("```json") + 7
                    end = response.find("```", start)
                    response = response[start:end].strip()
                elif "```" in response:
                    start = response.find("```") + 3
                    end = response.find("```", start)
                    response = response[start:end].strip()
                
                prioritized_paths = json.loads(response)
                
                # Ensure it's a list
                if not isinstance(prioritized_paths, list):
                    logger.warning("AI returned non-list for file prioritization")
                    return files
                
                # Reorder files based on AI prioritization
                path_to_file = {f['path']: f for f in files}
                prioritized_files = []
                
                for path in prioritized_paths:
                    if path in path_to_file:
                        prioritized_files.append(path_to_file[path])
                
                # Add any files AI might have missed
                for f in files:
                    if f not in prioritized_files:
                        prioritized_files.append(f)
                
                logger.debug(f"Successfully prioritized {len(prioritized_files)} files")
                return prioritized_files
                
            except json.JSONDecodeError as e:
                logger.warning(f"Failed to parse AI prioritization response: {e}")
                logger.debug(f"Response was: {response[:200]}...")
                # Fall back to original order
                return files
            
        except Exception as e:
            logger.error(f"Error in AI file prioritization: {e}")
            # Fall back to original order
            return files
    
    async def _is_ethical_target(self, repo: Dict[str, Any]) -> bool:
        """
        Check if a repository is an ethical target for security research.
        
        Args:
            repo: Repository dictionary
            
        Returns:
            True if ethical to analyze, False otherwise
        """
        if not self.ethical_mode:
            return True
        
        # Check organization
        owner = repo.get('owner', {})
        org_name = owner.get('login', '').lower()
        org_type = owner.get('type', '').lower()
        
        # Exclude certain organizations
        for excluded in self.excluded_orgs:
            if excluded in org_name:
                logger.info(f"Excluding {repo['full_name']} - matches excluded org pattern: {excluded}")
                return False
        
        # Check for security.txt if configured
        if hasattr(self, 'respect_security_txt') and self.respect_security_txt:
            security_txt = await self._check_security_txt(repo)
            if security_txt and 'do-not-scan' in security_txt.lower():
                logger.info(f"Excluding {repo['full_name']} - security.txt requests no scanning")
                return False
        
        # Additional ethical checks
        description = (repo.get('description') or '').lower()
        if any(word in description for word in ['classified', 'confidential', 'proprietary', 'internal']):
            logger.info(f"Excluding {repo['full_name']} - potentially sensitive based on description")
            return False
        
        return True
    
    async def _check_security_txt(self, repo: Dict[str, Any]) -> Optional[str]:
        """
        Check for security.txt file in repository.
        
        Args:
            repo: Repository dictionary
            
        Returns:
            Content of security.txt if found, None otherwise
        """
        repo_name = repo['full_name']
        
        # Check cache first
        if repo_name in self.security_txt_cache:
            return self.security_txt_cache[repo_name]
        
        # Try common locations
        security_locations = [
            'security.txt',
            '.well-known/security.txt',
            'SECURITY.md',
            '.github/SECURITY.md'
        ]
        
        for location in security_locations:
            content = await self.get_file_content(repo, location)
            if content:
                self.security_txt_cache[repo_name] = content
                return content
        
        self.security_txt_cache[repo_name] = None
        return None
    
    async def _check_rate_limit(self) -> bool:
        """Check if we have rate limit available."""
        if self.rate_limit_remaining > 10:
            return True
        
        if datetime.utcnow() > self.rate_limit_reset:
            # Rate limit should have reset
            return True
        
        return False
    
    async def _wait_for_rate_limit_reset(self):
        """Wait for rate limit to reset."""
        wait_time = (self.rate_limit_reset - datetime.utcnow()).total_seconds()
        if wait_time > 0:
            logger.info(f"Waiting {wait_time:.0f} seconds for rate limit reset...")
            await asyncio.sleep(wait_time + 1)
    
    async def _update_rate_limits(self, headers):
        """Update rate limit information from response headers."""
        if 'X-RateLimit-Remaining' in headers:
            self.rate_limit_remaining = int(headers['X-RateLimit-Remaining'])
        
        if 'X-RateLimit-Reset' in headers:
            self.rate_limit_reset = datetime.utcfromtimestamp(
                int(headers['X-RateLimit-Reset'])
            )
        
        logger.debug(f"Rate limit: {self.rate_limit_remaining} remaining, resets at {self.rate_limit_reset}")
    
    def get_stats(self) -> Dict[str, Any]:
        """Get mining statistics."""
        return {
            'requests_made': self.requests_made,
            'rate_limit_remaining': self.rate_limit_remaining,
            'rate_limit_reset': self.rate_limit_reset.isoformat()
        }