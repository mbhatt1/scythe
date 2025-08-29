"""
AI-powered report generation for vulnerability findings.
Creates comprehensive markdown security reports.
"""

import logging
from typing import List, Dict, Any
from datetime import datetime
from collections import Counter, defaultdict

from ..core.ai_brain import AIBrain

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Generates comprehensive vulnerability reports using AI.
    Outputs clean, actionable markdown reports.
    """
    
    def __init__(self, ai_brain: AIBrain):
        self.ai_brain = ai_brain
        
        self.cwe_mapping = {
            'SQL Injection': 'CWE-89',
            'XSS': 'CWE-79',
            'Command Injection': 'CWE-77',
            'Path Traversal': 'CWE-22',
            'Deserialization': 'CWE-502',
            'XXE': 'CWE-611',
            'SSRF': 'CWE-918',
            'Authentication Bypass': 'CWE-287',
            'Cryptographic Weakness': 'CWE-326',
            'Race Condition': 'CWE-362',
            'Buffer Overflow': 'CWE-120',
            'Prototype Pollution': 'CWE-1321',
            'ZIP Slip': 'CWE-22',
            'Template Injection': 'CWE-94'
        }
    
    async def generate_markdown_report(self, findings: List[Dict[str, Any]], 
                                     stats: Dict[str, Any],
                                     duration: float) -> str:
        """
        Generate a comprehensive markdown report.
        
        Args:
            findings: List of vulnerability findings
            stats: Statistics dictionary
            duration: Scan duration in hours
            
        Returns:
            Markdown formatted report
        """
        # Use AI to generate executive summary
        executive_summary = await self._generate_executive_summary(findings, stats)
        
        # Build the report
        report_lines = [
            "# VulnHunter Security Assessment Report",
            "",
            f"**Generated:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}  ",
            f"**Duration:** {duration:.2f} hours  ",
            f"**AI Model:** GPT-4  ",
            "",
            "## Executive Summary",
            "",
            executive_summary,
            "",
            "## Scan Statistics",
            "",
            f"- **Repositories Analyzed:** {stats['repos_analyzed']:,}",
            f"- **Files Scanned:** {stats['files_scanned']:,}",
            f"- **Vulnerabilities Found:** {stats['vulnerabilities_found']:,}",
            f"- **False Positives Filtered:** {stats['false_positives']:,}",
            f"- **AI Analysis Calls:** {stats['ai_calls_made']:,}",
            f"- **Patterns Learned:** {stats['patterns_learned']:,}",
            "",
            "## Vulnerability Summary",
            ""
        ]
        
        # Add vulnerability statistics
        severity_counts = Counter(f['severity'] for f in findings)
        type_counts = Counter(f['type'] for f in findings)
        
        report_lines.extend([
            "### By Severity",
            "",
            "| Severity | Count | Percentage |",
            "|----------|-------|------------|"
        ])
        
        total = len(findings)
        for severity in ['critical', 'high', 'medium', 'low']:
            count = severity_counts.get(severity, 0)
            percentage = (count / total * 100) if total > 0 else 0
            report_lines.append(f"| {severity.capitalize()} | {count} | {percentage:.1f}% |")
        
        report_lines.extend([
            "",
            "### By Type",
            "",
            "| Vulnerability Type | Count | CWE ID |",
            "|-------------------|-------|--------|"
        ])
        
        for vuln_type, count in type_counts.most_common(10):
            cwe = self.cwe_mapping.get(vuln_type, 'N/A')
            report_lines.append(f"| {vuln_type} | {count} | {cwe} |")
        
        # Add detailed findings
        report_lines.extend([
            "",
            "## Critical and High Severity Findings",
            "",
            "_Showing top vulnerabilities that require immediate attention_",
            ""
        ])
        
        # Separate externally reachable vulnerabilities
        externally_reachable = [f for f in findings if f.get('is_externally_reachable', False)]
        if externally_reachable:
            report_lines.extend([
                "## ⚠️  Externally Reachable Vulnerabilities",
                "",
                "_These vulnerabilities can be exploited from external attack vectors and require immediate attention_",
                ""
            ])
            
            externally_reachable.sort(key=lambda x: (-x.get('cvss_score', 0), -x['confidence']))
            
            for i, finding in enumerate(externally_reachable[:20], 1):
                report_lines.extend([
                    f"### {i}. {finding['type']} in {finding['repo']}",
                    "",
                    f"- **CVSS Score:** {finding.get('cvss_score', 0):.1f}/10",
                    f"- **Attack Vector:** {finding.get('attack_vector', 'unknown').upper()}",
                    f"- **Exploitability:** {finding.get('exploitability_score', 0):.1%}",
                    f"- **Complexity:** {finding.get('exploitation_complexity', 'unknown').upper()}",
                    f"- **File:** [{finding['file']}]({finding.get('github_url', '#')})",
                    "",
                    "**Entry Points:**"
                ])
                
                for entry_point in finding.get('entry_points', [])[:5]:
                    report_lines.append(f"- {entry_point}")
                
                report_lines.extend([
                    "",
                    "**Description:**",
                    f"> {finding['explanation']}",
                    "",
                    "**Remediation:**"
                ])
                
                for remediation in finding.get('remediation', []):
                    report_lines.append(f"- {remediation}")
                
                report_lines.extend(["", "---", ""])
        
        # Filter and sort other critical/high findings
        critical_high = [f for f in findings if f['severity'] in ['critical', 'high'] and not f.get('is_externally_reachable', False)]
        critical_high.sort(key=lambda x: (x['severity'] != 'critical', -x['confidence']))
        
        if critical_high:
            report_lines.extend([
                "## Other Critical and High Severity Findings",
                "",
                "_These vulnerabilities require local access or specific conditions to exploit_",
                ""
            ])
        
            for i, finding in enumerate(critical_high[:30], 1):
                report_lines.extend([
                    f"### {i}. {finding['type']} in {finding['repo']}",
                    "",
                    f"- **Severity:** {finding['severity'].upper()}",
                    f"- **Confidence:** {finding['confidence']:.1%}",
                    f"- **Attack Vector:** {finding.get('attack_vector', 'local').upper()}",
                    f"- **File:** [{finding['file']}]({finding.get('github_url', '#')})",
                    f"- **Verified:** {'Yes ✓' if finding.get('verified') else 'No'}",
                    "",
                    "**Description:**",
                    f"> {finding['explanation']}",
                    "",
                    "**Remediation:**"
                ])
            
            for remediation in finding.get('remediation', []):
                report_lines.append(f"- {remediation}")
            
            report_lines.extend(["", "---", ""])
        
        # Group remaining findings by repository
        report_lines.extend([
            "## Repository Summary",
            "",
            "_Top affected repositories by vulnerability count_",
            ""
        ])
        
        repo_findings = defaultdict(list)
        for finding in findings:
            repo_findings[finding['repo']].append(finding)
        
        sorted_repos = sorted(repo_findings.items(), 
                            key=lambda x: len(x[1]), 
                            reverse=True)
        
        report_lines.extend([
            "| Repository | Total Vulns | Critical | High | Medium | Low | Externally Reachable |",
            "|------------|-------------|----------|------|---------|-----|---------------------|"
        ])
        
        for repo, vulns in sorted_repos[:20]:
            sev_counts = Counter(v['severity'] for v in vulns)
            reachable_count = sum(1 for v in vulns if v.get('is_externally_reachable', False))
            report_lines.append(
                f"| {repo} | {len(vulns)} | "
                f"{sev_counts.get('critical', 0)} | "
                f"{sev_counts.get('high', 0)} | "
                f"{sev_counts.get('medium', 0)} | "
                f"{sev_counts.get('low', 0)} | "
                f"{'⚠️ ' + str(reachable_count) if reachable_count > 0 else '0'} |"
            )
        
        # Add recommendations
        recommendations = await self._generate_recommendations(findings, stats)
        report_lines.extend([
            "",
            "## AI-Generated Recommendations",
            "",
            recommendations,
            "",
            "---",
            "",
            "_This report was generated by VulnHunter, an AI-powered vulnerability mining agent. "
            "All findings should be manually verified before taking action._"
        ])
        
        return '\n'.join(report_lines)
    
    async def _generate_executive_summary(self, findings: List[Dict[str, Any]], 
                                        stats: Dict[str, Any]) -> str:
        """Generate executive summary using AI."""
        try:
            # Prepare summary data
            severity_counts = Counter(f['severity'] for f in findings)
            type_counts = Counter(f['type'] for f in findings)
            
            prompt = f"""Generate a concise executive summary for this security assessment:

Scan Statistics:
- Repositories analyzed: {stats['repos_analyzed']}
- Vulnerabilities found: {stats['vulnerabilities_found']}
- Critical: {severity_counts.get('critical', 0)}
- High: {severity_counts.get('high', 0)}
- Medium: {severity_counts.get('medium', 0)}
- Low: {severity_counts.get('low', 0)}

Top vulnerability types:
{', '.join(f"{t}: {c}" for t, c in type_counts.most_common(5))}

Write a 3-4 paragraph executive summary that:
1. Highlights the key risks discovered
2. Provides context on the severity
3. Emphasizes the most critical findings
4. Sets the tone for action without being alarmist"""

            messages = [
                {"role": "system", "content": "You are a security expert writing an executive summary."},
                {"role": "user", "content": prompt}
            ]
            
            summary = await self.ai_brain._async_openai_call(messages)
            return summary
            
        except Exception as e:
            logger.error(f"Error generating executive summary: {e}")
            return f"The security assessment identified {stats['vulnerabilities_found']} potential vulnerabilities across {stats['repos_analyzed']} repositories, with {severity_counts.get('critical', 0)} critical and {severity_counts.get('high', 0)} high severity findings requiring immediate attention."
    
    async def _generate_recommendations(self, findings: List[Dict[str, Any]], 
                                      stats: Dict[str, Any]) -> str:
        """Generate actionable recommendations using AI."""
        try:
            # Analyze patterns
            type_counts = Counter(f['type'] for f in findings)
            severity_counts = Counter(f['severity'] for f in findings)
            
            prompt = f"""Based on this security assessment, provide actionable recommendations:

Findings summary:
- Total vulnerabilities: {len(findings)}
- Critical/High: {severity_counts.get('critical', 0) + severity_counts.get('high', 0)}
- Top vulnerability types: {', '.join(f"{t}: {c}" for t, c in type_counts.most_common(5))}

Generate 5-7 specific, actionable recommendations that:
1. Address the most critical risks
2. Provide concrete steps for remediation
3. Suggest preventive measures
4. Consider the scale of issues found
5. Include both short-term fixes and long-term improvements

Format as a bulleted list with clear, technical recommendations."""

            messages = [
                {"role": "system", "content": "You are a security expert providing remediation guidance."},
                {"role": "user", "content": prompt}
            ]
            
            recommendations = await self.ai_brain._async_openai_call(messages)
            return recommendations
            
        except Exception as e:
            logger.error(f"Error generating recommendations: {e}")
            return """- Prioritize remediation of critical and high severity vulnerabilities
- Implement security code review practices for the identified vulnerability patterns
- Establish secure coding guidelines based on the most common issues found
- Consider automated security testing integration in CI/CD pipelines
- Provide security training focused on the top vulnerability types discovered"""