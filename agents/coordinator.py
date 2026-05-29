"""
Agent Coordinator - Orchestrates the multi-agent system

The coordinator manages the workflow between planning, execution, and reflection agents,
ensuring they work together effectively to analyze threats and provide recommendations.
"""

import logging
from typing import Dict, List, Any, Optional
from datetime import datetime
import json

from .planning_agent import PlanningAgent
from .execution_agent import ExecutionAgent
from .reflection_agent import ReflectionAgent


logger = logging.getLogger(__name__)


class AgentCoordinator:
    """
    Coordinates the multi-agent threat analysis system.
    
    The coordinator implements an agentic workflow:
    1. Planning Agent creates analysis strategy
    2. Execution Agent performs the analysis
    3. Reflection Agent validates and improves results
    4. Coordinator produces final report
    """
    
    def __init__(self, context_manager, config: Dict, enable_reflection: bool = True):
        """
        Initialize the agent coordinator.
        
        Args:
            context_manager: ICA context manager for data access
            config: Configuration dictionary
            enable_reflection: Whether to enable reflection agent
        """
        self.context_manager = context_manager
        self.config = config
        self.enable_reflection = enable_reflection
        
        # Initialize agents
        logger.info("Initializing agents...")
        self.planning_agent = PlanningAgent(context_manager, config)
        self.execution_agent = ExecutionAgent(context_manager, config)
        
        if enable_reflection:
            self.reflection_agent = ReflectionAgent(context_manager, config)
        else:
            self.reflection_agent = None
            logger.info("Reflection agent disabled")
        
        # Analysis history
        self.analysis_history = []
        
        logger.info("Agent coordinator initialized successfully")
    
    def create_analysis_plan(self) -> Dict[str, Any]:
        """
        Create an analysis plan using the planning agent.
        
        Returns:
            Analysis plan with tasks and priorities
        """
        logger.info("Creating analysis plan...")
        
        try:
            plan = self.planning_agent.create_plan()
            logger.info(f"Plan created with {len(plan.get('tasks', []))} tasks")
            return plan
        except Exception as e:
            logger.error(f"Failed to create plan: {str(e)}")
            raise
    
    def execute_analysis(self, plan: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute the analysis plan using the execution agent.
        
        Args:
            plan: Analysis plan from planning agent
            
        Returns:
            Analysis results
        """
        logger.info("Executing analysis plan...")
        
        try:
            results = self.execution_agent.execute(plan)
            logger.info(f"Analysis complete: {results.get('total_paths', 0)} paths found")
            return results
        except Exception as e:
            logger.error(f"Analysis execution failed: {str(e)}")
            raise
    
    def reflect_and_refine(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validate and refine results using the reflection agent.
        
        Args:
            results: Initial analysis results
            
        Returns:
            Refined results with improved recommendations
        """
        if not self.enable_reflection or not self.reflection_agent:
            logger.info("Reflection disabled, returning original results")
            results['confidence'] = 85  # Lower confidence without reflection
            return results
        
        logger.info("Reflecting on analysis results...")
        
        try:
            refined = self.reflection_agent.reflect(results)
            logger.info(f"Reflection complete: confidence {refined.get('confidence', 0)}%")
            return refined
        except Exception as e:
            logger.error(f"Reflection failed: {str(e)}")
            # Return original results if reflection fails
            results['confidence'] = 75
            return results
    
    def run_analysis(self) -> Dict[str, Any]:
        """
        Run complete analysis workflow: plan → execute → reflect.
        
        Returns:
            Complete analysis results
        """
        logger.info("Starting full analysis workflow...")
        start_time = datetime.now()
        
        try:
            # Phase 1: Planning
            plan = self.create_analysis_plan()
            
            # Phase 2: Execution
            results = self.execute_analysis(plan)
            
            # Phase 3: Reflection
            refined_results = self.reflect_and_refine(results)
            
            # Add metadata
            refined_results['analysis_time'] = (datetime.now() - start_time).total_seconds()
            refined_results['timestamp'] = datetime.now().isoformat()
            
            # Store in history
            self.analysis_history.append(refined_results)
            
            logger.info(f"Analysis workflow complete in {refined_results['analysis_time']:.2f}s")
            return refined_results
            
        except Exception as e:
            logger.error(f"Analysis workflow failed: {str(e)}")
            raise
    
    def analyze_user(self, user_id: str) -> Dict[str, Any]:
        """
        Analyze attack paths for a specific user.
        
        Args:
            user_id: User ID to analyze
            
        Returns:
            User-specific analysis results
        """
        logger.info(f"Analyzing user: {user_id}")
        
        plan = {
            'type': 'user_analysis',
            'target': user_id,
            'tasks': [
                {'action': 'find_user_paths', 'target': user_id},
                {'action': 'calculate_risk', 'target': user_id},
                {'action': 'recommend_mitigations', 'target': user_id}
            ]
        }
        
        results = self.execution_agent.execute(plan)
        
        if self.enable_reflection:
            results = self.reflection_agent.reflect(results)
        
        return results
    
    def find_high_risk_paths(self, threshold: float = 7.0) -> Dict[str, Any]:
        """
        Find all attack paths above risk threshold.
        
        Args:
            threshold: Minimum risk score
            
        Returns:
            High-risk paths and recommendations
        """
        logger.info(f"Finding high-risk paths (threshold: {threshold})")
        
        plan = {
            'type': 'high_risk_analysis',
            'threshold': threshold,
            'tasks': [
                {'action': 'find_all_paths'},
                {'action': 'filter_by_risk', 'threshold': threshold},
                {'action': 'prioritize_mitigations'}
            ]
        }
        
        results = self.execution_agent.execute(plan)
        
        if self.enable_reflection:
            results = self.reflection_agent.reflect(results)
        
        return results
    
    def analyze_vulnerability(self, vuln_id: str) -> Dict[str, Any]:
        """
        Analyze the impact of a specific vulnerability.
        
        Args:
            vuln_id: Vulnerability ID
            
        Returns:
            Vulnerability impact analysis
        """
        logger.info(f"Analyzing vulnerability: {vuln_id}")
        
        plan = {
            'type': 'vulnerability_analysis',
            'target': vuln_id,
            'tasks': [
                {'action': 'find_affected_devices', 'target': vuln_id},
                {'action': 'find_paths_using_vuln', 'target': vuln_id},
                {'action': 'assess_patching_priority', 'target': vuln_id}
            ]
        }
        
        results = self.execution_agent.execute(plan)
        
        if self.enable_reflection:
            results = self.reflection_agent.reflect(results)
        
        return results
    
    def generate_report(self, results: Dict[str, Any]) -> str:
        """
        Generate a comprehensive analysis report.
        
        Args:
            results: Analysis results
            
        Returns:
            Formatted report string
        """
        logger.info("Generating analysis report...")
        
        report = []
        report.append("# 🤖 Agentic Threat Exposure Analysis Report")
        report.append(f"\nGenerated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Analysis Time: {results.get('analysis_time', 0):.2f}s")
        report.append(f"Confidence Score: {results.get('confidence', 0)}%")
        report.append("\n" + "="*70 + "\n")
        
        # Environment Summary
        report.append("## 📊 ENVIRONMENT SUMMARY\n")
        env = results.get('environment', {})
        report.append(f"- Users: {env.get('total_users', 0)} ({env.get('low_privilege_users', 0)} low-privilege)")
        report.append(f"- Devices: {env.get('total_devices', 0)} ({env.get('critical_servers', 0)} critical)")
        report.append(f"- Vulnerabilities: {env.get('total_vulnerabilities', 0)}")
        
        # Attack Paths
        report.append("\n## 🚨 ATTACK PATHS DISCOVERED\n")
        paths = results.get('paths', [])
        report.append(f"Total Paths: {len(paths)}")
        
        if paths:
            highest_risk = max(paths, key=lambda p: p.get('risk_score', 0))
            report.append(f"Highest Risk: {highest_risk.get('description', 'N/A')} (Score: {highest_risk.get('risk_score', 0)})")
            
            report.append("\n### Top 5 Highest Risk Paths:\n")
            for i, path in enumerate(sorted(paths, key=lambda p: p.get('risk_score', 0), reverse=True)[:5], 1):
                report.append(f"{i}. {path.get('description', 'Unknown path')}")
                report.append(f"   Risk Score: {path.get('risk_score', 0)}")
                report.append(f"   Vulnerabilities: {', '.join(path.get('vulnerabilities', []))}")
                report.append("")
        
        # Recommendations
        report.append("## 🎯 TOP RECOMMENDATIONS\n")
        recommendations = results.get('recommendations', [])
        for i, rec in enumerate(recommendations[:5], 1):
            report.append(f"{i}. [{rec.get('priority', 'MEDIUM')}] {rec.get('action', 'Unknown action')}")
            report.append(f"   Impact: {rec.get('impact', 'Unknown impact')}")
            report.append(f"   Effort: {rec.get('effort', 'Unknown effort')}")
            report.append("")
        
        # Agent Insights
        report.append("## 💡 AGENT INSIGHTS\n")
        insights = results.get('agent_insights', {})
        report.append(f"- Planning Agent: {insights.get('planning', 'No insights')}")
        report.append(f"- Execution Agent: {insights.get('execution', 'No insights')}")
        if self.enable_reflection:
            report.append(f"- Reflection Agent: {insights.get('reflection', 'No insights')}")
        
        report.append("\n" + "="*70)
        report.append("\n**Analysis complete. Review recommendations and take action.**")
        
        return "\n".join(report)
    
    def generate_user_report(self, results: Dict[str, Any]) -> str:
        """Generate user-specific analysis report"""
        # Similar to generate_report but focused on user
        return self.generate_report(results)
    
    def generate_risk_report(self, results: Dict[str, Any]) -> str:
        """Generate high-risk paths report"""
        return self.generate_report(results)
    
    def generate_vulnerability_report(self, results: Dict[str, Any]) -> str:
        """Generate vulnerability impact report"""
        return self.generate_report(results)
    
    def load_and_format_report(self, report_id: str) -> str:
        """Load and format a previous report"""
        if report_id == 'latest' and self.analysis_history:
            results = self.analysis_history[-1]
            return self.generate_report(results)
        
        # Load from file if needed
        logger.warning(f"Report ID {report_id} not found in history")
        return "Report not found"
    
    def run_continuous(self, interval: int = 3600):
        """
        Run continuous monitoring mode.
        
        Args:
            interval: Analysis interval in seconds
        """
        import time
        
        logger.info(f"Starting continuous monitoring (interval: {interval}s)")
        
        while True:
            try:
                results = self.run_analysis()
                report = self.generate_report(results)
                
                # Save report
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"outputs/reports/continuous_{timestamp}.md"
                with open(filename, 'w') as f:
                    f.write(report)
                
                logger.info(f"Continuous analysis complete, next run in {interval}s")
                time.sleep(interval)
                
            except KeyboardInterrupt:
                logger.info("Continuous monitoring stopped")
                break
            except Exception as e:
                logger.error(f"Continuous analysis failed: {str(e)}")
                time.sleep(60)  # Wait before retry

# Made with Bob
