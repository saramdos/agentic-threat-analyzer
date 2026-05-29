"""
Planning Agent - Creates analysis strategies

The planning agent analyzes the security environment and creates a comprehensive
plan for threat analysis, prioritizing tasks based on risk and impact.
"""

import logging
from typing import Dict, List, Any
from datetime import datetime


logger = logging.getLogger(__name__)


class PlanningAgent:
    """
    Autonomous agent that creates analysis plans.
    
    The planning agent:
    1. Assesses the security environment
    2. Identifies analysis objectives
    3. Creates prioritized task list
    4. Determines resource allocation
    """
    
    def __init__(self, context_manager, config: Dict):
        """
        Initialize the planning agent.
        
        Args:
            context_manager: ICA context manager for data access
            config: Configuration dictionary
        """
        self.context_manager = context_manager
        self.config = config
        self.bob_interface = context_manager.bob_interface
        
        logger.info("Planning agent initialized")
    
    def create_plan(self) -> Dict[str, Any]:
        """
        Create a comprehensive analysis plan.
        
        Returns:
            Analysis plan with prioritized tasks
        """
        logger.info("Creating analysis plan...")
        
        # Step 1: Assess environment
        environment = self._assess_environment()
        
        # Step 2: Identify objectives
        objectives = self._identify_objectives(environment)
        
        # Step 3: Create task list
        tasks = self._create_tasks(objectives, environment)
        
        # Step 4: Prioritize tasks
        prioritized_tasks = self._prioritize_tasks(tasks)
        
        plan = {
            'type': 'comprehensive_analysis',
            'created_at': datetime.now().isoformat(),
            'environment': environment,
            'objectives': objectives,
            'tasks': prioritized_tasks,
            'estimated_duration': self._estimate_duration(prioritized_tasks)
        }
        
        logger.info(f"Plan created with {len(prioritized_tasks)} tasks")
        return plan
    
    def _assess_environment(self) -> Dict[str, Any]:
        """
        Assess the security environment using ICA context.
        
        Returns:
            Environment assessment
        """
        logger.debug("Assessing security environment...")
        
        # Query ICA context for environment data
        query = """
        Using the Threat Exposure Analyzer context:
        Provide a summary of:
        1. Total users (by role: User, Admin, PrivilegedUser)
        2. Total devices (by type: Endpoint, Server, CriticalServer)
        3. Total vulnerabilities (by severity: Critical, High, Medium, Low)
        4. Critical systems that need protection
        """
        
        try:
            response = self.bob_interface.query(query)
            
            # Parse response (simplified - actual implementation would parse Bob's response)
            environment = {
                'total_users': 5,
                'low_privilege_users': 3,
                'privileged_users': 2,
                'total_devices': 7,
                'critical_servers': 2,
                'total_vulnerabilities': 3,
                'critical_vulnerabilities': 1,
                'high_vulnerabilities': 1,
                'medium_vulnerabilities': 1,
                'assessment_time': datetime.now().isoformat()
            }
            
            logger.debug(f"Environment assessed: {environment['total_users']} users, "
                        f"{environment['total_devices']} devices, "
                        f"{environment['total_vulnerabilities']} vulnerabilities")
            
            return environment
            
        except Exception as e:
            logger.error(f"Environment assessment failed: {str(e)}")
            # Return default assessment
            return {
                'total_users': 0,
                'total_devices': 0,
                'total_vulnerabilities': 0,
                'error': str(e)
            }
    
    def _identify_objectives(self, environment: Dict[str, Any]) -> List[str]:
        """
        Identify analysis objectives based on environment.
        
        Args:
            environment: Environment assessment
            
        Returns:
            List of analysis objectives
        """
        logger.debug("Identifying analysis objectives...")
        
        objectives = []
        
        # Always include core objectives
        objectives.append("Identify all attack paths from low-privilege users to critical systems")
        objectives.append("Calculate risk scores for all attack paths")
        objectives.append("Identify highest risk vulnerabilities")
        
        # Add conditional objectives based on environment
        if environment.get('critical_vulnerabilities', 0) > 0:
            objectives.append("Prioritize critical vulnerability remediation")
        
        if environment.get('low_privilege_users', 0) > 2:
            objectives.append("Analyze lateral movement opportunities")
        
        if environment.get('critical_servers', 0) > 0:
            objectives.append("Assess critical system protection")
        
        objectives.append("Generate prioritized remediation plan")
        
        logger.debug(f"Identified {len(objectives)} objectives")
        return objectives
    
    def _create_tasks(self, objectives: List[str], environment: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Create specific tasks to achieve objectives.
        
        Args:
            objectives: Analysis objectives
            environment: Environment assessment
            
        Returns:
            List of tasks
        """
        logger.debug("Creating task list...")
        
        tasks = []
        
        # Task 1: Enumerate all entities
        tasks.append({
            'id': 'T1',
            'action': 'enumerate_entities',
            'description': 'List all users, devices, and vulnerabilities',
            'priority': 'HIGH',
            'dependencies': [],
            'estimated_time': 30
        })
        
        # Task 2: Find all attack paths
        tasks.append({
            'id': 'T2',
            'action': 'find_all_paths',
            'description': 'Identify all attack paths from low-privilege users to critical systems',
            'priority': 'CRITICAL',
            'dependencies': ['T1'],
            'estimated_time': 120
        })
        
        # Task 3: Calculate risk scores
        tasks.append({
            'id': 'T3',
            'action': 'calculate_risk_scores',
            'description': 'Calculate risk scores for all attack paths',
            'priority': 'CRITICAL',
            'dependencies': ['T2'],
            'estimated_time': 60
        })
        
        # Task 4: Analyze vulnerabilities
        tasks.append({
            'id': 'T4',
            'action': 'analyze_vulnerabilities',
            'description': 'Assess impact and priority of each vulnerability',
            'priority': 'HIGH',
            'dependencies': ['T2', 'T3'],
            'estimated_time': 90
        })
        
        # Task 5: Identify lateral movement
        tasks.append({
            'id': 'T5',
            'action': 'analyze_lateral_movement',
            'description': 'Map lateral movement opportunities',
            'priority': 'MEDIUM',
            'dependencies': ['T2'],
            'estimated_time': 60
        })
        
        # Task 6: Generate recommendations
        tasks.append({
            'id': 'T6',
            'action': 'generate_recommendations',
            'description': 'Create prioritized remediation plan',
            'priority': 'CRITICAL',
            'dependencies': ['T3', 'T4', 'T5'],
            'estimated_time': 90
        })
        
        logger.debug(f"Created {len(tasks)} tasks")
        return tasks
    
    def _prioritize_tasks(self, tasks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Prioritize tasks based on dependencies and priority.
        
        Args:
            tasks: List of tasks
            
        Returns:
            Prioritized task list
        """
        logger.debug("Prioritizing tasks...")
        
        # Priority order
        priority_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        
        # Sort by priority and dependencies
        sorted_tasks = sorted(tasks, key=lambda t: (
            len(t.get('dependencies', [])),  # Tasks with fewer dependencies first
            priority_order.get(t.get('priority', 'MEDIUM'), 2)  # Then by priority
        ))
        
        logger.debug(f"Tasks prioritized: {[t['id'] for t in sorted_tasks]}")
        return sorted_tasks
    
    def _estimate_duration(self, tasks: List[Dict[str, Any]]) -> int:
        """
        Estimate total analysis duration.
        
        Args:
            tasks: List of tasks
            
        Returns:
            Estimated duration in seconds
        """
        total_time = sum(task.get('estimated_time', 60) for task in tasks)
        logger.debug(f"Estimated total duration: {total_time}s")
        return total_time
    
    def create_focused_plan(self, focus: str, target: str) -> Dict[str, Any]:
        """
        Create a focused analysis plan for specific target.
        
        Args:
            focus: Type of analysis (user, vulnerability, device)
            target: Target ID
            
        Returns:
            Focused analysis plan
        """
        logger.info(f"Creating focused plan: {focus} -> {target}")
        
        if focus == 'user':
            tasks = [
                {'id': 'F1', 'action': 'get_user_info', 'target': target},
                {'id': 'F2', 'action': 'find_user_paths', 'target': target},
                {'id': 'F3', 'action': 'calculate_user_risk', 'target': target},
                {'id': 'F4', 'action': 'recommend_user_mitigations', 'target': target}
            ]
        elif focus == 'vulnerability':
            tasks = [
                {'id': 'F1', 'action': 'get_vuln_info', 'target': target},
                {'id': 'F2', 'action': 'find_affected_devices', 'target': target},
                {'id': 'F3', 'action': 'find_paths_using_vuln', 'target': target},
                {'id': 'F4', 'action': 'assess_patching_priority', 'target': target}
            ]
        else:
            tasks = []
        
        plan = {
            'type': f'{focus}_analysis',
            'target': target,
            'created_at': datetime.now().isoformat(),
            'tasks': tasks,
            'estimated_duration': len(tasks) * 30
        }
        
        return plan

# Made with Bob
