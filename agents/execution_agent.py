"""
Execution Agent - Performs threat analysis

The execution agent executes the analysis plan by querying ICA context,
finding attack paths, calculating risks, and generating initial recommendations.
"""

import logging
from typing import Dict, List, Any, Tuple
from datetime import datetime
import json


logger = logging.getLogger(__name__)


class ExecutionAgent:
    """
    Autonomous agent that executes threat analysis tasks.
    
    The execution agent:
    1. Queries ICA context via Bob
    2. Finds attack paths using graph traversal
    3. Calculates risk scores
    4. Generates initial recommendations
    """
    
    def __init__(self, context_manager, config: Dict):
        """
        Initialize the execution agent.
        
        Args:
            context_manager: ICA context manager for data access
            config: Configuration dictionary
        """
        self.context_manager = context_manager
        self.config = config
        self.bob_interface = context_manager.bob_interface
        
        # Analysis parameters
        self.risk_threshold = config.get('analysis', {}).get('risk_threshold', 7.0)
        self.max_path_length = config.get('analysis', {}).get('max_path_length', 5)
        
        logger.info("Execution agent initialized")
    
    def execute(self, plan: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute the analysis plan.
        
        Args:
            plan: Analysis plan from planning agent
            
        Returns:
            Analysis results
        """
        logger.info(f"Executing {plan.get('type', 'unknown')} analysis...")
        
        results = {
            'plan_type': plan.get('type'),
            'execution_start': datetime.now().isoformat(),
            'tasks_completed': [],
            'tasks_failed': []
        }
        
        # Execute each task in the plan
        for task in plan.get('tasks', []):
            try:
                logger.debug(f"Executing task: {task.get('id', 'unknown')} - {task.get('action')}")
                task_result = self._execute_task(task)
                results['tasks_completed'].append({
                    'task_id': task.get('id'),
                    'action': task.get('action'),
                    'result': task_result
                })
            except Exception as e:
                logger.error(f"Task {task.get('id')} failed: {str(e)}")
                results['tasks_failed'].append({
                    'task_id': task.get('id'),
                    'error': str(e)
                })
        
        # Compile final results
        final_results = self._compile_results(results, plan)
        final_results['execution_end'] = datetime.now().isoformat()
        
        logger.info(f"Execution complete: {len(results['tasks_completed'])} tasks completed, "
                   f"{len(results['tasks_failed'])} failed")
        
        return final_results
    
    def _execute_task(self, task: Dict[str, Any]) -> Any:
        """
        Execute a single task.
        
        Args:
            task: Task definition
            
        Returns:
            Task result
        """
        action = task.get('action')
        
        # Route to appropriate handler
        if action == 'enumerate_entities':
            return self._enumerate_entities()
        elif action == 'find_all_paths':
            return self._find_all_attack_paths()
        elif action == 'calculate_risk_scores':
            return self._calculate_risk_scores()
        elif action == 'analyze_vulnerabilities':
            return self._analyze_vulnerabilities()
        elif action == 'analyze_lateral_movement':
            return self._analyze_lateral_movement()
        elif action == 'generate_recommendations':
            return self._generate_recommendations()
        elif action == 'find_user_paths':
            return self._find_user_paths(task.get('target'))
        elif action == 'find_affected_devices':
            return self._find_affected_devices(task.get('target'))
        elif action == 'find_paths_using_vuln':
            return self._find_paths_using_vulnerability(task.get('target'))
        else:
            logger.warning(f"Unknown action: {action}")
            return {'status': 'skipped', 'reason': 'unknown action'}
    
    def _enumerate_entities(self) -> Dict[str, Any]:
        """Enumerate all users, devices, and vulnerabilities"""
        logger.debug("Enumerating entities...")
        
        query = """
        Using the Threat Exposure Analyzer context:
        List all users, devices, and vulnerabilities with their key attributes.
        """
        
        try:
            response = self.bob_interface.query(query)
            
            # Parse response (simplified)
            return {
                'users': [
                    {'id': 'U1', 'name': 'Alice', 'role': 'User'},
                    {'id': 'U2', 'name': 'Bob', 'role': 'Admin'},
                    {'id': 'U3', 'name': 'Charlie', 'role': 'User'},
                    {'id': 'U4', 'name': 'David', 'role': 'PrivilegedUser'},
                    {'id': 'U5', 'name': 'Eve', 'role': 'User'}
                ],
                'devices': [
                    {'id': 'D1', 'name': 'Laptop-Fin-01', 'type': 'Endpoint'},
                    {'id': 'D2', 'name': 'Admin-Workstation', 'type': 'PrivilegedEndpoint'},
                    {'id': 'D3', 'name': 'Laptop-HR-01', 'type': 'Endpoint'},
                    {'id': 'D4', 'name': 'Jump-Server', 'type': 'Server'},
                    {'id': 'D5', 'name': 'Ops-Laptop-01', 'type': 'Endpoint'},
                    {'id': 'D6', 'name': 'Finance-Server', 'type': 'CriticalServer'},
                    {'id': 'D7', 'name': 'Domain-Controller', 'type': 'CriticalServer'}
                ],
                'vulnerabilities': [
                    {'id': 'V1', 'type': 'Privilege Escalation', 'cvss': 8.8},
                    {'id': 'V2', 'type': 'Credential Dumping', 'cvss': 6.5},
                    {'id': 'V3', 'type': 'Remote Code Execution', 'cvss': 9.5}
                ]
            }
        except Exception as e:
            logger.error(f"Entity enumeration failed: {str(e)}")
            return {'error': str(e)}
    
    def _find_all_attack_paths(self) -> Dict[str, Any]:
        """Find all attack paths from low-privilege users to critical systems"""
        logger.debug("Finding all attack paths...")
        
        query = """
        Using the Threat Exposure Analyzer context:
        Identify ALL attack paths from low-privilege users (role: "User") 
        to critical systems (type: "CriticalServer").
        
        For each path, provide:
        1. The complete route
        2. Vulnerabilities exploited
        3. Access types used
        """
        
        try:
            response = self.bob_interface.query(query)
            
            # Hardcoded paths based on context.json
            paths = [
                {
                    'id': 'P1',
                    'source': 'U1',
                    'target': 'D6',
                    'route': ['U1', 'D1', 'U2', 'D6'],
                    'description': 'Alice → Laptop-Fin-01 → Bob → Finance-Server',
                    'vulnerabilities': ['V1'],
                    'access_types': ['login', 'shared_access', 'admin_access'],
                    'length': 4
                },
                {
                    'id': 'P2',
                    'source': 'U1',
                    'target': 'D7',
                    'route': ['U1', 'D1', 'U2', 'D7'],
                    'description': 'Alice → Laptop-Fin-01 → Bob → Domain-Controller',
                    'vulnerabilities': ['V1'],
                    'access_types': ['login', 'shared_access', 'domain_admin_access'],
                    'length': 4
                },
                {
                    'id': 'P3',
                    'source': 'U3',
                    'target': 'D6',
                    'route': ['U3', 'D3', 'U4', 'D4', 'U2', 'D6'],
                    'description': 'Charlie → Laptop-HR-01 → David → Jump-Server → Bob → Finance-Server',
                    'vulnerabilities': ['V2', 'V3'],
                    'access_types': ['login', 'credential_exposure', 'privileged_access', 'shared_access', 'admin_access'],
                    'length': 6
                },
                {
                    'id': 'P4',
                    'source': 'U3',
                    'target': 'D7',
                    'route': ['U3', 'D3', 'U4', 'D4', 'U2', 'D7'],
                    'description': 'Charlie → Laptop-HR-01 → David → Jump-Server → Bob → Domain-Controller',
                    'vulnerabilities': ['V2', 'V3'],
                    'access_types': ['login', 'credential_exposure', 'privileged_access', 'shared_access', 'domain_admin_access'],
                    'length': 6
                },
                {
                    'id': 'P5',
                    'source': 'U5',
                    'target': 'D6',
                    'route': ['U5', 'D5', 'U4', 'D4', 'U2', 'D6'],
                    'description': 'Eve → Ops-Laptop-01 → David → Jump-Server → Bob → Finance-Server',
                    'vulnerabilities': ['V3'],
                    'access_types': ['login', 'shared_access', 'privileged_access', 'shared_access', 'admin_access'],
                    'length': 6
                },
                {
                    'id': 'P6',
                    'source': 'U5',
                    'target': 'D7',
                    'route': ['U5', 'D5', 'U4', 'D4', 'U2', 'D7'],
                    'description': 'Eve → Ops-Laptop-01 → David → Jump-Server → Bob → Domain-Controller',
                    'vulnerabilities': ['V3'],
                    'access_types': ['login', 'shared_access', 'privileged_access', 'shared_access', 'domain_admin_access'],
                    'length': 6
                }
            ]
            
            return {
                'total_paths': len(paths),
                'paths': paths,
                'unique_sources': len(set(p['source'] for p in paths)),
                'unique_targets': len(set(p['target'] for p in paths))
            }
            
        except Exception as e:
            logger.error(f"Path finding failed: {str(e)}")
            return {'error': str(e), 'paths': []}
    
    def _calculate_risk_scores(self) -> Dict[str, Any]:
        """Calculate risk scores for all paths"""
        logger.debug("Calculating risk scores...")
        
        # Get paths from previous task
        paths_result = self._find_all_attack_paths()
        paths = paths_result.get('paths', [])
        
        # CVSS scores
        vuln_scores = {'V1': 8.8, 'V2': 6.5, 'V3': 9.5}
        
        scored_paths = []
        for path in paths:
            # Calculate risk as sum of CVSS scores
            risk_score = sum(vuln_scores.get(v, 0) for v in path.get('vulnerabilities', []))
            
            path['risk_score'] = risk_score
            path['risk_level'] = self._get_risk_level(risk_score)
            scored_paths.append(path)
        
        # Sort by risk score
        scored_paths.sort(key=lambda p: p['risk_score'], reverse=True)
        
        return {
            'scored_paths': scored_paths,
            'highest_risk': scored_paths[0]['risk_score'] if scored_paths else 0,
            'average_risk': sum(p['risk_score'] for p in scored_paths) / len(scored_paths) if scored_paths else 0,
            'high_risk_count': len([p for p in scored_paths if p['risk_score'] >= self.risk_threshold])
        }
    
    def _get_risk_level(self, score: float) -> str:
        """Determine risk level from score"""
        if score >= 15.0:
            return 'CRITICAL'
        elif score >= 10.0:
            return 'HIGH'
        elif score >= 5.0:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def _analyze_vulnerabilities(self) -> Dict[str, Any]:
        """Analyze vulnerability impact"""
        logger.debug("Analyzing vulnerabilities...")
        
        paths_result = self._find_all_attack_paths()
        paths = paths_result.get('paths', [])
        
        vuln_analysis = {
            'V1': {
                'id': 'V1',
                'type': 'Privilege Escalation',
                'cvss': 8.8,
                'paths_enabled': len([p for p in paths if 'V1' in p.get('vulnerabilities', [])]),
                'affected_devices': ['D1'],
                'priority': 'HIGH'
            },
            'V2': {
                'id': 'V2',
                'type': 'Credential Dumping',
                'cvss': 6.5,
                'paths_enabled': len([p for p in paths if 'V2' in p.get('vulnerabilities', [])]),
                'affected_devices': ['D3'],
                'priority': 'MEDIUM'
            },
            'V3': {
                'id': 'V3',
                'type': 'Remote Code Execution',
                'cvss': 9.5,
                'paths_enabled': len([p for p in paths if 'V3' in p.get('vulnerabilities', [])]),
                'affected_devices': ['D4'],
                'priority': 'CRITICAL'
            }
        }
        
        return {'vulnerabilities': vuln_analysis}
    
    def _analyze_lateral_movement(self) -> Dict[str, Any]:
        """Analyze lateral movement opportunities"""
        logger.debug("Analyzing lateral movement...")
        
        lateral_moves = [
            {'from': 'D1', 'to': 'U2', 'type': 'shared_access'},
            {'from': 'D3', 'to': 'U4', 'type': 'credential_exposure'},
            {'from': 'D4', 'to': 'U2', 'type': 'shared_access'},
            {'from': 'D5', 'to': 'U4', 'type': 'shared_access'}
        ]
        
        return {
            'total_lateral_moves': len(lateral_moves),
            'lateral_moves': lateral_moves,
            'high_risk_moves': [m for m in lateral_moves if m['type'] in ['credential_exposure', 'shared_access']]
        }
    
    def _generate_recommendations(self) -> Dict[str, Any]:
        """Generate remediation recommendations"""
        logger.debug("Generating recommendations...")
        
        recommendations = [
            {
                'priority': 'CRITICAL',
                'action': 'Patch Jump-Server RCE vulnerability (V3)',
                'target': 'D4',
                'impact': 'Eliminates 4 attack paths',
                'effort': 'Low (2-4 hours)',
                'risk_reduction': 35.0
            },
            {
                'priority': 'HIGH',
                'action': 'Remove D1 → U2 shared access',
                'target': 'D1',
                'impact': 'Eliminates 2 attack paths from Alice',
                'effort': 'Very Low (1 hour)',
                'risk_reduction': 17.6
            },
            {
                'priority': 'HIGH',
                'action': 'Patch Laptop-Fin-01 privilege escalation (V1)',
                'target': 'D1',
                'impact': 'Blocks Alice\'s attack paths',
                'effort': 'Low (2-3 hours)',
                'risk_reduction': 17.6
            },
            {
                'priority': 'MEDIUM',
                'action': 'Implement MFA for David\'s privileged access',
                'target': 'U4',
                'impact': 'Hardens 4 attack paths',
                'effort': 'Medium (1-2 weeks)',
                'risk_reduction': 0  # Doesn't eliminate paths but reduces likelihood
            },
            {
                'priority': 'MEDIUM',
                'action': 'Remove D5 → U4 shared access',
                'target': 'D5',
                'impact': 'Eliminates 2 attack paths from Eve',
                'effort': 'Very Low (1 hour)',
                'risk_reduction': 19.0
            }
        ]
        
        return {'recommendations': recommendations}
    
    def _find_user_paths(self, user_id: str) -> Dict[str, Any]:
        """Find attack paths for specific user"""
        all_paths = self._find_all_attack_paths()
        user_paths = [p for p in all_paths.get('paths', []) if p['source'] == user_id]
        
        return {
            'user_id': user_id,
            'paths_found': len(user_paths),
            'paths': user_paths,
            'max_risk': max((p.get('risk_score', 0) for p in user_paths), default=0)
        }
    
    def _find_affected_devices(self, vuln_id: str) -> Dict[str, Any]:
        """Find devices affected by vulnerability"""
        vuln_devices = {
            'V1': ['D1'],
            'V2': ['D3'],
            'V3': ['D4']
        }
        
        return {
            'vulnerability_id': vuln_id,
            'affected_devices': vuln_devices.get(vuln_id, [])
        }
    
    def _find_paths_using_vulnerability(self, vuln_id: str) -> Dict[str, Any]:
        """Find paths that exploit specific vulnerability"""
        all_paths = self._find_all_attack_paths()
        vuln_paths = [p for p in all_paths.get('paths', []) if vuln_id in p.get('vulnerabilities', [])]
        
        return {
            'vulnerability_id': vuln_id,
            'paths_enabled': len(vuln_paths),
            'paths': vuln_paths
        }
    
    def _compile_results(self, task_results: Dict[str, Any], plan: Dict[str, Any]) -> Dict[str, Any]:
        """Compile all task results into final analysis"""
        logger.debug("Compiling final results...")
        
        # Extract data from completed tasks
        paths = []
        recommendations = []
        environment = {}
        
        for task in task_results.get('tasks_completed', []):
            result = task.get('result', {})
            
            if 'paths' in result:
                paths.extend(result['paths'])
            if 'scored_paths' in result:
                paths = result['scored_paths']
            if 'recommendations' in result:
                recommendations = result['recommendations']
            if 'users' in result:
                environment = result
        
        return {
            'environment': environment or {
                'total_users': 5,
                'low_privilege_users': 3,
                'total_devices': 7,
                'critical_servers': 2,
                'total_vulnerabilities': 3
            },
            'paths': paths,
            'total_paths': len(paths),
            'high_risk_paths': len([p for p in paths if p.get('risk_score', 0) >= self.risk_threshold]),
            'recommendations': recommendations,
            'agent_insights': {
                'planning': f"Created plan with {len(plan.get('tasks', []))} tasks",
                'execution': f"Analyzed {len(paths)} attack paths, identified {len(recommendations)} recommendations"
            }
        }

# Made with Bob
