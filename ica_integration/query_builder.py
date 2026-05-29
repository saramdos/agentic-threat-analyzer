"""
Query Builder - Builds structured queries for ICA Context

Provides utilities to build well-formed queries for Bob to analyze
the Threat Exposure Analyzer context.
"""

import logging
from typing import Dict, List, Any, Optional


logger = logging.getLogger(__name__)


class QueryBuilder:
    """
    Builds structured queries for ICA Context Studio.
    
    Provides templates and utilities for creating effective queries
    that Bob can use to analyze the threat exposure context.
    """
    
    def __init__(self, context_name: str = "Threat Exposure Analyzer"):
        """
        Initialize query builder.
        
        Args:
            context_name: Name of the ICA context
        """
        self.context_name = context_name
        self.context_prefix = f"Using the {context_name} context in ICA:"
        
        logger.debug("Query builder initialized")
    
    def build_list_query(self, entity_type: str) -> str:
        """
        Build query to list entities.
        
        Args:
            entity_type: Type of entity (users, devices, vulnerabilities, etc.)
            
        Returns:
            Formatted query string
        """
        query = f"""{self.context_prefix}

List all {entity_type} with their key attributes.
Provide the information in a structured format."""
        
        return query
    
    def build_path_query(self, source: Optional[str] = None, 
                        target: Optional[str] = None) -> str:
        """
        Build query to find attack paths.
        
        Args:
            source: Source user/device ID (optional)
            target: Target device ID (optional)
            
        Returns:
            Formatted query string
        """
        if source and target:
            query = f"""{self.context_prefix}

Identify all attack paths from {source} to {target}.

For each path, provide:
1. The complete route
2. Vulnerabilities exploited
3. Access types used
4. Risk score calculation"""
        
        elif source:
            query = f"""{self.context_prefix}

Identify all attack paths from {source} to critical systems.

For each path, provide:
1. The complete route
2. Vulnerabilities exploited
3. Risk score
4. Target system"""
        
        else:
            query = f"""{self.context_prefix}

Identify ALL attack paths from low-privilege users (role: "User") 
to critical systems (type: "CriticalServer").

For each path, provide:
1. The complete route (user → device → ... → critical system)
2. Risk score (sum of CVSS scores of vulnerabilities)
3. Vulnerabilities that can be exploited
4. Attack techniques used

Rank paths by risk score from highest to lowest."""
        
        return query
    
    def build_vulnerability_query(self, vuln_id: Optional[str] = None) -> str:
        """
        Build query to analyze vulnerabilities.
        
        Args:
            vuln_id: Specific vulnerability ID (optional)
            
        Returns:
            Formatted query string
        """
        if vuln_id:
            query = f"""{self.context_prefix}

Analyze vulnerability {vuln_id}:

1. Which devices are affected?
2. What attack paths exploit this vulnerability?
3. What is the CVSS score and severity?
4. What is the patching priority?
5. What is the impact if exploited?"""
        
        else:
            query = f"""{self.context_prefix}

Analyze all vulnerabilities:

For each vulnerability:
1. List affected devices
2. Identify attack paths that exploit it
3. Calculate overall impact
4. Recommend patching priority

Rank vulnerabilities by overall risk impact."""
        
        return query
    
    def build_recommendation_query(self, focus: Optional[str] = None) -> str:
        """
        Build query to get recommendations.
        
        Args:
            focus: Specific focus area (optional)
            
        Returns:
            Formatted query string
        """
        if focus:
            query = f"""{self.context_prefix}

Create a prioritized remediation plan focusing on {focus}.

For each recommendation:
1. Priority level (CRITICAL, HIGH, MEDIUM, LOW)
2. Specific action
3. Target (device, user, or relationship)
4. Impact (how many attack paths will be broken)
5. Estimated effort
6. Implementation timeline"""
        
        else:
            query = f"""{self.context_prefix}

Create a comprehensive prioritized remediation plan.

For each recommendation:
1. Priority level (CRITICAL, HIGH, MEDIUM, LOW)
2. Specific action (patch, remove access, implement control)
3. Target (which device, user, or relationship)
4. Impact (how many attack paths will be broken)
5. Estimated effort (based on action type)
6. Implementation timeline

Organize by priority and provide a suggested implementation order."""
        
        return query
    
    def build_risk_assessment_query(self) -> str:
        """
        Build query for overall risk assessment.
        
        Returns:
            Formatted query string
        """
        query = f"""{self.context_prefix}

Perform a comprehensive risk assessment:

1. Overall risk level (High/Medium/Low)
2. Total number of attack paths
3. Highest risk attack path
4. Most critical vulnerabilities
5. Users with highest risk exposure
6. Critical systems at risk
7. Top 3 recommended actions

Provide an executive summary suitable for leadership."""
        
        return query
    
    def build_user_analysis_query(self, user_id: str) -> str:
        """
        Build query to analyze specific user.
        
        Args:
            user_id: User ID to analyze
            
        Returns:
            Formatted query string
        """
        query = f"""{self.context_prefix}

Analyze user {user_id}:

1. User details (name, role, department, assigned device)
2. All attack paths originating from this user
3. Risk score for each path
4. Vulnerabilities this user can exploit
5. Critical systems this user can reach
6. Recommended access controls or restrictions

Provide a complete security profile for this user."""
        
        return query
    
    def build_device_analysis_query(self, device_id: str) -> str:
        """
        Build query to analyze specific device.
        
        Args:
            device_id: Device ID to analyze
            
        Returns:
            Formatted query string
        """
        query = f"""{self.context_prefix}

Analyze device {device_id}:

1. Device details (name, type, vulnerabilities)
2. Users who have access to this device
3. Attack paths that go through this device
4. Vulnerabilities on this device
5. What this device can access
6. Risk level and recommended hardening

Provide a complete security assessment for this device."""
        
        return query
    
    def build_lateral_movement_query(self) -> str:
        """
        Build query to analyze lateral movement.
        
        Returns:
            Formatted query string
        """
        query = f"""{self.context_prefix}

Analyze lateral movement opportunities:

1. All access relationships that enable lateral movement
2. Which users can move laterally
3. What techniques are used (shared_access, credential_exposure, etc.)
4. Which lateral movements lead to critical systems
5. Recommended controls to prevent lateral movement

Provide a comprehensive lateral movement map."""
        
        return query
    
    def build_custom_query(self, question: str, 
                          include_context: bool = True) -> str:
        """
        Build a custom query.
        
        Args:
            question: Custom question
            include_context: Whether to include context prefix
            
        Returns:
            Formatted query string
        """
        if include_context:
            return f"{self.context_prefix}\n\n{question}"
        else:
            return question
    
    def build_batch_queries(self, query_types: List[str]) -> List[str]:
        """
        Build multiple queries at once.
        
        Args:
            query_types: List of query types to build
            
        Returns:
            List of formatted queries
        """
        queries = []
        
        for query_type in query_types:
            if query_type == 'users':
                queries.append(self.build_list_query('users'))
            elif query_type == 'devices':
                queries.append(self.build_list_query('devices'))
            elif query_type == 'vulnerabilities':
                queries.append(self.build_vulnerability_query())
            elif query_type == 'paths':
                queries.append(self.build_path_query())
            elif query_type == 'recommendations':
                queries.append(self.build_recommendation_query())
            elif query_type == 'risk_assessment':
                queries.append(self.build_risk_assessment_query())
            elif query_type == 'lateral_movement':
                queries.append(self.build_lateral_movement_query())
            else:
                logger.warning(f"Unknown query type: {query_type}")
        
        return queries
    
    def get_query_templates(self) -> Dict[str, str]:
        """
        Get all available query templates.
        
        Returns:
            Dictionary of query templates
        """
        return {
            'list_users': self.build_list_query('users'),
            'list_devices': self.build_list_query('devices'),
            'list_vulnerabilities': self.build_list_query('vulnerabilities'),
            'find_all_paths': self.build_path_query(),
            'analyze_vulnerabilities': self.build_vulnerability_query(),
            'get_recommendations': self.build_recommendation_query(),
            'risk_assessment': self.build_risk_assessment_query(),
            'lateral_movement': self.build_lateral_movement_query()
        }

# Made with Bob
