"""
Bob Interface - Interface to Bob AI Assistant

Provides methods to interact with Bob AI assistant for querying
ICA Context Studio and performing threat analysis.
"""

import logging
from typing import Dict, Any, Optional


logger = logging.getLogger(__name__)


class BobInterface:
    """
    Interface to Bob AI assistant.
    
    Handles communication with Bob for querying ICA Context Studio
    and performing natural language analysis.
    """
    
    def __init__(self, ica_config: Dict[str, Any]):
        """
        Initialize Bob interface.
        
        Args:
            ica_config: ICA configuration dictionary
        """
        self.ica_config = ica_config
        self.context_name = ica_config.get('context_name', 'Threat Exposure Analyzer')
        self.bob_endpoint = ica_config.get('bob_endpoint', None)
        
        # Connection settings
        self.timeout = ica_config.get('timeout', 30)
        self.max_retries = ica_config.get('max_retries', 3)
        
        # Fallback mode (when Bob is not available)
        self.fallback_mode = False
        
        logger.info("Bob interface initialized")
    
    def test_connection(self) -> bool:
        """
        Test connection to Bob.
        
        Returns:
            True if connection successful, False otherwise
        """
        logger.info("Testing Bob connection...")
        
        try:
            # In a real implementation, this would test the actual Bob API
            # For now, we'll simulate based on configuration
            
            if self.bob_endpoint:
                logger.info("Bob endpoint configured, assuming connection available")
                return True
            else:
                logger.warning("No Bob endpoint configured, using fallback mode")
                self.fallback_mode = True
                return False
                
        except Exception as e:
            logger.error(f"Bob connection test failed: {str(e)}")
            self.fallback_mode = True
            return False
    
    def query(self, query: str, context_name: Optional[str] = None) -> str:
        """
        Query Bob with a natural language question.
        
        Args:
            query: Natural language query
            context_name: Optional context name (uses default if not provided)
            
        Returns:
            Bob's response as string
        """
        context = context_name or self.context_name
        
        logger.debug(f"Querying Bob: {query[:100]}...")
        
        try:
            if self.fallback_mode:
                return self._fallback_query(query)
            
            # In a real implementation, this would call Bob's API
            # For now, we'll return a simulated response
            full_query = f"Using the {context} context in ICA:\n\n{query}"
            
            # Simulate Bob's response
            response = self._simulate_bob_response(query)
            
            logger.debug(f"Bob response received: {len(response)} characters")
            return response
            
        except Exception as e:
            logger.error(f"Bob query failed: {str(e)}")
            return f"Error querying Bob: {str(e)}"
    
    def _simulate_bob_response(self, query: str) -> str:
        """
        Simulate Bob's response (for development/testing).
        
        Args:
            query: User query
            
        Returns:
            Simulated response
        """
        # This is a placeholder that returns generic responses
        # In production, this would be replaced with actual Bob API calls
        
        query_lower = query.lower()
        
        if 'list' in query_lower and 'users' in query_lower:
            return """
            Users in the environment:
            1. Alice (U1) - User, Finance Department
            2. Bob (U2) - Admin, IT Department
            3. Charlie (U3) - User, HR Department
            4. David (U4) - PrivilegedUser, IT Department
            5. Eve (U5) - User, Operations Department
            """
        
        elif 'attack path' in query_lower:
            return """
            Attack paths identified:
            1. Alice → Laptop-Fin-01 → Bob → Domain-Controller (Risk: 8.8)
            2. Charlie → Laptop-HR-01 → David → Jump-Server → Bob → Domain-Controller (Risk: 16.0)
            3. Eve → Ops-Laptop-01 → David → Jump-Server → Bob → Domain-Controller (Risk: 9.5)
            """
        
        elif 'vulnerabilit' in query_lower:
            return """
            Vulnerabilities:
            1. V1: Privilege Escalation (CVSS 8.8) on Laptop-Fin-01
            2. V2: Credential Dumping (CVSS 6.5) on Laptop-HR-01
            3. V3: Remote Code Execution (CVSS 9.5) on Jump-Server
            """
        
        elif 'recommend' in query_lower:
            return """
            Recommendations:
            1. [CRITICAL] Patch Jump-Server RCE vulnerability (V3)
            2. [HIGH] Remove D1 → U2 shared access
            3. [MEDIUM] Implement MFA for privileged users
            """
        
        else:
            return f"Analysis complete for query: {query[:50]}..."
    
    def _fallback_query(self, query: str) -> str:
        """
        Fallback query handler when Bob is not available.
        
        Args:
            query: User query
            
        Returns:
            Fallback response
        """
        logger.warning("Using fallback mode for query")
        return self._simulate_bob_response(query)
    
    def query_with_context(self, query: str, additional_context: Dict[str, Any]) -> str:
        """
        Query Bob with additional context information.
        
        Args:
            query: Natural language query
            additional_context: Additional context to include
            
        Returns:
            Bob's response
        """
        # Format additional context
        context_str = "\n".join([f"{k}: {v}" for k, v in additional_context.items()])
        
        enhanced_query = f"{query}\n\nAdditional Context:\n{context_str}"
        
        return self.query(enhanced_query)
    
    def batch_query(self, queries: list) -> list:
        """
        Execute multiple queries in batch.
        
        Args:
            queries: List of query strings
            
        Returns:
            List of responses
        """
        logger.info(f"Executing batch query: {len(queries)} queries")
        
        responses = []
        for i, query in enumerate(queries, 1):
            logger.debug(f"Batch query {i}/{len(queries)}")
            response = self.query(query)
            responses.append(response)
        
        return responses
    
    def get_context_info(self) -> Dict[str, Any]:
        """
        Get information about the current ICA context.
        
        Returns:
            Context information dictionary
        """
        query = f"Describe the {self.context_name} context structure and available data"
        response = self.query(query)
        
        return {
            'context_name': self.context_name,
            'description': response,
            'endpoint': self.bob_endpoint,
            'fallback_mode': self.fallback_mode
        }
    
    def validate_query(self, query: str) -> bool:
        """
        Validate if a query is well-formed.
        
        Args:
            query: Query string to validate
            
        Returns:
            True if valid, False otherwise
        """
        if not query or len(query.strip()) == 0:
            logger.warning("Empty query")
            return False
        
        if len(query) > 10000:
            logger.warning("Query too long")
            return False
        
        return True

# Made with Bob
