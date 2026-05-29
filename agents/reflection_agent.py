"""
Reflection Agent - Validates and improves analysis results

The reflection agent reviews analysis results, validates findings,
identifies gaps, and improves recommendations through self-reflection.
"""

import logging
from typing import Dict, List, Any
from datetime import datetime


logger = logging.getLogger(__name__)


class ReflectionAgent:
    """
    Autonomous agent that reflects on and improves analysis results.
    
    The reflection agent:
    1. Validates analysis findings
    2. Checks for logical consistency
    3. Identifies gaps or missing information
    4. Improves recommendations
    5. Assigns confidence scores
    """
    
    def __init__(self, context_manager, config: Dict):
        """
        Initialize the reflection agent.
        
        Args:
            context_manager: ICA context manager for data access
            config: Configuration dictionary
        """
        self.context_manager = context_manager
        self.config = config
        self.bob_interface = context_manager.bob_interface
        
        # Reflection parameters
        self.max_iterations = config.get('agents', {}).get('reflection', {}).get('iterations', 2)
        
        logger.info("Reflection agent initialized")
    
    def reflect(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Reflect on and improve analysis results.
        
        Args:
            results: Initial analysis results from execution agent
            
        Returns:
            Refined results with improvements and confidence score
        """
        logger.info("Starting reflection process...")
        
        refined_results = results.copy()
        
        # Phase 1: Validate findings
        validation = self._validate_findings(results)
        refined_results['validation'] = validation
        
        # Phase 2: Check consistency
        consistency = self._check_consistency(results)
        refined_results['consistency_check'] = consistency
        
        # Phase 3: Identify gaps
        gaps = self._identify_gaps(results)
        refined_results['identified_gaps'] = gaps
        
        # Phase 4: Improve recommendations
        improved_recs = self._improve_recommendations(results)
        refined_results['recommendations'] = improved_recs
        
        # Phase 5: Calculate confidence
        confidence = self._calculate_confidence(validation, consistency, gaps)
        refined_results['confidence'] = confidence
        
        # Add reflection insights
        refined_results['agent_insights']['reflection'] = self._generate_insights(
            validation, consistency, gaps, confidence
        )
        
        logger.info(f"Reflection complete: confidence {confidence}%")
        return refined_results
    
    def _validate_findings(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validate analysis findings for correctness.
        
        Args:
            results: Analysis results
            
        Returns:
            Validation results
        """
        logger.debug("Validating findings...")
        
        validation = {
            'paths_valid': True,
            'risk_scores_valid': True,
            'recommendations_valid': True,
            'issues': []
        }
        
        # Validate paths
        paths = results.get('paths', [])
        for path in paths:
            # Check if path has required fields
            if not all(k in path for k in ['source', 'target', 'route', 'vulnerabilities']):
                validation['paths_valid'] = False
                validation['issues'].append(f"Path {path.get('id', 'unknown')} missing required fields")
            
            # Check if risk score is calculated
            if 'risk_score' not in path:
                validation['risk_scores_valid'] = False
                validation['issues'].append(f"Path {path.get('id', 'unknown')} missing risk score")
        
        # Validate recommendations
        recommendations = results.get('recommendations', [])
        if len(recommendations) == 0:
            validation['recommendations_valid'] = False
            validation['issues'].append("No recommendations generated")
        
        for rec in recommendations:
            if not all(k in rec for k in ['priority', 'action', 'impact']):
                validation['recommendations_valid'] = False
                validation['issues'].append(f"Recommendation missing required fields")
        
        logger.debug(f"Validation complete: {len(validation['issues'])} issues found")
        return validation
    
    def _check_consistency(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Check logical consistency of results.
        
        Args:
            results: Analysis results
            
        Returns:
            Consistency check results
        """
        logger.debug("Checking consistency...")
        
        consistency = {
            'is_consistent': True,
            'inconsistencies': []
        }
        
        paths = results.get('paths', [])
        recommendations = results.get('recommendations', [])
        
        # Check: Total paths matches count
        total_paths = results.get('total_paths', 0)
        if total_paths != len(paths):
            consistency['is_consistent'] = False
            consistency['inconsistencies'].append(
                f"Total paths mismatch: reported {total_paths}, found {len(paths)}"
            )
        
        # Check: High-risk paths count
        high_risk_count = results.get('high_risk_paths', 0)
        actual_high_risk = len([p for p in paths if p.get('risk_score', 0) >= 7.0])
        if high_risk_count != actual_high_risk:
            consistency['is_consistent'] = False
            consistency['inconsistencies'].append(
                f"High-risk count mismatch: reported {high_risk_count}, found {actual_high_risk}"
            )
        
        # Check: Recommendations address highest risks
        if paths and recommendations:
            highest_risk_path = max(paths, key=lambda p: p.get('risk_score', 0))
            highest_risk_vulns = highest_risk_path.get('vulnerabilities', [])
            
            # Check if top recommendation addresses highest risk
            top_rec = recommendations[0] if recommendations else None
            if top_rec and not any(v in top_rec.get('action', '') for v in highest_risk_vulns):
                consistency['inconsistencies'].append(
                    "Top recommendation may not address highest risk path"
                )
        
        logger.debug(f"Consistency check: {len(consistency['inconsistencies'])} inconsistencies found")
        return consistency
    
    def _identify_gaps(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Identify gaps or missing information in analysis.
        
        Args:
            results: Analysis results
            
        Returns:
            Identified gaps
        """
        logger.debug("Identifying gaps...")
        
        gaps = {
            'missing_analysis': [],
            'incomplete_data': [],
            'suggestions': []
        }
        
        # Check for missing analyses
        if 'environment' not in results or not results['environment']:
            gaps['missing_analysis'].append("Environment assessment missing")
        
        if 'paths' not in results or len(results.get('paths', [])) == 0:
            gaps['missing_analysis'].append("No attack paths identified")
        
        if 'recommendations' not in results or len(results.get('recommendations', [])) == 0:
            gaps['missing_analysis'].append("No recommendations provided")
        
        # Check for incomplete data
        paths = results.get('paths', [])
        for path in paths:
            if not path.get('vulnerabilities'):
                gaps['incomplete_data'].append(f"Path {path.get('id')} has no vulnerabilities listed")
            
            if 'risk_score' not in path or path['risk_score'] == 0:
                gaps['incomplete_data'].append(f"Path {path.get('id')} has no risk score")
        
        # Generate suggestions
        if len(paths) > 0:
            # Check if all low-privilege users are analyzed
            unique_sources = set(p.get('source') for p in paths)
            if len(unique_sources) < 3:  # We know there are 3 low-privilege users
                gaps['suggestions'].append("Consider analyzing all low-privilege users")
        
        # Check if lateral movement was analyzed
        if 'lateral_movement' not in str(results):
            gaps['suggestions'].append("Consider analyzing lateral movement opportunities")
        
        logger.debug(f"Gap analysis: {len(gaps['missing_analysis'])} missing, "
                    f"{len(gaps['incomplete_data'])} incomplete, "
                    f"{len(gaps['suggestions'])} suggestions")
        return gaps
    
    def _improve_recommendations(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Improve and enhance recommendations.
        
        Args:
            results: Analysis results
            
        Returns:
            Improved recommendations
        """
        logger.debug("Improving recommendations...")
        
        recommendations = results.get('recommendations', []).copy()
        
        # Sort by priority and impact
        priority_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        recommendations.sort(key=lambda r: (
            priority_order.get(r.get('priority', 'MEDIUM'), 2),
            -r.get('risk_reduction', 0)
        ))
        
        # Enhance each recommendation
        for rec in recommendations:
            # Add implementation timeline if missing
            if 'timeline' not in rec:
                if rec.get('priority') == 'CRITICAL':
                    rec['timeline'] = 'Within 24 hours'
                elif rec.get('priority') == 'HIGH':
                    rec['timeline'] = 'Within 1 week'
                elif rec.get('priority') == 'MEDIUM':
                    rec['timeline'] = 'Within 1 month'
                else:
                    rec['timeline'] = 'Within 3 months'
            
            # Add success criteria if missing
            if 'success_criteria' not in rec:
                rec['success_criteria'] = f"Verify {rec.get('impact', 'impact achieved')}"
            
            # Add owner if missing
            if 'owner' not in rec:
                if 'patch' in rec.get('action', '').lower():
                    rec['owner'] = 'IT Security Team'
                elif 'access' in rec.get('action', '').lower():
                    rec['owner'] = 'Identity & Access Management'
                else:
                    rec['owner'] = 'Security Operations'
        
        # Add additional recommendations based on analysis
        paths = results.get('paths', [])
        if len(paths) > 0:
            # Check if monitoring recommendation exists
            has_monitoring = any('monitor' in r.get('action', '').lower() for r in recommendations)
            if not has_monitoring:
                recommendations.append({
                    'priority': 'MEDIUM',
                    'action': 'Implement continuous monitoring for attack path indicators',
                    'target': 'All systems',
                    'impact': 'Enables early detection of attack attempts',
                    'effort': 'Medium (2-3 weeks)',
                    'risk_reduction': 0,
                    'timeline': 'Within 1 month',
                    'owner': 'Security Operations',
                    'success_criteria': 'Monitoring alerts configured and tested'
                })
        
        logger.debug(f"Recommendations improved: {len(recommendations)} total")
        return recommendations
    
    def _calculate_confidence(self, validation: Dict, consistency: Dict, gaps: Dict) -> int:
        """
        Calculate confidence score for analysis.
        
        Args:
            validation: Validation results
            consistency: Consistency check results
            gaps: Identified gaps
            
        Returns:
            Confidence score (0-100)
        """
        logger.debug("Calculating confidence score...")
        
        confidence = 100
        
        # Deduct for validation issues
        if not validation.get('paths_valid'):
            confidence -= 15
        if not validation.get('risk_scores_valid'):
            confidence -= 10
        if not validation.get('recommendations_valid'):
            confidence -= 10
        
        # Deduct for inconsistencies
        inconsistency_count = len(consistency.get('inconsistencies', []))
        confidence -= min(inconsistency_count * 5, 20)
        
        # Deduct for gaps
        missing_count = len(gaps.get('missing_analysis', []))
        incomplete_count = len(gaps.get('incomplete_data', []))
        confidence -= min(missing_count * 10, 20)
        confidence -= min(incomplete_count * 2, 10)
        
        # Ensure confidence is in valid range
        confidence = max(0, min(100, confidence))
        
        logger.debug(f"Confidence calculated: {confidence}%")
        return confidence
    
    def _generate_insights(self, validation: Dict, consistency: Dict, 
                          gaps: Dict, confidence: int) -> str:
        """
        Generate reflection insights summary.
        
        Args:
            validation: Validation results
            consistency: Consistency check results
            gaps: Identified gaps
            confidence: Confidence score
            
        Returns:
            Insights summary
        """
        insights = []
        
        # Validation insights
        if validation.get('issues'):
            insights.append(f"Found {len(validation['issues'])} validation issues")
        else:
            insights.append("All findings validated successfully")
        
        # Consistency insights
        if consistency.get('inconsistencies'):
            insights.append(f"Identified {len(consistency['inconsistencies'])} inconsistencies")
        else:
            insights.append("Analysis is logically consistent")
        
        # Gap insights
        if gaps.get('suggestions'):
            insights.append(f"Suggested {len(gaps['suggestions'])} additional analyses")
        
        # Confidence insight
        if confidence >= 90:
            insights.append("High confidence in analysis results")
        elif confidence >= 75:
            insights.append("Moderate confidence in analysis results")
        else:
            insights.append("Low confidence - recommend additional validation")
        
        return "; ".join(insights)

# Made with Bob
