#!/usr/bin/env python3
"""
Agentic Threat Exposure Analyzer - Main Entry Point

This is the main entry point for the agentic threat exposure analyzer.
It orchestrates the planning, execution, and reflection agents to autonomously
analyze security environments and provide actionable recommendations.
"""

import argparse
import logging
import sys
from pathlib import Path
from datetime import datetime

from agents.coordinator import AgentCoordinator
from ica_integration.context_manager import ContextManager
from config_loader import load_config


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('outputs/logs/agent.log'),
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger(__name__)


def print_banner():
    """Print application banner"""
    banner = """
    ╔═══════════════════════════════════════════════════════════════╗
    ║                                                               ║
    ║        🤖 AGENTIC THREAT EXPOSURE ANALYZER 🤖                ║
    ║                                                               ║
    ║     Autonomous Security Analysis with Bob + ICA Context       ║
    ║                                                               ║
    ╚═══════════════════════════════════════════════════════════════╝
    """
    print(banner)


def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description='Agentic Threat Exposure Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run full analysis
  python main.py --mode full
  
  # Analyze specific user
  python main.py --mode user --target Alice
  
  # Find high-risk paths only
  python main.py --mode high-risk --threshold 8.0
  
  # Generate report from previous analysis
  python main.py --mode report --report-id latest
        """
    )
    
    parser.add_argument(
        '--mode',
        choices=['full', 'user', 'high-risk', 'vulnerability', 'report', 'continuous'],
        default='full',
        help='Analysis mode (default: full)'
    )
    
    parser.add_argument(
        '--target',
        help='Target user, device, or vulnerability ID for focused analysis'
    )
    
    parser.add_argument(
        '--threshold',
        type=float,
        default=7.0,
        help='Risk score threshold for high-risk mode (default: 7.0)'
    )
    
    parser.add_argument(
        '--config',
        default='config.yaml',
        help='Path to configuration file (default: config.yaml)'
    )
    
    parser.add_argument(
        '--output',
        default='outputs/reports',
        help='Output directory for reports (default: outputs/reports)'
    )
    
    parser.add_argument(
        '--format',
        choices=['markdown', 'json', 'html', 'pdf'],
        default='markdown',
        help='Report format (default: markdown)'
    )
    
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Enable verbose logging'
    )
    
    parser.add_argument(
        '--no-reflection',
        action='store_true',
        help='Disable reflection agent (faster but less accurate)'
    )
    
    parser.add_argument(
        '--report-id',
        help='Report ID for report mode (use "latest" for most recent)'
    )
    
    return parser.parse_args()


def run_full_analysis(coordinator, config):
    """Run comprehensive security analysis"""
    logger.info("Starting full security analysis...")
    
    print("\n🔍 Phase 1: Planning")
    print("   Planning agent is analyzing the environment...")
    plan = coordinator.create_analysis_plan()
    print(f"   ✓ Analysis plan created with {len(plan['tasks'])} tasks")
    
    print("\n⚙️  Phase 2: Execution")
    print("   Execution agent is analyzing attack paths...")
    results = coordinator.execute_analysis(plan)
    print(f"   ✓ Found {results['total_paths']} attack paths")
    print(f"   ✓ Identified {results['high_risk_paths']} high-risk paths")
    
    print("\n🤔 Phase 3: Reflection")
    print("   Reflection agent is validating findings...")
    refined_results = coordinator.reflect_and_refine(results)
    print(f"   ✓ Confidence score: {refined_results['confidence']}%")
    
    print("\n📊 Phase 4: Reporting")
    report = coordinator.generate_report(refined_results)
    
    return report


def run_user_analysis(coordinator, user_id):
    """Analyze attack paths for specific user"""
    logger.info(f"Analyzing attack paths for user: {user_id}")
    
    print(f"\n🔍 Analyzing user: {user_id}")
    results = coordinator.analyze_user(user_id)
    
    if results['paths_found'] == 0:
        print(f"   ✓ No attack paths found for {user_id}")
    else:
        print(f"   ✓ Found {results['paths_found']} attack paths")
        print(f"   ✓ Highest risk score: {results['max_risk']}")
    
    report = coordinator.generate_user_report(results)
    return report


def run_high_risk_analysis(coordinator, threshold):
    """Find and analyze high-risk attack paths"""
    logger.info(f"Finding high-risk paths (threshold: {threshold})")
    
    print(f"\n🚨 Finding high-risk paths (threshold: {threshold})")
    results = coordinator.find_high_risk_paths(threshold)
    
    print(f"   ✓ Found {len(results['paths'])} high-risk paths")
    if results['paths']:
        print(f"   ✓ Highest risk: {results['highest_risk']}")
        print(f"   ✓ Most critical vulnerability: {results['critical_vuln']}")
    
    report = coordinator.generate_risk_report(results)
    return report


def run_vulnerability_analysis(coordinator, vuln_id):
    """Analyze impact of specific vulnerability"""
    logger.info(f"Analyzing vulnerability: {vuln_id}")
    
    print(f"\n🔴 Analyzing vulnerability: {vuln_id}")
    results = coordinator.analyze_vulnerability(vuln_id)
    
    print(f"   ✓ Affects {results['affected_devices']} devices")
    print(f"   ✓ Enables {results['paths_enabled']} attack paths")
    print(f"   ✓ Patching priority: {results['priority']}")
    
    report = coordinator.generate_vulnerability_report(results)
    return report


def run_continuous_mode(coordinator, config):
    """Run continuous monitoring and analysis"""
    logger.info("Starting continuous monitoring mode...")
    
    print("\n🔄 Continuous Monitoring Mode")
    print("   Press Ctrl+C to stop")
    
    try:
        coordinator.run_continuous(
            interval=config.get('continuous_interval', 3600)
        )
    except KeyboardInterrupt:
        print("\n\n   Stopping continuous monitoring...")
        logger.info("Continuous monitoring stopped by user")


def save_report(report, output_dir, format_type):
    """Save report to file"""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"threat_analysis_{timestamp}.{format_type}"
    filepath = output_path / filename
    
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(report)
    
    return filepath


def main():
    """Main application entry point"""
    args = parse_arguments()
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Print banner
    print_banner()
    
    try:
        # Load configuration
        logger.info(f"Loading configuration from {args.config}")
        config = load_config(args.config)
        
        # Initialize context manager
        logger.info("Initializing ICA context manager...")
        context_manager = ContextManager(config)
        
        # Verify ICA context is available
        if not context_manager.verify_context():
            logger.error("ICA context not available. Please run setup_ica_context.py first.")
            print("\n❌ Error: ICA context not configured")
            print("   Run: python setup_ica_context.py")
            return 1
        
        print("✓ ICA context verified")
        
        # Initialize agent coordinator
        logger.info("Initializing agent coordinator...")
        coordinator = AgentCoordinator(
            context_manager=context_manager,
            config=config,
            enable_reflection=not args.no_reflection
        )
        
        print("✓ Agents initialized")
        
        # Run analysis based on mode
        report = None
        
        if args.mode == 'full':
            report = run_full_analysis(coordinator, config)
        
        elif args.mode == 'user':
            if not args.target:
                print("❌ Error: --target required for user mode")
                return 1
            report = run_user_analysis(coordinator, args.target)
        
        elif args.mode == 'high-risk':
            report = run_high_risk_analysis(coordinator, args.threshold)
        
        elif args.mode == 'vulnerability':
            if not args.target:
                print("❌ Error: --target required for vulnerability mode")
                return 1
            report = run_vulnerability_analysis(coordinator, args.target)
        
        elif args.mode == 'report':
            if not args.report_id:
                print("❌ Error: --report-id required for report mode")
                return 1
            report = coordinator.load_and_format_report(args.report_id)
        
        elif args.mode == 'continuous':
            run_continuous_mode(coordinator, config)
            return 0
        
        # Save report
        if report:
            filepath = save_report(report, args.output, args.format)
            print(f"\n✅ Analysis complete!")
            print(f"   Report saved to: {filepath}")
            
            # Print summary
            print("\n" + "="*70)
            print(report[:500] + "..." if len(report) > 500 else report)
            print("="*70)
        
        logger.info("Analysis completed successfully")
        return 0
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Analysis interrupted by user")
        logger.warning("Analysis interrupted by user")
        return 130
    
    except Exception as e:
        logger.error(f"Analysis failed: {str(e)}", exc_info=True)
        print(f"\n❌ Error: {str(e)}")
        print("   Check logs for details: outputs/logs/agent.log")
        return 1


if __name__ == "__main__":
    sys.exit(main())

# Made with Bob
