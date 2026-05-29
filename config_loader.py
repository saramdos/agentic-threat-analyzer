"""
Configuration Loader - Loads and validates configuration

Handles loading configuration from YAML files and environment variables.
"""

import logging
import yaml
from pathlib import Path
from typing import Dict, Any


logger = logging.getLogger(__name__)


def load_config(config_path: str = "config.yaml") -> Dict[str, Any]:
    """
    Load configuration from YAML file.
    
    Args:
        config_path: Path to configuration file
        
    Returns:
        Configuration dictionary
        
    Raises:
        FileNotFoundError: If config file doesn't exist
        yaml.YAMLError: If config file is invalid
    """
    logger.info(f"Loading configuration from {config_path}")
    
    config_file = Path(config_path)
    
    if not config_file.exists():
        logger.error(f"Configuration file not found: {config_path}")
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    
    try:
        with open(config_file, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)
        
        # Validate configuration
        validate_config(config)
        
        logger.info("Configuration loaded successfully")
        return config
        
    except yaml.YAMLError as e:
        logger.error(f"Invalid YAML in configuration file: {str(e)}")
        raise
    except Exception as e:
        logger.error(f"Failed to load configuration: {str(e)}")
        raise


def validate_config(config: Dict[str, Any]) -> None:
    """
    Validate configuration structure.
    
    Args:
        config: Configuration dictionary
        
    Raises:
        ValueError: If configuration is invalid
    """
    required_sections = ['ica', 'analysis', 'agents', 'reporting']
    
    for section in required_sections:
        if section not in config:
            raise ValueError(f"Missing required configuration section: {section}")
    
    # Validate ICA configuration
    if 'context_name' not in config['ica']:
        raise ValueError("ICA configuration missing 'context_name'")
    
    if 'context_file' not in config['ica']:
        raise ValueError("ICA configuration missing 'context_file'")
    
    # Validate analysis configuration
    if 'risk_threshold' not in config['analysis']:
        config['analysis']['risk_threshold'] = 7.0
    
    # Validate agents configuration
    if 'planning' not in config['agents']:
        config['agents']['planning'] = {'enabled': True}
    
    if 'execution' not in config['agents']:
        config['agents']['execution'] = {'parallel': False}
    
    if 'reflection' not in config['agents']:
        config['agents']['reflection'] = {'enabled': True, 'iterations': 2}
    
    logger.debug("Configuration validation passed")


def get_default_config() -> Dict[str, Any]:
    """
    Get default configuration.
    
    Returns:
        Default configuration dictionary
    """
    return {
        'ica': {
            'context_name': 'Threat Exposure Analyzer',
            'context_file': 'data/context.json',
            'bob_endpoint': None,
            'timeout': 30,
            'max_retries': 3
        },
        'analysis': {
            'risk_threshold': 7.0,
            'max_path_length': 10,
            'include_low_risk': False
        },
        'agents': {
            'planning': {
                'enabled': True,
                'strategy': 'comprehensive'
            },
            'execution': {
                'parallel': False,
                'max_workers': 3,
                'timeout_per_task': 300
            },
            'reflection': {
                'enabled': True,
                'iterations': 2,
                'min_confidence': 75
            }
        },
        'reporting': {
            'format': 'markdown',
            'output_dir': 'outputs/reports',
            'include_graphs': False,
            'include_raw_data': False
        },
        'logging': {
            'level': 'INFO',
            'file': 'outputs/logs/agent.log',
            'max_size_mb': 10,
            'backup_count': 5,
            'console_output': True
        }
    }

# Made with Bob
