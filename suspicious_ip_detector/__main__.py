#!/usr/bin/env python3

"""
Command-line interface for Suspicious IP Detector

This module allows the detector to be run from the command line.
"""

import argparse
import logging
import json
import sys
from suspicious_ip_detector import SuspiciousIPDetector, DetectorConfig

def setup_logging(log_level='INFO', log_file=None):
    """Setup logging configuration."""
    handlers = [logging.StreamHandler()]
    
    if log_file:
        handlers.append(logging.FileHandler(log_file))
    
    logging.basicConfig(
        level=getattr(logging, log_level.upper()),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=handlers
    )

def main():
    """Main CLI function."""
    parser = argparse.ArgumentParser(
        description='Suspicious IP Detector - Detect and analyze suspicious IP addresses'
    )
    
    parser.add_argument('ip_addresses', nargs='*', help='IP addresses to analyze')
    parser.add_argument('--config', help='Configuration file path')
    parser.add_argument('--log-level', default='INFO', help='Logging level')
    parser.add_argument('--log-file', help='Log file path')
    parser.add_argument('--output', help='Output file path for results')
    parser.add_argument('--batch-file', help='File containing IP addresses to analyze (one per line)')
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.log_level, args.log_file)
    logger = logging.getLogger(__name__)
    
    try:
        # Load configuration
        config_file = args.config or '/etc/suspicious_ip_detector.conf'
        config_manager = DetectorConfig(config_file)
        config = config_manager.get_config()
        
        # Initialize detector
        detector = SuspiciousIPDetector(config)
        
        # Get IP addresses to analyze
        ip_addresses = []
        
        # From command line arguments
        if args.ip_addresses:
            ip_addresses.extend(args.ip_addresses)
        
        # From batch file
        if args.batch_file:
            with open(args.batch_file, 'r') as f:
                ip_addresses.extend([line.strip() for line in f if line.strip()])
        
        if not ip_addresses:
            logger.error("No IP addresses specified")
            parser.print_help()
            return 1
        
        logger.info(f"Analyzing {len(ip_addresses)} IP addresses...")
        
        # Analyze IPs
        results = detector.batch_detect(ip_addresses)
        
        # Display results
        for ip, result in results.items():
            print(f"\n=== {ip} ===")
            print(f"Score: {result['suspicion_score']}")
            print(f"Suspicious: {result['is_suspicious']}")
            print(f"Severity: {detector.scorer.get_severity_level(result['suspicion_score'])}")
            
            if result['reasons']:
                print("Reasons:")
                for reason in result['reasons']:
                    print(f"  - {reason}")
        
        # Save results to file
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2)
            logger.info(f"Results saved to {args.output}")
        
        return 0
        
    except Exception as e:
        logger.error(f"Error: {e}")
        return 1

if __name__ == '__main__':
    sys.exit(main())