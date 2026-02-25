#!/usr/bin/env python3

"""
Example Usage of Suspicious IP Detector

This script demonstrates how to use the suspicious IP detector module.
"""

import logging
import json
from suspicious_ip_detector import SuspiciousIPDetector, DetectorConfig

def setup_logging():
    """Setup logging configuration."""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('/var/log/suspicious_ip_detector_example.log')
        ]
    )

def main():
    """Main example function."""
    setup_logging()
    logger = logging.getLogger(__name__)
    
    try:
        # 1. Load configuration
        logger.info("Loading configuration...")
        config_manager = DetectorConfig()
        config = config_manager.get_config()
        
        # 2. Initialize detector
        logger.info("Initializing detector...")
        detector = SuspiciousIPDetector(config)
        
        # 3. Test IP addresses
        test_ips = [
            '8.8.8.8',           # Google DNS (should be low risk)
            '1.1.1.1',           # Cloudflare DNS (should be low risk)
            '192.168.1.1',       # Private IP (should be analyzed)
            '93.184.216.34',     # Example.com (should be analyzed)
            '103.86.98.98'       # Known malicious IP (for testing)
        ]
        
        # 4. Analyze each IP
        logger.info("Analyzing test IP addresses...")
        results = detector.batch_detect(test_ips)
        
        # 5. Display results
        for ip, result in results.items():
            logger.info(f"\n=== Analysis Results for {ip} ===")
            logger.info(f"Suspicion Score: {result['suspicion_score']}")
            logger.info(f"Is Suspicious: {result['is_suspicious']}")
            logger.info(f"Severity: {detector.scorer.get_severity_level(result['suspicion_score'])}")
            
            if result['reasons']:
                logger.info("Reasons for suspicion:")
                for reason in result['reasons']:
                    logger.info(f"  - {reason}")
            else:
                logger.info("No suspicious activity detected")
            
            # Display detailed analysis
            logger.debug(f"Detailed analysis: {json.dumps(result, indent=2)}")
        
        # 6. Save results to file
        with open('/tmp/suspicious_ip_analysis_results.json', 'w') as f:
            json.dump(results, f, indent=2)
        
        logger.info("Analysis complete. Results saved to /tmp/suspicious_ip_analysis_results.json")
        
    except Exception as e:
        logger.error(f"Example usage failed: {e}")
        return 1
    
    return 0

if __name__ == '__main__':
    exit(main())