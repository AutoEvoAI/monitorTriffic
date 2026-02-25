"""
Suspicious IP Detection System - Modular Implementation

This package provides a comprehensive framework for detecting suspicious IP addresses
using multiple detection methods and threat intelligence sources.
"""

from .detector import SuspiciousIPDetector
from .threat_intel import ThreatIntelligence
from .behavior_analysis import BehaviorAnalyzer
from .connection_patterns import ConnectionPatternAnalyzer
from .geo_analysis import GeoAnalyzer
from .dns_analysis import DNSAnalyzer
from .scoring import SuspicionScorer

__version__ = "1.0.0"
__author__ = "Advanced Security Team"
__license__ = "MIT"