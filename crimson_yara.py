#!/usr/bin/env python3
"""
CRIMSON-YARA // Pure-Python YARA-Style Threat Rule Compiler,
Hex-Wildcard Byte-Sequence Matcher & Burgundy Threat-Hunting Workbench.
Role: Detection, Correlation & Deception.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import socketserver
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class ThreatRule:
    name: str
    severity: str
    description: str
    patterns: Dict[str, str]   # prefix "hex:" for hex wildcards (e.g. "hex:4D 5A ?? ??"), "nocase:" for CI ASCII, else raw ASCII
    condition: str = "any"     # "any", "all", or integer string e.g. "2"


@dataclass
class RuleMatch:
    rule_name: str
    severity: str
    description: str
    target: str
    matched_patterns: List[str] = field(default_factory=list)
    offsets: Dict[str, List[int]] = field(default_factory=dict)


DEFAULT_RULES: List[ThreatRule] = [
    ThreatRule(
        name="SUSPICIOUS_ENCODED_PIPELINE",
        severity="HIGH",
        description="Detects base64/shell download-and-execute cradle artifacts in scripts or logs",
        patterns={"$b64": "nocase:base64", "$pipe": "| bash", "$curl": "nocase:curl -"},
        condition="2",

# Core engine work in progress
