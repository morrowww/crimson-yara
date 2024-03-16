# CRIMSON-YARA

> **Pure-Python YARA-Style Threat Rule Compiler, Hex-Wildcard Byte-Sequence Matcher & Burgundy Workbench** — Detection, Correlation & Deception role.

## Capabilities

- **Hex-Wildcard Pattern Engine**: Compiles `hex:4D 5A ?? ?? 50 45` byte signatures alongside case-sensitive and case-insensitive ASCII rules.
- **Boolean Condition Evaluation**: Supports `any`, `all`, and minimum-count (`2`, `3`, …) rule thresholds with exact byte-offset reporting.
- **Burgundy Web Workbench**: Inspect live rule matches and byte offsets in the browser (`--ui`).

## Quick Start

```bash
python3 crimson_yara.py
python3 crimson_yara.py --ui --port 8447
python3 -m unittest -v
```

## License

MIT
