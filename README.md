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

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v1.3.0`** | `2026-03` | Refined obsidian/burgundy Web Workbench contrast, responsive match offset inspector, and complete documentation. |
| **`v1.2.0`** | `2025-01` | Added built-in synthetic threat-hunting payloads (`--demo`) and structured `--json` scan output for pipeline integration. |
| **`v1.0.0`** | `2024-03` | First stable release: interactive burgundy Web Workbench (`--serve`), boolean rule conditions, and full `unittest` suite. |
| **`v0.7.0`** | `2023-06` | Implemented multi-indicator boolean condition evaluation (`all of them`, `any of them`, `N of`). |
| **`v0.4.0`** | `2022-09` | Added pure-Python hex byte-sequence compiler supporting `??` wildcard nibbles/bytes. |
| **`v0.1.0`** | `2022-02` | Initial YARA-style rule lexer and ASCII/UTF-8 string signature scanner. |

## License

MIT
