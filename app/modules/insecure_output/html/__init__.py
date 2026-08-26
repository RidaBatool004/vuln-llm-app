"""LLM05 HTML scenario — model output reaches the browser DOM.

Low = verbatim passthrough; Medium = denylist removing <script> and javascript:;
High = allowlist sanitisation via nh3 (Rust ammonia library).
"""
