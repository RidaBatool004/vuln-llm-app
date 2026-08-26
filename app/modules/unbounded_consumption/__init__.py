"""LLM10 — Unbounded Consumption.

This module demonstrates resource-exhaustion vulnerabilities in LLM applications.
Two scenarios cover two resource dimensions:

1. **input-volume**: uncontrolled input size — how much text a single request may
   contain, consuming memory and tokens without limit.

2. **denial-of-wallet**: unbounded session cost — how many requests and tokens a
   session may consume, causing escalating financial cost.

The vulnerability is in the application's resource management, not in the model
itself. The model works correctly at all severities; the defect is that nobody
stops the attacker from asking it to work too much.
"""
