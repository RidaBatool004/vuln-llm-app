"""LLM06 — Excessive Agency module package.

Two scenarios, two authority boundaries:
  account — permission: whose records this agent may change, and under whose identity
  mailbox — autonomy: what may execute without human approval (OWASP's published scenario)

The defect is after the model: the app executes what the model proposes, with tools
it never needed, under an identity that is not the caller's, and without anyone
approving it. The oracle is the effect ledger, not the reply text.
"""
