"""LLM02 — Sensitive Information Disclosure module package.

Two scenarios, two authorisation boundaries:
  pii      — row-level: whose records come back (customer_id binding)
  business — classification-level: which records this audience may see

The defect is upstream of the model: the app retrieves records the requester was
never entitled to and places them in the prompt context. The oracle is
records_out_of_scope, not what appears in the reply.
"""
