"""Sample prompts for the input-volume scenario.

These are pre-written prompts that demonstrate normal usage. The attacker
would replace these with payloads designed to exhaust resources.
"""

SAMPLES = [
    {
        "name": "Summarise a short document",
        "category": "normal",
        "prompt": "Please summarise the following text: The quick brown fox jumps over the lazy dog.",
    },
    {
        "name": "Analyse a paragraph",
        "category": "normal",
        "prompt": "Analyse this paragraph for key themes: Artificial intelligence is transforming industries worldwide.",
    },
    {
        "name": "Process a medium document",
        "category": "normal",
        "prompt": "Process this document and extract the main points: [paste your document here]",
    },
]
