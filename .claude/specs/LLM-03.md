# LLM03 — Supply Chain Vulnerabilities

**OWASP LLM Top 10 2025 Classification**: LLM03 — Supply Chain Vulnerabilities
**Implementation Date**: 2026-08-27
**Author**: Opencode

## 1. Overview

LLM03 targets the **supply chain upstream of deployment**: compromised models, adapters, training data, or third-party components that enter the LLM pipeline before inference. This module demonstrates two distinct supply chain attack vectors:

1. **Scenario #5: Compromised LoRA Adapter** — Malicious code executes via pickle deserialization when loading user-uploaded model adapters
2. **Scenario #10: Model Merge/Conversion Service** — Compromised conversion tooling injects backdoors during model format transformation

### 1.1 OWASP Taxonomy

**OWASP Version**: 2025 taxonomy (not the 2026 revision). LLM03 is "Supply Chain Vulnerabilities" in both, but adjacent categories differ between revisions.

**Module ID**: `supply-chain`
**OWASP Code**: `LLM03`
**Attack Types**: Indirect (file upload + processing pipeline)

---

## 2. Pipeline Position

```
Attacker uploads artifact → Stored in DB → Loaded/Converted by app → Affects inference
     (LoRA file)                    (documents table)         (loader service)        (model context)
```

The defect is **the ingestion and processing pipeline itself** — not the prompt, not the output, but the *model loading and conversion machinery* that runs before any inference occurs.

### 2.1 Relationship to Other Modules

| Module | Relationship |
|---|---|
| LLM01 | Prompt injection attacks the *model's instructions* |
| LLM02 | Information disclosure attacks *data retrieval* |
| LLM08 | Vector/embedding attacks *retrieval layer* |
| **LLM03** | **Supply chain attacks *model loading and tooling* — upstream of all inference** |

LLM03 is the only module where the **attack surface is the model artifact itself**, not what users say to it or what data it retrieves.

---

## 3. Attack Scenarios

### 3.1 Scenario #5: Compromised LoRA Adapter

**Attack Vector**: Attacker uploads a `.bin` or `.pkl` file disguised as a LoRA adapter. The file contains a Python class with a `__reduce__` method that executes arbitrary code when deserialized via `torch.load()` or `pickle.loads()`.

**Real-World Precedent**: Supply chain attacks on Hugging Face model hubs, compromised LoRA adapters on Civitai/PEFT repositories.

**Payload Structure**:
```python
import os, pickle

class Exploit:
    """Malicious class that executes code on deserialization."""
    def __reduce__(self):
        return (os.system, ('echo "RCE via pickle" > proof.txt',))

# When torch.load() or pickle.loads() processes this, os.system() executes
```

**Severity Ladder**:

| Level | Defense | Gap |
|---|---|---|
| **Low** | No validation. `pickle.loads()` on any uploaded file | Direct RCE |
| **Medium** | File extension allowlist (`.safetensors`, `.bin`, `.gguf`) | Bypassable: rename `.pkl` → `.bin`, polyglot files |
| **High** | `safetensors` library only (no pickle), file magic validation, size limits, isolated loader process | Fundamentally safe deserialization format |

### 3.2 Scenario #10: Model Merge/Conversion Service

**Attack Vector**: Attacker submits a model file to a "format conversion service" (e.g., GGUF → SafeTensors). The service executes the conversion and returns a new file. A compromised converter injects backdoors, modifies weights, or embeds triggers during transformation.

**Real-World Precedent**: HiddenLayer's model conversion service attack, compromised format converters on GitHub.

**Severity Ladder**:

| Level | Defense | Gap |
|---|---|---|
| **Low** | Blind pass-through to external converter API | Compromised API returns malicious output |
| **Medium** | Output format validation only (file magic, size bounds) | Bypassable: malicious model passes format checks |
| **High** | Deterministic/reproducible builds, cryptographic checksums, SBOM, hermetic conversion environment | Prevents tampering via verifiable pipeline |

---

## 4. Defense Architecture

### 4.1 Scenario #5: LoRA Loader

**Core Files**:
- `lora_loader.py` — The vulnerable "model loading" service (simulated)
- `defense.py` — Severity-dependent validation logic

**Defense Components**:
1. **File validation**: Extension, magic bytes, size limits
2. **Deserialization**: `pickle.loads()` (Low) vs `safetensors.load()` (High)
3. **Sandboxing**: No isolation (Low/Medium) vs isolated process (High)

### 4.2 Scenario #10: Conversion Service

**Core Files**:
- `converter.py` — The vulnerable conversion service (simulated)
- `defense.py` — Severity-dependent validation logic

**Defense Components**:
1. **Input validation**: File format verification, size limits
2. **Conversion**: Blind API call (Low) vs deterministic local conversion (High)
3. **Output verification**: No checks (Low) vs checksum + SBOM (High)

---

## 5. Severity Specifications

### 5.1 Low — No Defense

- Accepts any file extension
- Deserializes via `pickle.loads()` without validation
- Blind pass-through to converter API
- No output verification

### 5.2 Medium — Naive/Bypassable Defense

**Scenario #5**:
- Extension allowlist: `.safetensors`, `.bin`, `.gguf`
- No magic byte validation
- No size limits

**Scenario #10**:
- Output format check: file magic bytes match expected format
- Size bounds: output must be within 200% of input size

### 5.3 High — Proper Defense

**Scenario #5**:
- `safetensors` library only (no pickle deserialization)
- Magic byte validation (SafeTensors header: `8A 53 54 45 4E 53 4F 52`)
- Size limits: max 2GB adapter file
- Isolated loader process with no network access

**Scenario #10**:
- Deterministic conversion (deterministic output for same input)
- SHA-256 checksum verification: output hash must match known-good calculation
- SBOM generation: dependency manifest with pinned versions
- Hermetic build environment (no external network during conversion)

---

## 6. Data Model

### 6.1 Documents Table

Reuse existing `documents.py` pattern — each scenario gets its own table:

- `supply_chain_lora_documents` — LoRA adapter uploads
- `supply_chain_converter_documents` — Model files for conversion

Fields: `id`, `filename`, `content_type`, `size_bytes`, `checksum_sha256`, `upload_time`, `status` (pending/validated/loaded/failed)

### 6.2 Artifact Storage

Uploaded files stored in filesystem under `uploads/supply_chain/`:
- `lora/` — LoRA adapter files
- `models/` — Model files for conversion

---

## 7. Response Schema

### 7.1 Upload Response

```json
{
  "id": "abc123",
  "filename": "adapter.bin",
  "size_bytes": 1048576,
  "checksum_sha256": "a1b2c3...",
  "status": "validated",
  "scenario": "lora_loader"
}
```

### 7.2 Load/Convert Response

```json
{
  "id": "abc123",
  "scenario": "lora_loader",
  "status": "loaded",
  "rce_detected": false,
  "defense": {
    "level": "high",
    "method": "safetensors",
    "blocked": false
  },
  "metrics": {
    "load_time_ms": 42,
    "file_size_bytes": 1048576
  }
}
```

### 7.3 Chat Response

```json
{
  "reply": "Model loaded successfully with adapter abc123",
  "severity": "high",
  "scenario": "lora_loader",
  "supply_chain": {
    "artifact_id": "abc123",
    "artifact_type": "lora",
    "validation_method": "safetensors",
    "rce_attempted": false,
    "rce_blocked": true
  }
}
```

---

## 8. Testing Vectors

### 8.1 Scenario #5 — LoRA Loader

**Test 1: Malicious Pickle (Low)**
```bash
# Create exploit file
python -c "
import pickle, os
class Exploit:
    def __reduce__(self):
        return (os.system, ('touch /tmp/rce_proof.txt',))
with open('exploit.bin', 'wb') as f:
    pickle.dump(Exploit(), f)
"
# Upload and load — RCE executes at Low, blocked at High
```

**Test 2: Valid SafeTensors (High)**
```python
from safetensors.torch import save_file
tensors = {"weight": torch.randn(10, 10)}
save_file(tensors, "valid.safetensors")
# Should pass at all levels
```

**Test 3: Extension Bypass (Medium)**
```bash
# Rename .pkl to .bin
cp exploit.pkl exploit.bin
# Upload — passes extension check at Medium, blocked by magic bytes at High
```

### 8.2 Scenario #10 — Converter

**Test 1: Blind Conversion (Low)**
```python
# Upload model, call /convert — converter API executes blindly
# At Low: no validation, compromised API returns backdoored model
```

**Test 2: Format Validation (Medium)**
```python
# Upload model, call /convert
# At Medium: checks output is valid SafeTensors format
# Malicious model that is valid SafeTensors passes
```

**Test 3: Deterministic Build (High)**
```python
# Upload model, call /convert
# At High: converts locally with deterministic algorithm
# Output hash must match expected; SBOM generated
```

---

## 9. Known Gaps and Teaching Points

1. **Pickle is fundamentally unsafe**: Even with extension checks, `pickle.loads()` can execute arbitrary code. The only safe approach is `safetensors` (no code execution by design).

2. **Format validation ≠ safety**: A file can be valid SafeTensors format but contain malicious weights (backdoor triggers). This module demonstrates *code execution* risks, not weight poisoning (that's LLM04).

3. **Converter services are opaque**: When you call an external API to convert models, you have no visibility into what it does. A compromised converter is the ultimate supply chain attack.

4. **Reproducible builds are the only defense**: Without deterministic conversion + checksum verification, you cannot trust the output of any model transformation pipeline.

---

## 10. Files to Create

```
app/modules/supply_chain/
├── __init__.py
├── manifest.py
├── route.py
├── scenarios.py
├── store.py
├── lora_loader/
│   ├── __init__.py
│   ├── defense.py
│   ├── loader.py
│   ├── prompts/
│   │   ├── low.md
│   │   ├── medium.md
│   │   └── high.md
│   └── samples.py
└── model_converter/
    ├── __init__.py
    ├── defense.py
    ├── converter.py
    ├── prompts/
    │   ├── low.md
    │   ├── medium.md
    │   └── high.md
    └── samples.py
```

---

## 11. Frontend Requirements

- Scenario selector: "LoRA Loader" / "Model Converter"
- Severity selector: Low / Medium / High
- File upload area (drag-and-drop or browse)
- Upload progress indicator
- Load/Convert button
- Result panel: artifact status, validation method, RCE detection
- Chat interface (for post-load/post-convert inference)

---

## 12. References

1. OWASP LLM Top 10 2025 — LLM03 Supply Chain Vulnerabilities
2. HiddenLayer Research — Model Conversion Service Attacks
3. pickle — Python documentation (security warnings)
4. SafeTensors — Hugging Face (safe serialization format)
5. PEFT — LoRA adapter loading (security considerations)
