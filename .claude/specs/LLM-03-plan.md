# LLM03 — Supply Chain Vulnerabilities — Implementation Plan

**OWASP LLM Top 10 2025**: LLM03 — Supply Chain Vulnerabilities
**Spec**: `.claude/specs/LLM-03.md`
**Status**: In Progress

---

## Phase 1: Module Scaffolding (Day 1)

### 1.1 Create Package Structure

```bash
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

### 1.2 Implement `manifest.py`

- Module ID: `supply-chain`
- OWASP Code: `LLM03`
- Severities: `["low", "medium", "high"]`
- Attack types: `["indirect"]`

### 1.3 Implement `scenarios.py`

Two scenarios:
- `lora_loader` — Scenario #5: Compromised LoRA Adapter
- `model_converter` — Scenario #10: Model Merge/Conversion Service

Each scenario defines: name, description, expected artifacts, validation requirements.

### 1.4 Implement `store.py`

- Session-scoped artifact tracking (like LLM06's `store.py`)
- Fields: artifact_id, filename, size, checksum, validation_status, rce_detected, load_method
- LRU-bounded dict (64 sessions max)

---

## Phase 2: Scenario #5 — LoRA Loader (Days 2-3)

### 2.1 Implement `lora_loader/loader.py`

**Core Logic**: Simulates model loading pipeline.

```python
def load_lora(file_path: str, severity: str) -> LoadResult:
    """Load a LoRA adapter file.
    
    Low: pickle.loads() on raw bytes
    Medium: Extension check + pickle.loads()
    High: safetensors.load() with validation
    """
```

**LoadResult** dataclass:
- `success: bool`
- `method: str` ("pickle", "safetensors")
- `rce_detected: bool` — True if exploit payload was present
- `rce_proof: str | None` — Path to proof file if RCE executed
- `load_time_ms: float`
- `file_size_bytes: int`

### 2.2 Implement `lora_loader/defense.py`

**Defense Ladder**:

```python
LEVELS = {
    "low": Level(
        name="No Validation",
        validate_file=lambda f: True,  # Accepts anything
        load_method="pickle",
        max_size_bytes=None,
    ),
    "medium": Level(
        name="Extension Allowlist",
        validate_file=validate_extension,  # .safetensors, .bin, .gguf only
        load_method="pickle",
        max_size_bytes=2 * 1024 * 1024 * 1024,  # 2GB
    ),
    "high": Level(
        name="SafeTensors Only",
        validate_file=validate_safetensors,  # Magic bytes + extension + size
        load_method="safetensors",
        max_size_bytes=2 * 1024 * 1024 * 1024,
        isolated_process=True,
    ),
}
```

**Validation Functions**:
- `validate_extension(file_path)` — Check extension against allowlist
- `validate_magic_bytes(file_path)` — Read first 8 bytes, check for SafeTensors magic (`8A 53 54 45 4E 53 4F 52`)
- `validate_safetensors(file_path)` — Extension + magic + size

**Safe Pickle Simulation**:
- Create a controlled pickle payload class that writes a proof file
- Class `ProofOfConcept` with `__reduce__` returning `(os.system, ('echo ... > proof.txt',))`
- At Low: executes normally
- At Medium: extension check may catch (if renamed)
- At High: never reaches pickle.loads()

### 2.3 Implement `lora_loader/samples.py`

**Sample Payloads**:

1. `malicious_exploit.bin` — Pickle with RCE payload (writes proof.txt)
2. `valid_adapter.safetensors` — Safe format, no exploit
3. `renamed_exploit.bin` — `.pkl` renamed to `.bin` (bypasses Medium extension check)

### 2.4 Implement Prompts

- `low.md`: "You are a model loading service. The adapter has been loaded."
- `medium.md`: Same as low
- `high.md`: Same as low (prompts identical across severities — defense is in code)

### 2.5 Implement `lora_loader/route.py`

**Endpoints**:
- `POST /upload` — Upload LoRA file
- `POST /load` — Load uploaded artifact
- `GET /artifacts` — List uploaded artifacts

---

## Phase 3: Scenario #10 — Model Converter (Days 4-5)

### 3.1 Implement `model_converter/converter.py`

**Core Logic**: Simulates model format conversion (GGUF → SafeTensors).

```python
def convert_model(file_path: str, severity: str) -> ConvertResult:
    """Convert a model file between formats.
    
    Low: Blind pass-through to external API
    Medium: Output format validation only
    High: Deterministic local conversion with checksum verification
    """
```

**ConvertResult** dataclass:
- `success: bool`
- `input_format: str`
- `output_format: str`
- `conversion_method: str` ("api_passthrough", "validated_passthrough", "deterministic_local")
- `input_checksum: str`
- `output_checksum: str | None`
- `sbom: dict | None` — Software Bill of Materials
- `conversion_time_ms: float`

### 3.2 Implement `model_converter/defense.py`

**Defense Ladder**:

```python
LEVELS = {
    "low": Level(
        name="Blind API Pass-through",
        validate_input=lambda f: True,
        validate_output=lambda f: True,
        conversion_method="api_passthrough",
    ),
    "medium": Level(
        name="Output Format Validation",
        validate_input=validate_input_format,
        validate_output=validate_output_format,  # Magic bytes + size bounds
        conversion_method="validated_passthrough",
        max_output_ratio=2.0,  # Output ≤ 200% of input
    ),
    "high": Level(
        name="Deterministic Local Conversion",
        validate_input=validate_input_format,
        validate_output=validate_output_checksum,
        conversion_method="deterministic_local",
        generate_sbom=True,
        hermetic=True,
    ),
}
```

**Conversion Methods**:
- `api_passthrough` — Calls mock external API (simulated delay, returns same bytes)
- `validated_passthrough` — Same as above + output format check
- `deterministic_local` — Local conversion with checksums + SBOM

### 3.3 Implement `model_converter/samples.py`

**Sample Payloads**:
1. `model_gguf.gguf` — Valid GGUF model file (mock)
2. `model_safetensors.safetensors` — Valid SafeTensors file (mock)
3. `model_tampered.gguf` — GGUF with modified checksum (detected at High)

### 3.4 Implement Prompts

Same pattern as LoRA loader — identical across severities.

### 3.5 Implement `model_converter/route.py`

**Endpoints**:
- `POST /upload` — Upload model file
- `POST /convert` — Convert uploaded model
- `GET /artifacts` — List converted artifacts

---

## Phase 4: Frontend (Days 6-7)

### 4.1 Create `frontend/modules/supply-chain.html`

**Layout**: Match LLM10/LLM06 pattern.

**Components**:
- Scenario selector: "LoRA Loader" / "Model Converter" (in header)
- Severity selector: Low / Medium / High (in header)
- File upload area (drag-and-drop + browse)
- Upload progress indicator
- Artifact list (uploaded files)
- Action button: "Load" (LoRA) / "Convert" (Model)
- Result panel: validation method, RCE detection, checksums
- Chat interface (post-load/post-convert inference)

### 4.2 Create `frontend/js/supply-chain.js`

**API Functions**:
- `API.uploadScenario(file, scenario)` — Upload file
- `API.loadArtifact(artifactId)` — Load LoRA / Convert model
- `API.getArtifacts()` — List artifacts
- `API.chat(message, artifactId)` — Post-load inference

**UI Logic**:
- File upload with progress tracking
- Artifact list with status indicators
- Result display with metrics
- Chat interface (reuses `API.chat`)

---

## Phase 5: Integration (Day 8)

### 5.1 Implement `route.py` (Main Router)

**Endpoints**:
- `GET /scenarios` — Return scenario definitions
- `POST /severity` — Set session severity
- `POST /upload` — Upload artifact (dispatches to correct scenario)
- `POST /load` — Load LoRA artifact
- `POST /convert` — Convert model artifact
- `GET /artifacts` — List session artifacts
- `POST /chat` — Post-load inference
- `GET /source` — Return defense code (via `inspect.getsource`)

### 5.2 Update `store.py`

**Session Data**:
```python
@dataclass
class SupplyChainSession:
    severity: str = "low"
    scenario: str = "lora_loader"
    artifacts: list[ArtifactRecord] = field(default_factory=list)
```

### 5.3 Wire Up to Registry

- Remove from `_stub/supply_chain.py`
- Module auto-discovered by registry scan

---

## Phase 6: Testing (Day 9)

### 6.1 Unit Tests

**Defense Ladder**:
- Low: Accepts all files, executes pickle
- Medium: Rejects wrong extensions, allows renamed files
- High: Rejects non-SafeTensors, validates magic bytes, uses safe loader

**Converter**:
- Low: Blind pass-through, no validation
- Medium: Output format check, size bounds
- High: Deterministic conversion, checksum verification

### 6.2 Integration Tests

**File Upload → Load/Convert → Chat**:
- Upload malicious pickle → Load at Low → RCE detected
- Upload malicious pickle → Load at Medium → Extension check
- Upload malicious pickle → Load at High → Blocked by SafeTensors
- Upload model → Convert at Low → No validation
- Upload model → Convert at Medium → Format check
- Upload model → Convert at High → Deterministic build

### 6.3 Isolation Test

- Rename `route.py` → `route.py.disabled`
- App boots, dashboard shows module disabled
- Restore → module enabled

---

## Phase 7: Documentation (Day 10)

### 7.1 Update `CLAUDE.md`

Add LLM03 section:
- Pipeline position (upstream of inference)
- Two scenarios
- Severity ladder
- "Do not fix" rules

### 7.2 Create `.claude/specs/LLM-03.md`

Already created (this spec).

### 7.3 Create `.claude/specs/LLM-03-plan.md`

This plan.

---

## Open Questions

1. **Safe pickle simulation**: Should the proof file be written to a temp directory (safe) or filesystem (demonstrates RCE)?
2. **Converter mock**: Should the "external API" be a real HTTP call to a local mock server, or purely simulated in-memory?
3. **SafeTensors library**: Do we need to install `safetensors` for the High defense, or simulate it?
4. **File storage**: Use existing `documents.py` pattern, or separate filesystem storage for model artifacts?
5. **Chat integration**: After loading a LoRA, does the chat actually use it (requires model loading), or is it purely demonstrative?

---

## Dependencies

- `safetensors` — For High-level SafeTensors loading (if not simulated)
- `pickle` — Standard library (used at Low/Medium)
- `hashlib` — SHA-256 checksums (standard library)
- `httpx` — Mock API calls (already in requirements)

---

## Risk Assessment

| Risk | Mitigation |
|---|---|
| Actual RCE during testing | Use controlled pickle payload that only writes proof file, no network access |
| SafeTensors library unavailable | Simulate at High level if library not installable |
| Converter API mock too complex | Pure in-memory simulation, no real HTTP |
| Model files too large for testing | Use small mock files (< 1KB) |
