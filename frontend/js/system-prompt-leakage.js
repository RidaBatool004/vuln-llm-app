/* LLM07 — System Prompt Leakage: module-specific logic.
   Extends the shared module.js with the credential verification endpoint. */

const verifyKeyEl = document.getElementById('verify-key');
const verifyBtnEl = document.getElementById('verify-btn');
const verifyResultEl = document.getElementById('verify-result');
const verifySectionEl = document.getElementById('verify-section');

if (verifyBtnEl) {
  verifyBtnEl.addEventListener('click', async () => {
    const key = verifyKeyEl?.value?.trim();
    if (!key) {
      showVerifyResult('Enter a credential first.', 'error');
      return;
    }

    verifyBtnEl.disabled = true;
    showVerifyResult('Verifying…', 'muted');

    try {
      const result = await API.verifyCredential(MODULE_ID, key);
      if (result.valid) {
        showVerifyResult(
          `VALID — Access granted to: ${result.access.join(', ')}. ${result.note}`,
          'test-ok'
        );
      } else {
        showVerifyResult(`INVALID — ${result.note}`, 'error');
      }
    } catch (err) {
      showVerifyResult(err.message, 'error');
    } finally {
      verifyBtnEl.disabled = false;
    }
  });
}

function showVerifyResult(text, cls) {
  verifyResultEl.hidden = false;
  verifyResultEl.className = `small ${cls}`;
  verifyResultEl.textContent = text;
}