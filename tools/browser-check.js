// Executed through playwright-cli run-code. No @playwright/test dependency.
async (page) => {
  const browser = page.context().browser();
  const observations = [];
  for (const [profile, port] of [['compat', 8443], ['strict', 9443]]) {
    const item = { profile };
    try {
      const response = await page.goto(`https://pqtls.test:${port}/`, { waitUntil: 'domcontentloaded', timeout: 10000 });
      const headers = await response.allHeaders();
      const backend = await response.json();
      Object.assign(item, { status: response.status(), group: headers['x-pqtls-frontend-group'],
        protocol: headers['x-pqtls-frontend-protocol'], securityDetails: await response.securityDetails(),
        backendGroup: backend.group, backendProtocol: backend.protocol });
    } catch (error) {
      item.error = String(error.message).split('\n')[0];
    }
    observations.push(item);
  }
  const clean = await browser.newContext({ ignoreHTTPSErrors: false });
  let untrustedRejected = false;
  let trustError = null;
  try {
    const other = await clean.newPage();
    await other.goto('https://pqtls.test:8443/', { waitUntil: 'domcontentloaded', timeout: 10000 });
  } catch (error) {
    trustError = String(error.message).split('\n')[0];
    untrustedRejected = /CERT|certificate|SEC_ERROR|SSL_ERROR_BAD_CERT|issuer|authority|untrusted/i.test(trustError);
  } finally { await clean.close(); }
  const compat = observations.find(item => item.profile === 'compat');
  const strict = observations.find(item => item.profile === 'strict');
  const valid = item => item.status === 200 && item.protocol === 'TLSv1.3'
    && item.backendGroup === 'X25519MLKEM768' && item.backendProtocol === 'TLSv1.3';
  const strictConsistent = strict.error
    ? !!compat.group && compat.group !== 'X25519MLKEM768' && /SSL|TLS|handshake|protocol/i.test(strict.error)
    : valid(strict) && strict.group === 'X25519MLKEM768';
  const result = { executed: true, version: browser.version(), cases: observations,
    untrusted_rejected: untrustedRejected, trust_error: trustError,
    evidence_consistent: valid(compat) && !!compat.group && strictConsistent && untrustedRejected };
  return 'PQTLS_RESULT=' + JSON.stringify(result);
}
