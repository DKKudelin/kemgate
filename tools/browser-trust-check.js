// Firefox only: disposable CA installed into this browser's temporary profile.
// Every navigation uses normal certificate validation (ignoreHTTPSErrors=false).
async (page) => {
  const browser = page.context().browser();
  const cases = [];
  for (const [profile, port] of [['compat', 8443], ['strict', 9443]]) {
    const item = { profile };
    try {
      const response = await page.goto(`https://pqtls.test:${port}/`, {
        waitUntil: 'domcontentloaded', timeout: 10000,
      });
      const headers = await response.allHeaders();
      const backend = await response.json();
      Object.assign(item, { status: response.status(), group: headers['x-pqtls-frontend-group'],
        protocol: headers['x-pqtls-frontend-protocol'], securityDetails: await response.securityDetails(),
        backendGroup: backend.group, backendProtocol: backend.protocol });
    } catch (error) { item.error = String(error.message).split('\n')[0]; }
    cases.push(item);
  }
  const negative = {};
  for (const [name, url, expected] of [
    ['untrusted_issuer', 'https://pqtls.test:10443/', /UNKNOWN_ISSUER|UNTRUSTED_ISSUER|issuer|authority/i],
    ['wrong_hostname', 'https://wrong.pqtls.test:11443/', /BAD_CERT_DOMAIN|hostname|domain/i],
  ]) {
    try {
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 10000 });
      negative[name] = { rejected: false };
    } catch (error) {
      const message = String(error.message).split('\n')[0];
      negative[name] = { rejected: expected.test(message), error: message };
    }
  }
  const valid = item => item.status === 200 && item.protocol === 'TLSv1.3'
    && item.group === 'X25519MLKEM768' && item.backendGroup === 'X25519MLKEM768'
    && item.backendProtocol === 'TLSv1.3';
  return 'PQTLS_RESULT=' + JSON.stringify({
    executed: true, browser: 'firefox', version: browser.version(),
    ignore_https_errors: false, trust_anchor: 'Disposable private CA in isolated Firefox policy/profile',
    cases, negative,
    evidence_consistent: cases.every(valid) && Object.values(negative).every(item => item.rejected),
  });
}
