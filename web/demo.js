// HumanKey browser demo. Plain JS, no build step. Talks to the same origin
// with JSON and the session cookie; everything it learns is shown on the page
// and mirrored on window.humankeyDemo for the browser test.

(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const state = { session: null, lastApproval: null, lastReceipt: null };
  window.humankeyDemo = state;

  // ---- base64url and WebAuthn JSON helpers (fallbacks for older browsers) ----
  const b64u = {
    decode(text) {
      const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4);
      const bin = atob(padded);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.buffer;
    },
    encode(buffer) {
      const bytes = new Uint8Array(buffer);
      let bin = '';
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    },
  };

  function creationOptions(json) {
    if (window.PublicKeyCredential && PublicKeyCredential.parseCreationOptionsFromJSON) return PublicKeyCredential.parseCreationOptionsFromJSON(json);
    return { ...json, challenge: b64u.decode(json.challenge), user: { ...json.user, id: b64u.decode(json.user.id) } };
  }

  function requestOptions(json) {
    if (window.PublicKeyCredential && PublicKeyCredential.parseRequestOptionsFromJSON) return PublicKeyCredential.parseRequestOptionsFromJSON(json);
    return { ...json, challenge: b64u.decode(json.challenge), allowCredentials: (json.allowCredentials || []).map((c) => ({ ...c, id: b64u.decode(c.id) })) };
  }

  function credentialJson(credential) {
    if (typeof credential.toJSON === 'function') return credential.toJSON();
    const r = credential.response;
    const response = { clientDataJSON: b64u.encode(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = b64u.encode(r.attestationObject);
      if (r.getTransports) response.transports = r.getTransports();
    } else {
      response.authenticatorData = b64u.encode(r.authenticatorData);
      response.signature = b64u.encode(r.signature);
      response.userHandle = r.userHandle ? b64u.encode(r.userHandle) : null;
    }
    return { id: credential.id, rawId: credential.id, type: credential.type, clientExtensionResults: credential.getClientExtensionResults(), response };
  }

  // ---- transport ----
  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = { error: 'NON_JSON', message: text }; }
    return { status: res.status, ok: res.ok, json };
  }

  function show(id, value) {
    $(id).textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  }

  function fail(id, step, result) {
    show(id, `${step} failed: HTTP ${result.status} ${result.json ? JSON.stringify(result.json) : ''}`);
    throw new Error(`${step} failed`);
  }

  // ---- session ----
  async function refreshSession() {
    const r = await api('GET', '/v1/session');
    state.session = r.json;
    const authenticated = Boolean(r.json && r.json.authenticated);
    const el = $('session-state');
    el.textContent = authenticated ? 'authenticated' : 'anonymous';
    el.dataset.state = authenticated ? 'authenticated' : 'anonymous';
    $('session-account').textContent = authenticated ? r.json.accountId : '';
    $('approve').disabled = !authenticated;
    $('add-device').disabled = !authenticated;
    $('logout').disabled = !authenticated;
    return authenticated;
  }

  async function enroll(mode) {
    show('session-result', '');
    const options = await api('POST', '/v1/enrollment/options', mode ? { mode } : {});
    if (!options.ok) fail('session-result', 'enrollment options', options);
    const credential = await navigator.credentials.create({ publicKey: creationOptions(options.json.publicKey) });
    const finish = await api('POST', '/v1/enrollment/finish', { ceremonyId: options.json.ceremonyId, credential: credentialJson(credential) });
    if (!finish.ok) fail('session-result', 'enrollment finish', finish);
    show('session-result', { enrolled: finish.json });
    await refreshSession();
  }

  async function signIn() {
    show('session-result', '');
    const options = await api('POST', '/v1/session/options', {});
    if (!options.ok) fail('session-result', 'sign-in options', options);
    const credential = await navigator.credentials.get({ publicKey: requestOptions(options.json.publicKey) });
    const finish = await api('POST', '/v1/session/finish', { ceremonyId: options.json.ceremonyId, credential: credentialJson(credential) });
    if (!finish.ok) fail('session-result', 'sign-in finish', finish);
    show('session-result', { signedIn: finish.json });
    await refreshSession();
  }

  async function logout() {
    await api('POST', '/v1/session/logout', {});
    show('session-result', 'logged out');
    await refreshSession();
  }

  // ---- approval ----
  async function approve() {
    show('approve-result', '');
    $('display').hidden = true;
    const ballot = await api('POST', '/v1/demo/ballot', {});
    if (!ballot.ok) fail('approve-result', 'sample ballot', ballot);
    const options = await api('POST', '/v1/approval/options', { requestRef: ballot.json.requestRef });
    if (!options.ok) fail('approve-result', 'approval options', options);
    const d = options.json.display;
    $('display-polity').textContent = d.polity;
    $('display-motion').textContent = d.motion;
    $('display-choice').textContent = d.choice;
    $('display-request').textContent = d.request;
    $('display-expires').textContent = new Date(d.expiresAt * 1000).toISOString();
    $('display').hidden = false;
    const credential = await navigator.credentials.get({ publicKey: requestOptions(options.json.publicKey) });
    const finishBody = { ceremonyId: options.json.ceremonyId, purpose: options.json.purpose, credential: credentialJson(credential) };
    const finish = await api('POST', '/v1/approval/finish', finishBody);
    if (!finish.ok) fail('approve-result', 'approval finish', finish);
    state.lastApproval = { finishBody, result: finish.json };
    state.lastReceipt = finish.json;
    show('approve-result', { request: ballot.json.requestRef, receiptId: finish.json.receipt.receiptId });
    const jws = $('receipt-jws');
    jws.textContent = finish.json.jws;
    jws.dataset.ready = 'true';
    show('receipt-payload', finish.json.receipt);
    $('verify').disabled = false;
    $('replay').disabled = false;
    show('verify-result', '');
    show('replay-result', '');
  }

  async function verify() {
    const receipt = state.lastReceipt;
    if (!receipt) return;
    const r = await api('POST', '/v1/receipts/verify', { jws: receipt.jws, expect: { polity: receipt.receipt.polity, request: receipt.receipt.request, actionDigest: receipt.receipt.actionDigest } });
    show('verify-result', r.json);
    $('verify-result').dataset.valid = r.json && r.json.valid ? 'true' : 'false';
  }

  async function replay() {
    if (!state.lastApproval) return;
    const r = await api('POST', '/v1/approval/finish', state.lastApproval.finishBody);
    show('replay-result', { status: r.status, body: r.json });
    $('replay-result').dataset.status = String(r.status);
  }

  function wire(id, fn) {
    $(id).addEventListener('click', () => {
      fn().catch((error) => {
        const target = id === 'approve' || id === 'verify' || id === 'replay' ? 'approve-result' : 'session-result';
        if ($(target).textContent === '') show(target, `${error.name || 'Error'}: ${error.message}`);
      });
    });
  }

  wire('enroll', () => enroll());
  wire('add-device', () => enroll('add-device'));
  wire('signin', signIn);
  wire('logout', logout);
  wire('approve', approve);
  wire('verify', verify);
  wire('replay', replay);

  if (!window.PublicKeyCredential) {
    show('session-result', 'This browser has no WebAuthn support.');
  }
  refreshSession().catch((error) => show('session-result', String(error)));
})();
