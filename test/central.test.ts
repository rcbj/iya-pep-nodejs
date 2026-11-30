// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { fromJson, pepConfig } from '../src/config.ts';
import { Decision } from '../src/decision.ts';
import { jwkThumbprint } from '../src/key.ts';
import { Pep } from '../src/pep.ts';
import { isObject, type Json } from '../src/json.ts';
import { APP, claims, formOf, headerOf, jsonOf, keyFile, NAME, proofHeader, proofOf, sleep, Stub } from './support.ts';

function config(stub: Stub, tag: string) {
  const c = pepConfig(NAME, 'central', keyFile(tag), stub.base, APP);
  c.heartbeatIntervalMs = 1000;
  return c;
}

function alice() {
  return { kind: 'user', id: 'alice', properties: { acr: 'urn:example:mfa' } as { [key: string]: Json } };
}

function read42() {
  return { action: 'read', resourceType: 'order', resourceId: '42', actionProperties: {}, resourceProperties: {}, context: {} as { [key: string]: Json } };
}

describe('central', { concurrency: 1 }, () => {
  it('the grant is a DPoP-bound self-assertion per audience with one nonce retry', async () => {
    const stub = await Stub.start();
    stub.script.tokenNonceFirst = true;
    const pep = Pep.create(config(stub, 'grant'));
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    const grants = stub.seen('/oauth2/token');
    assert.equal(grants.length, 2);
    const firstProof = proofOf(grants[0]!);
    const secondProof = proofOf(grants[1]!);
    assert.equal(isObject(firstProof) ? firstProof['nonce'] : undefined, undefined);
    assert.equal(isObject(secondProof) ? secondProof['nonce'] : undefined, 'n-token');
    const g = grants[1]!;
    assert.equal(formOf(g, 'grant_type'), 'urn:ietf:params:oauth:grant-type:jwt-bearer');
    assert.equal(formOf(g, 'client_id'), 'sts-remote-pep');
    assert.equal(formOf(g, 'scope'), 'authzen:evaluate');
    assert.equal(formOf(g, 'resource'), `${stub.base}/access/v1`);
    const assertion = claims(formOf(g, 'assertion') ?? '');
    assert.equal(isObject(assertion) && assertion['iss'], NAME);
    assert.equal(isObject(assertion) && assertion['sub'], NAME);
    assert.equal(isObject(assertion) && assertion['aud'], `${stub.base}/oauth2/token`);
    assert.ok(isObject(assertion) && Number(assertion['exp']) > Number(assertion['iat']));
    const header = proofHeader(grants[1]!);
    const jwk = isObject(header) && isObject(header['jwk']) ? header['jwk'] : {};
    assert.equal(jwkThumbprint(jwk), pep.keyThumbprint());
    const evaluation = stub.seen('/access/v1/evaluation')[0]!;
    assert.equal(headerOf(evaluation, 'Authorization'), 'DPoP tok-authzen:evaluate-1');
    const proof = proofOf(evaluation);
    assert.equal(isObject(proof) && proof['htm'], 'POST');
    assert.equal(isObject(proof) && proof['htu'], `${stub.base}/access/v1/evaluation`);
    assert.equal(isObject(proof) && typeof proof['ath'], 'string');
    await stub.close();
  });

  it('the evaluation carries the bound application and the subject claims', async () => {
    const stub = await Stub.start();
    const c = config(stub, 'body');
    c.supportedObligations = ['step-up'];
    stub.script.catalogueRows = [{ object: 'subject', property: 'acr', attributeId: 'urn:example:acr' }];
    const pep = Pep.create(c);
    await pep.pullNow();
    const item = read42();
    item.context['application'] = 'another-app';
    const subject = alice();
    subject.properties['email'] = 'alice@example.com';
    await pep.decide(subject, item);
    const body = jsonOf(stub.seen('/access/v1/evaluation')[0]!);
    assert.deepEqual(isObject(body) ? body['subject'] : undefined, {
      type: 'user',
      id: 'alice',
      properties: { acr: 'urn:example:mfa' },
    });
    assert.equal(headerOf(stub.seen('/xacml/pep/authzen-catalogue')[0]!, 'Authorization')?.startsWith('DPoP '), true);
    await pep.pullNow();
    assert.equal(headerOf(stub.seen('/xacml/pep/authzen-catalogue')[1]!, 'If-None-Match'), '"c1"');
    assert.deepEqual(isObject(body) ? body['action'] : undefined, { name: 'read' });
    assert.deepEqual(isObject(body) ? body['resource'] : undefined, { type: 'order', id: '42' });
    assert.equal(isObject(body) && isObject(body['context']) ? body['context']['application'] : undefined, APP);
    assert.deepEqual(isObject(body) && isObject(body['context']) ? body['context']['supported_obligations'] : undefined, ['step-up']);
    await stub.close();
  });

  it('permit, deny, obligations and failing closed', async () => {
    const stub = await Stub.start();
    const pep = Pep.create(config(stub, 'answers'));
    stub.script.evaluations.push(
      { status: 200, value: { decision: true, context: { obligations: [{ id: 'o1', type: 'step-up', properties: { acr_value: 'phr' } }] } }, headers: [] },
      { status: 200, value: { decision: false, context: { reason_admin: { en: 'not the owner' } } }, headers: [] },
      { status: 500, value: { error: 'server_error' }, headers: [] },
      { status: 400, value: { error: 'invalid_request', error_description: 'no resource.type' }, headers: [] },
    );
    const permit = await pep.decide(alice(), read42());
    assert.equal(permit.kind, 'Permit');
    assert.equal(permit.obligations[0]?.kind, 'step-up');
    assert.equal(permit.obligations[0]?.properties['acr_value'], 'phr');
    assert.equal(permit.advice.length, 0);
    const deny = await pep.decide(alice(), read42());
    assert.deepEqual(deny, Decision.deny('not the owner'));
    assert.equal((await pep.decide(alice(), read42())).kind, 'Unavailable');
    const bad = await pep.decide(alice(), read42());
    assert.equal(bad.kind, 'Deny');
    assert.match(bad.why, /no resource\.type/);
    const gone = config(stub, 'gone');
    gone.pdpUrl = 'http://127.0.0.1:9/realm/r1';
    gone.timeoutMs = 500;
    const down = Pep.create(gone);
    assert.equal((await down.decide(alice(), read42())).kind, 'Unavailable');
    const status = down.status();
    assert.deepEqual([status.decisions, status.unavailable], [1, 1]);
    await stub.close();
  });

  it('a refused token is replaced once and only once', async () => {
    const stub = await Stub.start();
    const pep = Pep.create(config(stub, 'replace'));
    const invalid: [string, string][] = [['WWW-Authenticate', 'DPoP error="invalid_token"']];
    stub.script.evaluations.push({ status: 401, value: { error: 'invalid_token' }, headers: invalid });
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    const calls = stub.seen('/access/v1/evaluation');
    assert.equal(calls.length, 2);
    assert.notEqual(headerOf(calls[0]!, 'Authorization'), headerOf(calls[1]!, 'Authorization'));
    assert.equal(stub.count('/oauth2/token'), 2);
    stub.script.evaluations.push(
      { status: 401, value: { error: 'invalid_token' }, headers: invalid },
      { status: 401, value: { error: 'invalid_token' }, headers: invalid },
    );
    assert.equal((await pep.decide(alice(), read42())).kind, 'Unavailable');
    assert.equal(stub.count('/access/v1/evaluation'), 4);
    await stub.close();
  });

  it('a resource nonce demand is answered once', async () => {
    const stub = await Stub.start();
    const pep = Pep.create(config(stub, 'rnonce'));
    stub.script.evaluations.push({
      status: 401,
      value: { error: 'use_dpop_nonce' },
      headers: [
        ['WWW-Authenticate', 'DPoP error="use_dpop_nonce"'],
        ['DPoP-Nonce', 'n-res'],
      ],
    });
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    const calls = stub.seen('/access/v1/evaluation');
    assert.equal(calls.length, 2);
    const retryProof = proofOf(calls[1]!);
    assert.equal(isObject(retryProof) ? retryProof['nonce'] : undefined, 'n-res');
    assert.equal(headerOf(calls[0]!, 'Authorization'), headerOf(calls[1]!, 'Authorization'));
    await stub.close();
  });

  it('a refused grant is unavailable and not asked again at once', async () => {
    const stub = await Stub.start();
    stub.script.tokenRefused = true;
    const pep = Pep.create(config(stub, 'refused'));
    const first = await pep.decide(alice(), read42());
    assert.equal(first.kind, 'Unavailable');
    assert.match(first.why, /invalid_grant/);
    assert.equal((await pep.decide(alice(), read42())).kind, 'Unavailable');
    assert.equal(stub.count('/oauth2/token'), 1);
    assert.equal(stub.count('/access/v1/evaluation'), 0);
    await stub.close();
  });

  it('the permit cache is short and cleared by the event', async () => {
    const stub = await Stub.start();
    const c = config(stub, 'cache');
    c.permitCacheMs = 30_000;
    const pep = Pep.create(c);
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    assert.equal(stub.count('/access/v1/evaluation'), 1);
    assert.equal(pep.status().permitCacheHits, 1);
    assert.equal(pep.status().permitCacheEntries, 1);
    const write = read42();
    write.action = 'write';
    assert.equal((await pep.decide(alice(), write)).isPermit(), true);
    assert.equal(stub.count('/access/v1/evaluation'), 2);
    assert.equal(pep.onPolicyEvent({ pep: 'someone-else', changed: ['policies'] }), false);
    await pep.decide(alice(), read42());
    assert.equal(stub.count('/access/v1/evaluation'), 2);
    assert.equal(pep.onPolicyEvent({ pep: NAME, changed: ['policies'], sync_token: 't2' }), true);
    await pep.decide(alice(), read42());
    assert.equal(stub.count('/access/v1/evaluation'), 3);
    stub.script.evaluationDefault = { status: 200, value: { decision: false } };
    pep.onPolicyEvent({ pep: NAME });
    assert.equal((await pep.decide(alice(), read42())).isPermit(), false);
    assert.equal((await pep.decide(alice(), read42())).isPermit(), false);
    assert.equal(stub.count('/access/v1/evaluation'), 5);
    await stub.close();
  });

  it('start registers as embedded and the heartbeat reports', async () => {
    const stub = await Stub.start();
    const pep = Pep.create(config(stub, 'register'));
    await pep.start();
    const register = stub.seen('/xacml/pep/register');
    assert.equal(register.length, 1);
    const body = jsonOf(register[0]!);
    assert.equal(isObject(body) && body['kind'], 'embedded');
    assert.equal(isObject(body) && body['application'], APP);
    assert.equal(isObject(body) && body['mode'], 'central');
    assert.equal(isObject(body) && body['protocolVersion'], 1);
    assert.equal(isObject(body) && body['name'], NAME);
    assert.equal(formOf(stub.seen('/oauth2/token')[0]!, 'scope'), 'xacml:pep');
    assert.equal(pep.status().registered, true);
    assert.equal(await stub.wait(5000, () => stub.count('/xacml/pep/heartbeat') >= 1), true);
    const beat = jsonOf(stub.seen('/xacml/pep/heartbeat')[0]!);
    assert.equal(isObject(beat) && beat['kind'], 'embedded');
    assert.equal(isObject(beat) && beat['policyEvents'], 'none');
    assert.equal(isObject(beat) && typeof beat['decisions'], 'number');
    stub.script.heartbeatStatus = 404;
    assert.equal(await stub.wait(6000, () => stub.count('/xacml/pep/register') >= 2), true);
    await pep.stop();
    assert.equal(pep.status().running, false);
    await stub.close();
  });

  it('a registration the service refuses is retried and on the status', async () => {
    const stub = await Stub.start();
    stub.script.registerStatus = 403;
    const pep = Pep.create(config(stub, 'regfail'));
    await pep.start();
    assert.equal(pep.status().registered, false);
    assert.match(pep.status().lastError, /403/);
    await sleep(3500);
    const tries = stub.count('/xacml/pep/register');
    assert.ok(tries >= 2 && tries <= 3, `tries in 3.5s: ${tries}`);
    stub.script.registerStatus = 201;
    assert.equal(await stub.wait(6000, () => pep.status().registered), true);
    await pep.stop();
    await stub.close();
  });

  it('a changed key file drops the tokens and a bad one is refused at start', async () => {
    const stub = await Stub.start();
    const c = config(stub, 'rekey');
    const path = c.assertionKey;
    const pep = Pep.create(c);
    const before = pep.keyThumbprint();
    await pep.decide(alice(), read42());
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    await sleep(20);
    writeFileSync(path, privateKey.export({ type: 'pkcs8', format: 'pem' }));
    assert.equal(pep.reloadKey(), true);
    assert.notEqual(pep.keyThumbprint(), before);
    await pep.decide(alice(), read42());
    const grants = stub.seen('/oauth2/token');
    assert.equal(grants.length, 2);
    const jwk = proofHeader(grants[1]!);
    assert.equal(jwkThumbprint(isObject(jwk) && isObject(jwk['jwk']) ? jwk['jwk'] : {}), pep.keyThumbprint());
    assert.equal(pep.reloadKey(), false);
    const bad = keyFile('bad').replace(/key\.pem$/, 'not.pem');
    writeFileSync(bad, 'not a key');
    assert.throws(() => Pep.create(configWith(stub, bad)), (error: unknown) => {
      assert.equal(error instanceof Error && 'code' in error ? error.code : '', 'config');
      return true;
    });
    await stub.close();
  });

  it('a configuration from json runs and local is the default', async () => {
    const stub = await Stub.start();
    const section = { name: NAME, assertionKey: keyFile('json'), mode: 'central', permitCacheMs: 1000 };
    const c = fromJson(section, stub.base, APP);
    assert.equal((await Pep.create(c).decide(alice(), read42())).isPermit(), true);
    const read = fromJson({ name: NAME, assertionKey: keyFile('json-default') }, stub.base, APP);
    assert.equal(read.mode, 'local');
    assert.doesNotThrow(() => Pep.create(read));
    await stub.close();
  });

  it('advice in the answer context is handed as local hands it', async () => {
    const stub = await Stub.start();
    const pep = Pep.create(config(stub, 'advice'));
    stub.script.evaluations.push({
      status: 200,
      value: {
        decision: true,
        context: {
          xacml_decision: 'Permit',
          advice: [
            {
              id: 'urn:example:advice:banner',
              attributes: [
                { id: 'urn:example:text', value: 'be careful' },
                { id: 'urn:example:tag', value: 'a' },
                { id: 'urn:example:tag', value: 'b' },
                { id: 'urn:example:count', value: 3 },
              ],
            },
          ],
        },
      },
      headers: [],
    });
    const decision = await pep.decide(alice(), read42());
    assert.equal(decision.kind, 'Permit');
    assert.equal(decision.obligations.length, 0);
    assert.equal(decision.advice[0]?.id, 'urn:example:advice:banner');
    assert.equal(decision.advice[0]?.kind, 'urn:example:advice:banner');
    assert.equal(decision.advice[0]?.properties['urn:example:text'], 'be careful');
    assert.deepEqual(decision.advice[0]?.properties['urn:example:tag'], ['a', 'b']);
    assert.equal(decision.advice[0]?.properties['urn:example:count'], '3');
    await stub.close();
  });

  it('a failing service drops the cached permits', async () => {
    const stub = await Stub.start();
    const c = config(stub, 'cache-outage');
    c.permitCacheMs = 30_000;
    const pep = Pep.create(c);
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    assert.equal(stub.count('/access/v1/evaluation'), 1);
    stub.script.evaluationDefault = { status: 503, value: {} };
    const write = read42();
    write.action = 'write';
    const down = await pep.decide(alice(), write);
    assert.equal(down.kind, 'Unavailable');
    assert.equal(down.httpStatus(), 403);
    assert.equal(pep.status().permitCacheEntries, 0);
    const again = await pep.decide(alice(), read42());
    assert.equal(again.kind, 'Unavailable');
    assert.equal(stub.count('/access/v1/evaluation'), 3);
    stub.script.evaluationDefault = { status: 200, value: { decision: true } };
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    assert.equal(stub.count('/access/v1/evaluation'), 4);
    stub.script.heartbeatStatus = 503;
    await pep.start();
    const before = pep.status().heartbeatFailures;
    assert.equal(await stub.wait(10_000, () => pep.status().heartbeatFailures > before), true);
    assert.equal(pep.status().permitCacheEntries, 0);
    assert.equal((await pep.decide(alice(), read42())).isPermit(), true);
    assert.equal(stub.count('/access/v1/evaluation'), 5);
    await pep.stop();
    await stub.close();
  });
});

function configWith(stub: Stub, path: string) {
  const c = pepConfig(NAME, 'central', path, stub.base, APP);
  c.heartbeatIntervalMs = 1000;
  return c;
}
