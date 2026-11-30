// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it } from 'node:test';
import type { Catalogue } from '../src/authzen.ts';
import { pepConfig } from '../src/config.ts';
import type { Credential } from '../src/credential.ts';
import { evaluationBody } from '../src/decision.ts';
import { Client } from '../src/http.ts';
import { decideLocal, type Held } from '../src/local.ts';
import { Pep } from '../src/pep.ts';
import { APP, keyFile, NAME, Stub } from './support.ts';

/** A server that sends its headers at once and then one byte every 50 ms, for ever. */
async function dripping(): Promise<{ base: string; close: () => Promise<void> }> {
  const timers = new Set<NodeJS.Timeout>();
  const server = http.createServer((req, res) => {
    req.resume();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.write('{');
    const timer = setInterval(() => res.write(' '), 50);
    timers.add(timer);
    res.on('close', () => {
      clearInterval(timer);
      timers.delete(timer);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    base: `http://127.0.0.1:${port}`,
    close: async () => {
      for (const timer of timers) clearInterval(timer);
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

describe('faults', { concurrency: 1 }, () => {
  it('a server that drips its answer is cut off at the deadline', { timeout: 10_000 }, async () => {
    const server = await dripping();
    try {
      const client = Client.create('', 300);
      const began = Date.now();
      await assert.rejects(client.send('GET', `${server.base}/slow`, [], undefined), /within 300 ms/);
      const took = Date.now() - began;
      assert.ok(took < 2000, `the request took ${took} ms`);
    } finally {
      await server.close();
    }
  });

  it('a dripping PDP is Unavailable in central mode, promptly', { timeout: 10_000 }, async () => {
    const stub = await Stub.start();
    const drip = await dripping();
    try {
      const c = pepConfig(NAME, 'central', keyFile('f-drip'), `${drip.base}/realm/r1`, APP);
      c.timeoutMs = 300;
      const pep = Pep.create(c);
      const began = Date.now();
      const decision = await pep.decide(
        { kind: 'user', id: 'alice', properties: {} },
        { action: 'read', resourceType: 'order', resourceId: '42', actionProperties: {}, resourceProperties: {}, context: {} },
      );
      const took = Date.now() - began;
      assert.equal(decision.kind, 'Unavailable');
      assert.ok(took < 3000, `the decision took ${took} ms`);
    } finally {
      await drip.close();
      await stub.close();
    }
  });

  it('a fault while mapping an evaluation is rethrown, never a Deny', async () => {
    const broken = { rows: {}, obligationsProfile: false, fgaApplications: [] } as unknown as Catalogue;
    const held = { catalogue: broken, subjectDesignators: [] } as unknown as Held;
    const body = evaluationBody(
      { kind: 'user', id: 'alice', properties: { acr: 'x' } },
      { action: 'read', resourceType: 'order', resourceId: '42', actionProperties: {}, resourceProperties: {}, context: {} },
      APP,
      [],
    );
    const trusted = { realm: 'r1', caller: NAME, application: APP, fga: false };
    await assert.rejects(
      decideLocal(undefined as unknown as Credential, 'http://127.0.0.1:1', held, body, trusted, 'alice', false, 0),
      TypeError,
    );
  });

  it('a refusal while mapping is still a Deny', async () => {
    const catalogue: Catalogue = { rows: [], obligationsProfile: false, fgaApplications: [] };
    const held = { catalogue, subjectDesignators: [] } as unknown as Held;
    const body = evaluationBody(
      { kind: 'user', id: 'alice', properties: {} },
      { action: 'read', resourceType: 'order', resourceId: '42', actionProperties: {}, resourceProperties: {}, context: {} },
      'someone-else',
      [],
    );
    const trusted = { realm: 'r1', caller: NAME, application: APP, fga: false };
    const made = await decideLocal(undefined as unknown as Credential, 'http://127.0.0.1:1', held, body, trusted, 'alice', false, 0);
    assert.equal(made.decision.kind, 'Deny');
    assert.match(made.decision.why, /refused \(STS-AUTHZEN-0025\)/);
  });
});
