// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { pepConfig } from '../src/config.ts';
import { Pep } from '../src/pep.ts';
import { APP, keyFile, NAME, sleep, Stub } from './support.ts';

function config(server: Stub, tag: string) {
  const c = pepConfig(NAME, 'local', keyFile(tag), server.base, APP);
  c.heartbeatIntervalMs = 1000;
  return c;
}

describe('lifecycle', { concurrency: 1 }, () => {
  it('a stop while start is still registering stops the loop start begins', async () => {
    const server = await Stub.start();
    server.script.registerDelayMs = 400;
    const pep = Pep.create(config(server, 'lc-stop'));
    try {
      const starting = pep.start();
      await sleep(50);
      assert.equal(server.count('/xacml/pep/register'), 1);
      await pep.stop();
      await starting;
      assert.equal(pep.status().running, false);
      const beats = server.count('/xacml/pep/heartbeat');
      await sleep(1500);
      assert.equal(server.count('/xacml/pep/heartbeat'), beats, 'the loop kept running after stop()');
      assert.equal(pep.status().running, false);
    } finally {
      await pep.stop();
      await server.close();
    }
  });

  it('two concurrent starts register once and run one loop', async () => {
    const server = await Stub.start();
    server.script.registerDelayMs = 200;
    const pep = Pep.create(config(server, 'lc-twice'));
    try {
      await Promise.all([pep.start(), pep.start()]);
      assert.equal(server.count('/xacml/pep/register'), 1);
      assert.equal(server.count('/xacml/pep/policies'), 1);
      assert.equal(pep.status().running, true);
      await pep.stop();
      assert.equal(pep.status().running, false);
      const beats = server.count('/xacml/pep/heartbeat');
      await sleep(1500);
      assert.equal(server.count('/xacml/pep/heartbeat'), beats, 'a second loop kept running after stop()');
    } finally {
      await pep.stop();
      await server.close();
    }
  });

  it('a start after a stop starts again', async () => {
    const server = await Stub.start();
    const pep = Pep.create(config(server, 'lc-again'));
    try {
      await pep.start();
      await pep.stop();
      await pep.start();
      assert.equal(pep.status().running, true);
      assert.equal(server.count('/xacml/pep/register'), 2);
    } finally {
      await pep.stop();
      await server.close();
    }
  });
});
