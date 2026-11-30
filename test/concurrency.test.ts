// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The concurrency suite: many decisions at once, a policy change or a failure
// while a decision is in flight, two pulls at once, and start/stop under
// concurrency. Node runs JavaScript on one thread, so the races here are
// interleavings at `await`: the stub holds chosen answers back to force the
// interleaving each test is about, rather than hoping a timer lands it.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { pepConfig, type PepConfig } from '../src/config.ts';
import type { Json } from '../src/json.ts';
import { isObject } from '../src/json.ts';
import { Pep } from '../src/pep.ts';
import { APP, jsonOf, keyFile, NAME, sleep, Stub, type Seen } from './support.ts';

function central(stub: Stub, tag: string, cacheMs: number, maxEntries?: number): PepConfig {
  const c = pepConfig(NAME, 'central', keyFile(tag), stub.base, APP);
  c.heartbeatIntervalMs = 1000;
  c.permitCacheMs = cacheMs;
  if (maxEntries !== undefined) c.permitCacheMaxEntries = maxEntries;
  return c;
}

function local(stub: Stub, tag: string): PepConfig {
  const c = pepConfig(NAME, 'local', keyFile(tag), stub.base, APP);
  c.heartbeatIntervalMs = 1000;
  return c;
}

function person(id: string) {
  return { kind: 'user', id, properties: {} as { [key: string]: Json } };
}

function reading(id: string) {
  return { action: 'read', resourceType: 'order', resourceId: id, actionProperties: {}, resourceProperties: {}, context: {} as { [key: string]: Json } };
}

function subjectOf(seen: Seen): string {
  const body = jsonOf(seen);
  const subject = isObject(body) ? body['subject'] : undefined;
  return isObject(subject) && typeof subject['id'] === 'string' ? subject['id'] : '';
}

/** A root policy that permits reading, or permits nothing. */
function readPolicy(readAllowed: boolean): Json {
  const rule = readAllowed
    ? '<Rule RuleId="read" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">' +
      '<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue>' +
      '<AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/>' +
      '</Match></AllOf></AnyOf></Target></Rule>'
    : '';
  return {
    name: 'orders',
    policyId: 'orders',
    kind: 'Policy',
    version: '1.0',
    combiningAlgId: 'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit',
    isRoot: true,
    description: '',
    document:
      '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" ' +
      `RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>${rule}</Policy>`,
  };
}

/** A gate a held answer waits on. */
function gate(): { wait: Promise<void>; open: () => void } {
  let open = (): void => undefined;
  const wait = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { wait, open };
}

describe('concurrency', { concurrency: 1 }, () => {
  it('concurrency: parallel decides for many subjects each get their own answer', async () => {
    const stub = await Stub.start();
    // Even-numbered people may read; odd-numbered may not. Each answer waits
    // a different few milliseconds, so the answers land out of order.
    stub.script.evaluate = (seen) => ({ status: 200, value: { decision: Number(subjectOf(seen).slice(1)) % 2 === 0 } });
    stub.script.hold = (seen) => (seen.path.endsWith('/access/v1/evaluation') ? sleep(Math.floor(Math.random() * 15)) : undefined);
    const pep = Pep.create(central(stub, 'conc-many', 60_000));
    try {
      const people = Array.from({ length: 32 }, (_, i) => `u${i}`);
      const items = ['a', 'b'];
      const rounds = 5;
      for (let round = 0; round < rounds; round++) {
        const asked = people.flatMap((id) => items.map((item) => ({ id, item })));
        const answers = await Promise.all(asked.map(({ id, item }) => pep.decide(person(id), reading(item))));
        answers.forEach((answer, i) => {
          const { id, item } = asked[i]!;
          const allowed = Number(id.slice(1)) % 2 === 0;
          assert.equal(answer.isPermit(), allowed, `round ${round}: ${id} reading ${item} got ${answer.kind}`);
        });
      }
      // A Deny is never cached, so each round asks again for every refused
      // pair; a Permit is asked for once. Any other count is an answer that
      // came from another subject's cache entry.
      const permitted = people.length / 2 * items.length;
      const refused = people.length / 2 * items.length;
      assert.equal(stub.count('/access/v1/evaluation'), permitted + refused * rounds);
      assert.equal(pep.status().permitCacheEntries, permitted);
      assert.equal(pep.status().permitCacheHits, permitted * (rounds - 1));
    } finally {
      await stub.close();
    }
  });

  it('concurrency: a Permit in flight across a pep-policies-changed event is not cached', async () => {
    const stub = await Stub.start();
    let allows = true;
    stub.script.evaluate = () => ({ status: 200, value: { decision: allows } });
    const slow = gate();
    let first = true;
    stub.script.hold = (seen) => {
      if (!seen.path.endsWith('/access/v1/evaluation') || !first) return undefined;
      first = false;
      return slow.wait;
    };
    const pep = Pep.create(central(stub, 'conc-stale-event', 60_000));
    try {
      // The service decides Permit under the old policy; the answer is slow.
      const inFlight = pep.decide(person('alice'), reading('42'));
      assert.equal(await stub.wait(2000, () => stub.count('/access/v1/evaluation') === 1), true);
      // The administrator revokes it, the event arrives, then the old answer.
      allows = false;
      assert.equal(pep.onPolicyEvent({ pep: NAME, changed: ['policies'] }), true);
      slow.open();
      assert.equal((await inFlight).kind, 'Permit');
      assert.equal(pep.status().permitCacheEntries, 0, 'the old Permit was cached after the event');
      const after = await pep.decide(person('alice'), reading('42'));
      assert.equal(after.kind, 'Deny', 'a Permit from before the policy change was served from the cache');
      assert.equal(stub.count('/access/v1/evaluation'), 2);
      assert.equal(pep.status().permitCacheHits, 0);
    } finally {
      await stub.close();
    }
  });

  it('concurrency: a Permit in flight across a service failure is not cached', async () => {
    const stub = await Stub.start();
    stub.script.evaluate = (seen): { status: number; value: Json } =>
      subjectOf(seen) === 'bob' ? { status: 503, value: { error: 'unavailable' } } : { status: 200, value: { decision: true } };
    const slow = gate();
    stub.script.hold = (seen) => (seen.path.endsWith('/access/v1/evaluation') && subjectOf(seen) === 'alice' ? slow.wait : undefined);
    const pep = Pep.create(central(stub, 'conc-stale-failure', 60_000));
    try {
      const inFlight = pep.decide(person('alice'), reading('42'));
      assert.equal(await stub.wait(2000, () => stub.count('/access/v1/evaluation') === 1), true);
      // Another decision finds the service failing: every cached Permit goes.
      assert.equal((await pep.decide(person('bob'), reading('42'))).kind, 'Unavailable');
      slow.open();
      assert.equal((await inFlight).kind, 'Permit');
      assert.equal(pep.status().permitCacheEntries, 0, 'a Permit from before the failure was cached after it');
      stub.script.hold = undefined;
      await pep.decide(person('alice'), reading('42'));
      assert.equal(stub.count('/access/v1/evaluation'), 3, 'alice was answered from a cache the failure had cleared');
    } finally {
      await stub.close();
    }
  });

  it('concurrency: policy events racing many decisions leave no Permit from before the last event', async () => {
    const stub = await Stub.start();
    let version = 0;
    // Each answer names the policy version it was made under.
    stub.script.evaluate = () => ({ status: 200, value: { decision: true, context: { advice: [{ id: `v${version}`, attributes: {} }] } } });
    stub.script.hold = (seen) => (seen.path.endsWith('/access/v1/evaluation') ? sleep(Math.floor(Math.random() * 20)) : undefined);
    const pep = Pep.create(central(stub, 'conc-events', 60_000));
    try {
      for (let round = 0; round < 10; round++) {
        const deciding = Array.from({ length: 16 }, (_, i) => pep.decide(person(`p${i}`), reading('1')));
        await sleep(5);
        version += 1;
        pep.onPolicyEvent({ pep: NAME });
        await Promise.all(deciding);
        // Everything cached now was answered after the last event began.
        const evaluations = stub.count('/access/v1/evaluation');
        const answers = await Promise.all(Array.from({ length: 16 }, (_, i) => pep.decide(person(`p${i}`), reading('1'))));
        const fresh = stub.count('/access/v1/evaluation') - evaluations;
        for (const answer of answers) {
          const advice = answer.kind === 'Permit' ? answer.advice.map((a) => a.id) : [];
          assert.deepEqual(advice, [`v${version}`], `round ${round}: a Permit made under an older policy was served`);
        }
        assert.ok(fresh <= 16);
      }
    } finally {
      await stub.close();
    }
  });

  it('concurrency: the Permit cache holds permitCacheMaxEntries under concurrent inserts and keeps LRU order', async () => {
    const stub = await Stub.start();
    stub.script.hold = (seen) => (seen.path.endsWith('/access/v1/evaluation') ? sleep(Math.floor(Math.random() * 10)) : undefined);
    const pep = Pep.create(central(stub, 'conc-bound', 60_000, 64));
    try {
      await pep.decide(person('alice'), reading('hot'));
      for (let batch = 0; batch < 10; batch++) {
        await Promise.all(Array.from({ length: 30 }, (_, i) => pep.decide(person(`p${i % 3}`), reading(`r${batch}-${i}`))));
        // Kept in use, so kept.
        await pep.decide(person('alice'), reading('hot'));
        assert.ok(pep.status().permitCacheEntries <= 64, `${pep.status().permitCacheEntries} entries`);
      }
      assert.equal(pep.status().permitCacheEntries, 64);
      const asked = stub.count('/access/v1/evaluation');
      await pep.decide(person('alice'), reading('hot'));
      assert.equal(stub.count('/access/v1/evaluation'), asked, 'the entry in use was evicted');
      // The most recently inserted are kept; the least recently used went.
      await pep.decide(person('p0'), reading('r9-27'));
      assert.equal(stub.count('/access/v1/evaluation'), asked, 'a recent entry was evicted');
      await pep.decide(person('p0'), reading('r0-0'));
      assert.equal(stub.count('/access/v1/evaluation'), asked + 1, 'the least recently used entry was kept');
      assert.equal(pep.status().permitCacheEntries, 64);
    } finally {
      await stub.close();
    }
  });

  it('concurrency: expired Permits are not served, and are dropped at an insert and by the loop', async () => {
    const stub = await Stub.start();
    const pep = Pep.create(central(stub, 'conc-expiry', 200, 64));
    try {
      await Promise.all(Array.from({ length: 8 }, (_, i) => pep.decide(person('alice'), reading(`s${i}`))));
      assert.equal(pep.status().permitCacheEntries, 8);
      await sleep(250);
      // Read: an expired entry is asked again, not served.
      await pep.decide(person('alice'), reading('s0'));
      assert.equal(stub.count('/access/v1/evaluation'), 9);
      assert.equal(pep.status().permitCacheHits, 0);
      // Insert: the expired entries at the old end go with it.
      assert.equal(pep.status().permitCacheEntries, 1);
      await sleep(250);
      // The loop: every expired entry goes on its next tick.
      await pep.start();
      assert.equal(pep.status().permitCacheEntries, 1);
      assert.equal(await stub.wait(3000, () => pep.status().permitCacheEntries === 0), true, 'the loop did not sweep');
    } finally {
      await pep.stop();
      await stub.close();
    }
  });

  it('concurrency: a pull racing another never installs the older catalogue (central)', async () => {
    const stub = await Stub.start();
    stub.script.catalogueToken = 'c1';
    stub.script.catalogueRows = [{ object: 'subject', property: 'acr', attributeId: 'urn:example:acr' }];
    const slow = gate();
    let first = true;
    stub.script.hold = (seen) => {
      if (!seen.path.endsWith('/xacml/pep/authzen-catalogue') || !first) return undefined;
      first = false;
      return slow.wait;
    };
    const pep = Pep.create(central(stub, 'conc-pull-central', 0));
    try {
      const older = pep.pullNow();
      assert.equal(await stub.wait(2000, () => stub.count('/xacml/pep/authzen-catalogue') === 1), true);
      // The catalogue changes while the first pull's answer is on the wire.
      stub.script.catalogueToken = 'c2';
      stub.script.catalogueRows = [{ object: 'subject', property: 'email', attributeId: 'urn:example:email' }];
      const newer = pep.pullNow();
      await sleep(100);
      slow.open();
      await Promise.all([older, newer]);
      assert.equal(pep.status().catalogueToken, 'c2', 'the older catalogue was installed over the newer');
      const subject = person('alice');
      subject.properties['email'] = 'alice@example.com';
      subject.properties['acr'] = 'mfa';
      await pep.decide(subject, reading('42'));
      const body = jsonOf(stub.seen('/access/v1/evaluation')[0]!);
      const sent = isObject(body) && isObject(body['subject']) ? body['subject']['properties'] : undefined;
      assert.deepEqual(sent, { email: 'alice@example.com' });
    } finally {
      await stub.close();
    }
  });

  it('concurrency: a pull racing another never installs the older policy (local)', async () => {
    const stub = await Stub.start();
    stub.script.policyToken = 'p1';
    stub.script.policies = [readPolicy(true)];
    const slow = gate();
    let first = true;
    stub.script.hold = (seen) => {
      if (!seen.path.endsWith('/xacml/pep/policies') || !first) return undefined;
      first = false;
      return slow.wait;
    };
    const pep = Pep.create(local(stub, 'conc-pull-local'));
    try {
      const older = pep.pullNow();
      assert.equal(await stub.wait(2000, () => stub.count('/xacml/pep/policies') === 1), true);
      // The administrator withdraws reading while the first answer is held.
      stub.script.policyToken = 'p2';
      stub.script.policies = [readPolicy(false)];
      const newer = pep.pullNow();
      await sleep(100);
      slow.open();
      await Promise.all([older, newer]);
      assert.equal(pep.status().syncToken, 'p2', 'the older policy was installed over the newer');
      assert.equal((await pep.decide(person('alice'), reading('42'))).kind, 'Deny');
      // Many pulls at once, with the token moving under them, end on the last.
      for (let round = 0; round < 5; round++) {
        stub.script.hold = (seen) => (seen.path.endsWith('/xacml/pep/policies') ? sleep(Math.floor(Math.random() * 20)) : undefined);
        const pulls: Promise<void>[] = [];
        for (let i = 0; i < 8; i++) {
          stub.script.policyToken = `q${round}-${i}`;
          pulls.push(pep.pullNow());
          await sleep(2);
        }
        await Promise.all(pulls);
        assert.equal(pep.status().syncToken, `q${round}-7`);
      }
    } finally {
      await stub.close();
    }
  });

  it('concurrency: a start called while a stop waits on the loop starts one loop again', async () => {
    const stub = await Stub.start();
    const pep = Pep.create(local(stub, 'conc-restart'));
    try {
      await pep.start();
      // Hold the loop's next heartbeat, so the stop below waits on the loop.
      const slow = gate();
      stub.script.hold = (seen) => (seen.path.endsWith('/xacml/pep/heartbeat') ? slow.wait : undefined);
      const beats = stub.count('/xacml/pep/heartbeat');
      assert.equal(await stub.wait(3000, () => stub.count('/xacml/pep/heartbeat') > beats), true);
      const stopping = pep.stop();
      const starting = pep.start();
      slow.open();
      stub.script.hold = undefined;
      await Promise.all([stopping, starting]);
      assert.equal(pep.status().running, true, 'the start called during the stop was lost');
      assert.equal(stub.count('/xacml/pep/register'), 2);
      await pep.stop();
      assert.equal(pep.status().running, false);
      const after = stub.count('/xacml/pep/heartbeat');
      await sleep(1500);
      assert.equal(stub.count('/xacml/pep/heartbeat'), after, 'a loop kept running after the last stop');
    } finally {
      await pep.stop();
      await stub.close();
    }
  });

  it('concurrency: starts and stops called together end in the state of the last call, with one loop', async () => {
    const stub = await Stub.start();
    stub.script.registerDelayMs = 20;
    const pep = Pep.create(local(stub, 'conc-storm'));
    try {
      for (let round = 0; round < 8; round++) {
        const calls = Array.from({ length: 6 }, () => (Math.random() < 0.5 ? 'start' : 'stop'));
        await Promise.all(calls.map((call) => (call === 'start' ? pep.start() : pep.stop())));
        assert.equal(pep.status().running, calls[calls.length - 1] === 'start', `round ${round}: ${calls.join(',')}`);
      }
      await pep.stop();
      const after = stub.count('/xacml/pep/heartbeat');
      await sleep(1500);
      assert.equal(stub.count('/xacml/pep/heartbeat'), after, 'a loop kept running after the last stop');
      // A policy event while stopped wakes nothing and is safe.
      assert.equal(pep.onPolicyEvent({ pep: NAME }), true);
    } finally {
      await pep.stop();
      await stub.close();
    }
  });
});
