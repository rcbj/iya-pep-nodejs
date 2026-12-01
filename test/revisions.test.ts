// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Policy revisions (iya-sts #2352): local mode never installs an older set,
// keeps each document's highest revision, follows Policy-Revision on a 304,
// reports policyRevision, and keeps its set through a 503.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { pepConfig } from '../src/config.ts';
import { Credential } from '../src/credential.ts';
import type { Subject } from '../src/decision.ts';
import { Client } from '../src/http.ts';
import type { Json } from '../src/json.ts';
import { fetchPull, RESTORE_AGREEMENTS, settle, type Held } from '../src/local.ts';
import { Pep } from '../src/pep.ts';
import { APP, headerOf, jsonOf, keyFile, NAME, policyAnswer, revised, sleep, Stub, type Seen } from './support.ts';

const STRING = 'http://www.w3.org/2001/XMLSchema#string';
const ACTION = 'urn:oasis:names:tc:xacml:3.0:attribute-category:action';

function actionIs(name: string): string {
  return `<Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="${STRING}">${name}</AttributeValue><AttributeDesignator Category="${ACTION}" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="${STRING}" MustBePresent="false"/></Match></AllOf></AnyOf></Target>`;
}

function policy(policyId: string, isRoot: boolean, permits: string[]): { [key: string]: Json } {
  const rules = permits.map((action) => `<Rule RuleId="${action}" Effect="Permit">${actionIs(action)}</Rule>`).join('');
  return {
    name: policyId,
    policyId,
    kind: 'Policy',
    version: '1.0',
    combiningAlgId: 'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit',
    isRoot,
    description: '',
    document: `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="${policyId}" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>${rules}</Policy>`,
  };
}

/** The bound application's root policy; `read` is permitted when `readAllowed`. */
function orders(readAllowed: boolean): { [key: string]: Json } {
  return policy('orders', true, readAllowed ? ['read', 'list'] : ['list']);
}

async function stub(token: string, readAllowed: boolean, revision: number | undefined): Promise<Stub> {
  const started = await Stub.start();
  hold(started, token, readAllowed, revision);
  started.script.catalogueRows = [{ object: 'subject', property: 'acr', attributeId: 'urn:example:acr' }];
  return started;
}

function hold(server: Stub, token: string, readAllowed: boolean, revision: number | undefined): void {
  server.script.policies = [revision === undefined ? orders(readAllowed) : revised(orders(readAllowed), revision)];
  server.script.policyToken = token;
  server.script.policyRevision = revision;
}

function config(server: Stub, tag: string) {
  const c = pepConfig(NAME, 'local', keyFile(tag), server.base, APP);
  c.heartbeatIntervalMs = 1000;
  return c;
}

const alice: Subject = { kind: 'user', id: 'alice', properties: {} };
const read = { action: 'read', resourceType: 'order', resourceId: '42', actionProperties: {}, resourceProperties: {}, context: {} };

async function permitsRead(pep: Pep): Promise<boolean> {
  return (await pep.decide(alice, read)).isPermit();
}

/** Collects the warnings the PEP emits while `body` runs. */
async function warnings(body: () => Promise<void>): Promise<string[]> {
  const seen: string[] = [];
  const listener = (warning: Error & { code?: string }): void => {
    if (warning.code === 'IYA_PEP_POLICY_REVISION') seen.push(warning.message);
  };
  process.on('warning', listener);
  try {
    await body();
    // A warning is delivered on a later tick.
    await sleep(20);
  } finally {
    process.off('warning', listener);
  }
  return seen;
}

/** A shuffle that is the same every run. */
function shuffled<T>(items: T[], seed: number): T[] {
  const out = [...items];
  let state = seed;
  for (let i = out.length - 1; i > 0; i--) {
    state = (state * 1103515245 + 12345) % 2147483648;
    const j = state % (i + 1);
    [out[i], out[j]] = [out[j]!, out[i]!];
  }
  return out;
}

describe('policy revisions', { concurrency: 1 }, () => {
  it('an older revision after a newer one is refused and the held set kept', async () => {
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-older'));
    await pep.pullNow();
    assert.equal(pep.status().policyRevision, 5);
    assert.equal(await permitsRead(pep), true);
    // A node that lags answers revision 4 under another token.
    server.script.policyAnswers.push(policyAnswer('p4', [revised(orders(false), 4)], 4));
    const warned = await warnings(() => pep.pullNow());
    const status = pep.status();
    assert.equal(status.policyRevision, 5);
    assert.equal(status.syncToken, 'p5');
    assert.equal(status.pullFailures, 0);
    assert.equal(status.lastError, '');
    assert.equal(await permitsRead(pep), true);
    assert.equal(warned.length, 1);
    assert.match(warned[0]!, /older policy set/);
    await server.close();
  });

  it('an equal revision under another token is installed and adopts the token', async () => {
    // The service moves the token without a new revision for a description
    // change or an orphan mark: refusing it would strand the PEP on a stale token.
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-equal'));
    await pep.pullNow();
    hold(server, 'p5-described', true, 5);
    const warned = await warnings(() => pep.pullNow());
    const status = pep.status();
    assert.equal(status.syncToken, 'p5-described');
    assert.equal(status.policyRevision, 5);
    assert.equal(status.pullsChanged, 2);
    assert.deepEqual(warned, []);
    assert.equal(await permitsRead(pep), true);
    await pep.pullNow();
    assert.equal(headerOf(server.seen('/xacml/pep/policies').at(-1)!, 'If-None-Match'), '"p5-described"');
    await server.close();
  });

  it('an older revision is warned once', async () => {
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-once'));
    await pep.pullNow();
    // Fewer than RESTORE_AGREEMENTS, which would adopt it.
    for (let i = 0; i < RESTORE_AGREEMENTS - 1; i++) {
      server.script.policyAnswers.push(policyAnswer('p4', [revised(orders(false), 4)], 4));
    }
    const warned = await warnings(async () => {
      for (let i = 0; i < RESTORE_AGREEMENTS - 1; i++) await pep.pullNow();
    });
    assert.equal(pep.status().syncToken, 'p5');
    assert.equal(warned.filter((message) => /older policy set/.test(message)).length, 1);
    await server.close();
  });

  it('a newer revision is installed', async () => {
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-newer'));
    await pep.pullNow();
    hold(server, 'p6', false, 6);
    await pep.pullNow();
    assert.equal(pep.status().policyRevision, 6);
    assert.equal(pep.status().syncToken, 'p6');
    assert.equal(await permitsRead(pep), false);
    await server.close();
  });

  it('a 304 with a higher Policy-Revision raises the held one, and a lower one does not lower it', async () => {
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-304'));
    await pep.pullNow();
    server.script.policyRevision = 9;
    await pep.pullNow();
    assert.equal(headerOf(server.seen('/xacml/pep/policies').at(-1)!, 'If-None-Match'), '"p5"');
    assert.equal(pep.status().policyRevision, 9);
    assert.equal(pep.status().syncToken, 'p5');
    assert.equal(pep.status().pullsChanged, 1);
    server.script.policyAnswers.push({ status: 304, value: null, headers: [['ETag', '"p5"'], ['Policy-Revision', '7']] });
    await pep.pullNow();
    assert.equal(pep.status().policyRevision, 9);
    // A set at a revision between the two is now older than the one held.
    server.script.policyAnswers.push(policyAnswer('p8', [revised(orders(false), 8)], 8));
    await warnings(() => pep.pullNow());
    assert.equal(pep.status().syncToken, 'p5');
    assert.equal(await permitsRead(pep), true);
    await server.close();
  });

  it('each document keeps its highest revision', async () => {
    const server = await stub('p10', true, 10);
    const pep = Pep.create(config(server, 'rev-document'));
    await pep.pullNow();
    assert.equal(await permitsRead(pep), true);
    // A newer set whose copy of "orders" is older than the one held: the
    // held copy is kept, the other document is taken.
    const other = policy('other', false, ['who']);
    server.script.policyAnswers.push(policyAnswer('p11', [revised(orders(false), 9), revised(other, 11)], 11));
    await pep.pullNow();
    let status = pep.status();
    assert.equal(status.policyRevision, 11);
    assert.equal(status.syncToken, 'p11');
    assert.equal(status.policyCount, 2);
    assert.equal(await permitsRead(pep), true);
    // A newer copy of "orders" is taken.
    server.script.policyAnswers.push(policyAnswer('p12', [revised(orders(false), 12), revised(other, 11)], 12));
    await pep.pullNow();
    status = pep.status();
    assert.equal(status.policyRevision, 12);
    assert.equal(await permitsRead(pep), false);
    await server.close();
  });

  it('a server without revisions is followed by its token, as before', async () => {
    const server = await stub('p1', true, undefined);
    const pep = Pep.create(config(server, 'rev-none'));
    await pep.start();
    try {
      assert.equal(await server.wait(5000, () => server.count('/xacml/pep/heartbeat') >= 1), true);
      assert.equal(pep.status().policyRevision, undefined);
      assert.equal(await permitsRead(pep), true);
      const beat = jsonOf(server.seen('/xacml/pep/heartbeat').at(-1)!) as { [key: string]: Json };
      assert.ok('policyRevision' in beat);
      assert.equal(beat['policyRevision'], null);
      hold(server, 'p0', false, undefined);
      await pep.pullNow();
      assert.equal(pep.status().syncToken, 'p0');
      assert.equal(pep.status().policyRevision, undefined);
      assert.equal(await permitsRead(pep), false);
      await pep.pullNow();
      assert.equal(headerOf(server.seen('/xacml/pep/policies').at(-1)!, 'If-None-Match'), '"p0"');
    } finally {
      await pep.stop();
      await server.close();
    }
  });

  it('the heartbeat reports the held revision', async () => {
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-beat'));
    await pep.start();
    try {
      assert.equal(await server.wait(5000, () => server.count('/xacml/pep/heartbeat') >= 1), true);
      assert.equal((jsonOf(server.seen('/xacml/pep/heartbeat').at(-1)!) as { [key: string]: Json })['policyRevision'], 5);
      server.script.policyRevision = 6;
      await pep.pullNow();
      assert.equal(
        await server.wait(5000, () => {
          const last = jsonOf(server.seen('/xacml/pep/heartbeat').at(-1)!) as { [key: string]: Json };
          return last['policyRevision'] === 6;
        }),
        true,
      );
    } finally {
      await pep.stop();
      await server.close();
    }
  });

  it('a 503 with Retry-After keeps the held set and the worker pulls again soon', async () => {
    const server = await stub('p5', true, 5);
    const c = config(server, 'rev-503');
    c.pollIntervalMs = 600_000;
    const pep = Pep.create(c);
    await pep.pullNow();
    const unavailable = {
      status: 503,
      value: { error: 'temporarily_unavailable', error_description: 'the revision is being assigned' },
      headers: [['Retry-After', '1']] as [string, string][],
    };
    server.script.policyAnswers.push(unavailable);
    await pep.pullNow();
    const status = pep.status();
    assert.equal(status.syncToken, 'p5');
    assert.equal(status.policyRevision, 5);
    assert.equal(status.pullFailures, 0);
    assert.equal(status.lastError, '');
    assert.equal(await permitsRead(pep), true);
    // Started, the worker asks again after Retry-After rather than at the
    // ten-minute poll.
    server.script.policyAnswers.push(unavailable);
    hold(server, 'p6', false, 6);
    await pep.start();
    try {
      assert.equal(await server.wait(6000, () => pep.status().policyRevision === 6), true);
      assert.equal(await permitsRead(pep), false);
    } finally {
      await pep.stop();
      await server.close();
    }
  });

  // -- the service going back: a restore, a memory store restarting --------

  it('a restored lower revision is refused, then adopted after K agreeing answers', async () => {
    // A database restored from a backup answers an older set under its own
    // token at every poll. Local mode refuses it RESTORE_AGREEMENTS - 1
    // times, then takes it: the held set, token and revision are the server's.
    assert.equal(RESTORE_AGREEMENTS, 3);
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-restore'));
    await pep.pullNow();
    assert.equal(await permitsRead(pep), true);
    hold(server, 'p2', false, 2);
    const warned = await warnings(async () => {
      for (let i = 0; i < RESTORE_AGREEMENTS - 1; i++) {
        await pep.pullNow();
        const status = pep.status();
        assert.equal(status.policyRevision, 5);
        assert.equal(status.syncToken, 'p5');
        assert.equal(status.pullFailures, 0);
        assert.equal(await permitsRead(pep), true);
      }
      await pep.pullNow();
    });
    const status = pep.status();
    assert.equal(status.policyRevision, 2);
    assert.equal(status.syncToken, 'p2');
    assert.equal(status.lastError, '');
    assert.equal(await permitsRead(pep), false);
    assert.equal(warned.filter((message) => /older policy set/.test(message)).length, 1);
    assert.equal(warned.filter((message) => /went back to policy revision 2/.test(message)).length, 1);
    // From here the server's numbering is followed as usual.
    await pep.pullNow();
    assert.equal(headerOf(server.seen('/xacml/pep/policies').at(-1)!, 'If-None-Match'), '"p2"');
    hold(server, 'p3', true, 3);
    await pep.pullNow();
    assert.equal(pep.status().policyRevision, 3);
    assert.equal(await permitsRead(pep), true);
    await server.close();
  });

  it('the first pull is a full pull and installs whatever revision the server holds', async () => {
    // A full pull (no sync token sent) is authoritative. This package's only
    // full pull is the first, so a PEP started against a restored server
    // holds the restored revision at once.
    const server = await stub('p2', false, 2);
    const pep = Pep.create(config(server, 'rev-full'));
    await pep.pullNow();
    assert.equal(headerOf(server.seen('/xacml/pep/policies').at(-1)!, 'If-None-Match'), undefined);
    assert.equal(pep.status().policyRevision, 2);
    assert.equal(pep.status().syncToken, 'p2');
    assert.equal(await permitsRead(pep), false);
    await server.close();
  });

  it('a single stale answer between newer ones is still refused', async () => {
    // The race guard holds: answers that go back but do not agree with each
    // other, or that a newer answer interrupts, never reach the count.
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-stale'));
    await pep.pullNow();
    const three = () => policyAnswer('p3', [revised(orders(false), 3)], 3);
    const stale = [
      three(),
      three(),
      // A newer answer ends the run.
      policyAnswer('p7', [revised(orders(true), 7)], 7),
      three(),
      three(),
      // The same revision under another token is another run.
      policyAnswer('p3b', [revised(orders(false), 3)], 3),
      three(),
      // So is another lower revision.
      policyAnswer('p4', [revised(orders(false), 4)], 4),
      three(),
      three(),
    ];
    server.script.policyAnswers.push(...stale);
    await warnings(async () => {
      for (let i = 0; i < stale.length; i++) {
        await pep.pullNow();
        if (i >= 2) {
          assert.equal(pep.status().policyRevision, 7, `answer ${i}`);
          assert.equal(pep.status().syncToken, 'p7', `answer ${i}`);
        }
        assert.equal(await permitsRead(pep), true, `answer ${i}`);
      }
    });
    await server.close();
  });

  it('a 304 with a lower Policy-Revision lowers the held one only after K', async () => {
    // A memory-store server restarted with the same policies: the token is
    // the same, so every poll is a 304, now at a lower Policy-Revision.
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-304-lower'));
    await pep.pullNow();
    server.script.policyRevision = 2;
    const warned = await warnings(async () => {
      for (let i = 0; i < RESTORE_AGREEMENTS - 1; i++) {
        await pep.pullNow();
        assert.equal(pep.status().policyRevision, 5);
      }
      await pep.pullNow();
    });
    assert.equal(pep.status().policyRevision, 2);
    assert.equal(pep.status().syncToken, 'p5');
    assert.equal(pep.status().pullsChanged, 1);
    assert.equal(await permitsRead(pep), true);
    assert.equal(warned.filter((message) => /304 at policy revision 2/.test(message)).length, 1);
    assert.equal(warned.filter((message) => /went back to policy revision 2/.test(message)).length, 1);
    // The documents' old numbers are forgotten with the old numbering: the
    // next change, at revision 3, is taken whole.
    hold(server, 'p3', false, 3);
    await pep.pullNow();
    assert.equal(pep.status().policyRevision, 3);
    assert.equal(await permitsRead(pep), false);
    await server.close();
  });

  it('a 304 at the held revision ends a run of lower ones', async () => {
    const server = await stub('p5', true, 5);
    const pep = Pep.create(config(server, 'rev-304-run'));
    await pep.pullNow();
    const lower = { status: 304, value: null, headers: [['ETag', '"p5"'], ['Policy-Revision', '2']] as [string, string][] };
    const level = { status: 304, value: null, headers: [['ETag', '"p5"'], ['Policy-Revision', '5']] as [string, string][] };
    server.script.policyAnswers.push(lower, lower, level, lower, lower);
    await warnings(async () => {
      for (let i = 0; i < 5; i++) {
        await pep.pullNow();
        assert.equal(pep.status().policyRevision, 5, `answer ${i}`);
      }
    });
    await server.close();
  });

  it('a server numbering only documents is followed back after K agreeing answers', async () => {
    // Per-document revisions are checked without a top-level one: an older
    // copy is kept, and the held token with it so the question is asked
    // again, until RESTORE_AGREEMENTS answers agree that the server went back.
    const server = await stub('p0', true, undefined);
    server.script.policyAnswers.push(policyAnswer('p5', [revised(orders(true), 5)], undefined));
    const pep = Pep.create(config(server, 'rev-documents-back'));
    await pep.pullNow();
    assert.equal(pep.status().policyRevision, undefined);
    assert.equal(await permitsRead(pep), true);
    for (let i = 0; i < RESTORE_AGREEMENTS; i++) {
      server.script.policyAnswers.push(policyAnswer('p2', [revised(orders(false), 2)], undefined));
    }
    await warnings(async () => {
      for (let i = 0; i < RESTORE_AGREEMENTS - 1; i++) {
        await pep.pullNow();
        assert.equal(pep.status().syncToken, 'p5');
        assert.equal(await permitsRead(pep), true);
      }
      assert.equal(headerOf(server.seen('/xacml/pep/policies').at(-1)!, 'If-None-Match'), '"p5"');
      await pep.pullNow();
    });
    assert.equal(pep.status().syncToken, 'p2');
    assert.equal(await permitsRead(pep), false);
    await server.close();
  });

  // -- concurrency ---------------------------------------------------------

  it('concurrency: two pulls in flight, answered revisions N and N-1 out of order, end on N', async () => {
    // fetchPull and settle are the two halves of the PEP's own pull: the
    // answer is weighed against what is held when it ARRIVES. Two fetches
    // start together against the same held set, the stub holds both answers
    // and releases them in a random order, and each is settled and
    // installed as it arrives, with no await between the two steps.
    const server = await stub('p1', true, 1);
    const c = config(server, 'rev-inflight');
    const credential = Credential.create(c, Client.create('', c.timeoutMs));
    let held: Held | undefined = (await (async () => settle(await fetchPull(credential, server.base, NAME, undefined), undefined))()).fresh;
    assert.equal(held?.revision, 1);
    for (let round = 0; round < 40; round++) {
      const newest = 2 * round + 3;
      const releases: (() => void)[] = [];
      let arrived = 0;
      let bothArrived: () => void = () => undefined;
      const gate = new Promise<void>((resolve) => {
        bothArrived = resolve;
      });
      server.script.hold = (seen: Seen) => {
        if (!seen.path.endsWith('/xacml/pep/policies')) return undefined;
        arrived += 1;
        if (arrived === 2) bothArrived();
        return new Promise<void>((resolve) => releases.push(resolve));
      };
      const answers = [
        policyAnswer(`p${newest}`, [revised(orders(round % 2 === 0), newest)], newest),
        policyAnswer(`p${newest - 1}`, [revised(orders(round % 2 === 1), newest - 1)], newest - 1),
      ];
      server.script.policyAnswers.push(...shuffled(answers, round + 1));
      const asked = held;
      const both = [0, 1].map(async () => {
        const fetched = await fetchPull(credential, server.base, NAME, asked);
        const weighed = settle(fetched, held);
        if (weighed.fresh) held = weighed.fresh;
      });
      await gate;
      server.script.hold = undefined;
      // Release in a random order, so the older answer arrives second about
      // half the time.
      const order = shuffled([0, 1], round + 101);
      releases[order[0]!]!();
      await sleep(5);
      releases[order[1]!]!();
      await Promise.all(both);
      assert.equal(held?.revision, newest, `round ${round}`);
      assert.equal(held?.policyToken, `p${newest}`, `round ${round}`);
    }
    await server.close();
  });

  it('concurrency: barrier-started pullNow calls answered N and N-1 in either order always end on N', async () => {
    const server = await stub('p1', true, 1);
    const pep = Pep.create(config(server, 'rev-race'));
    await pep.pullNow();
    for (let round = 0; round < 60; round++) {
      const newest = 2 * round + 3;
      const answers = [
        policyAnswer(`p${newest}`, [revised(orders(round % 2 === 0), newest)], newest),
        policyAnswer(`p${newest - 1}`, [revised(orders(round % 2 === 1), newest - 1)], newest - 1),
      ];
      server.script.policyAnswers.push(...shuffled(answers, round + 7));
      let open: () => void = () => undefined;
      const barrier = new Promise<void>((resolve) => {
        open = resolve;
      });
      const racing = [0, 1].map(async () => {
        await barrier;
        await pep.pullNow();
      });
      open();
      await warnings(async () => {
        await Promise.all(racing);
      });
      const status = pep.status();
      assert.equal(status.policyRevision, newest, `round ${round}`);
      assert.equal(status.syncToken, `p${newest}`, `round ${round}`);
      assert.equal(await permitsRead(pep), round % 2 === 0, `round ${round}`);
    }
    await server.close();
  });

  it('concurrency: many pulls and decides at once never take the revision backwards', async () => {
    const server = await stub('p1', true, 1);
    const pep = Pep.create(config(server, 'rev-many'));
    await pep.pullNow();
    const order = shuffled(Array.from({ length: 64 }, (_, i) => i + 2), 2352);
    for (const revision of order) {
      server.script.policyAnswers.push(policyAnswer(`p${revision}`, [revised(orders(revision % 2 === 0), revision)], revision));
    }
    // Answers come back after a random delay, so they resolve out of the
    // order they were asked in.
    let state = 11;
    server.script.hold = () => {
      state = (state * 1103515245 + 12345) % 2147483648;
      return sleep(state % 7);
    };
    let open: () => void = () => undefined;
    const barrier = new Promise<void>((resolve) => {
      open = resolve;
    });
    const seen: number[][] = Array.from({ length: 8 }, () => []);
    const pullers = seen.map(async (mine) => {
      await barrier;
      for (let i = 0; i < 8; i++) {
        await pep.pullNow();
        mine.push(pep.status().policyRevision!);
      }
    });
    const deciders = Array.from({ length: 8 }, async () => {
      await barrier;
      for (let i = 0; i < 30; i++) await pep.decide(alice, read);
    });
    open();
    await warnings(async () => {
      await Promise.all([...pullers, ...deciders]);
    });
    server.script.hold = undefined;
    for (const mine of seen) assert.deepEqual(mine, [...mine].sort((a, b) => a - b));
    assert.equal(pep.status().policyRevision, 65);
    assert.equal(await permitsRead(pep), false);
    await server.close();
  });
});
