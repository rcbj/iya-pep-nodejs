// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { pepConfig } from '../src/config.ts';
import type { Subject } from '../src/decision.ts';
import { isObject, type Json } from '../src/json.ts';
import { Pep } from '../src/pep.ts';
import { APP, formOf, headerOf, IDENTITY, jsonOf, keyFile, NAME, sleep, Stub } from './support.ts';

const STRING = 'http://www.w3.org/2001/XMLSchema#string';
const ACTION = 'urn:oasis:names:tc:xacml:3.0:attribute-category:action';
const SUBJECT = 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject';

function actionIs(name: string): string {
  return `<Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="${STRING}">${name}</AttributeValue><AttributeDesignator Category="${ACTION}" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="${STRING}" MustBePresent="false"/></Match></AllOf></AnyOf></Target>`;
}

function subjectHas(attribute: string, value: string): string {
  return `<Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in"><AttributeValue DataType="${STRING}">${value}</AttributeValue><AttributeDesignator Category="${SUBJECT}" AttributeId="${attribute}" DataType="${STRING}" MustBePresent="false"/></Apply></Condition>`;
}

function ordersPolicy(readAllowed: boolean) {
  const read = readAllowed ? `<Rule RuleId="read" Effect="Permit">${actionIs('read')}</Rule>` : '';
  const document =
    `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>${read}` +
    `<Rule RuleId="delete" Effect="Permit">${actionIs('delete')}${subjectHas('urn:example:dept', 'eng')}</Rule>` +
    `<Rule RuleId="update" Effect="Permit">${actionIs('update')}${subjectHas('urn:example:acr', 'urn:example:mfa')}</Rule></Policy>`;
  return {
    name: 'orders',
    policyId: 'orders',
    kind: 'Policy',
    version: '1.0',
    combiningAlgId: 'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit',
    isRoot: true,
    description: '',
    document,
  };
}

async function stub(): Promise<Stub> {
  const started = await Stub.start();
  started.script.policies = [ordersPolicy(true)];
  started.script.catalogueRows = [{ object: 'subject', property: 'acr', attributeId: 'urn:example:acr' }];
  return started;
}

function config(server: Stub, tag: string) {
  const c = pepConfig(NAME, 'local', keyFile(tag), server.base, APP);
  c.heartbeatIntervalMs = 1000;
  return c;
}

function alice(acr?: string): Subject {
  const properties: { [key: string]: Json } = {};
  if (acr !== undefined) properties['acr'] = acr;
  return { kind: 'user', id: 'alice', properties };
}

function on(action: string) {
  return { action, resourceType: 'order', resourceId: '42', actionProperties: {}, resourceProperties: {}, context: {} };
}

describe('local', { concurrency: 1 }, () => {
  it('nothing is permitted before the first pull', async () => {
    const server = await stub();
    const pep = Pep.create(config(server, 'l-before'));
    const decision = await pep.decide(alice(), on('read'));
    assert.equal(decision.kind, 'Unavailable');
    assert.match(decision.why, /no policy/);
    assert.equal(server.count('/access/v1/evaluation'), 0);
    await server.close();
  });

  it('a permit and a deny are decided in process and recorded', async () => {
    const server = await stub();
    const pep = Pep.create(config(server, 'l-decide'));
    await pep.start();
    const pull = server.seen('/xacml/pep/policies')[0]!;
    assert.match(pull.query, /scope=bound-application/);
    assert.match(pull.query, new RegExp(`pep=${NAME}`));
    assert.equal(server.seen('/oauth2/token').filter((grant) => formOf(grant, 'scope') === 'xacml:pep').length, 1);
    assert.equal((await pep.decide(alice(), on('read'))).isPermit(), true);
    assert.equal((await pep.decide(alice(), on('write'))).kind, 'Deny');
    assert.equal(server.count('/access/v1/evaluation'), 0);
    const status = pep.status();
    assert.equal(status.holdsPolicy, true);
    assert.deepEqual([status.policyCount, status.syncToken], [1, 'p1']);
    await pep.stop();
    const pushes = server.seen('/admin-api/pep-audit');
    assert.equal(pushes.length, 1);
    const body = jsonOf(pushes[0]!);
    const events = isObject(body) && Array.isArray(body['events']) ? body['events'] : [];
    assert.equal(events.length, 2);
    assert.equal(isObject(events[0]) && events[0]['seq'], 1);
    assert.equal(isObject(events[0]) && events[0]['kind'], 'authzen');
    assert.equal(isObject(events[0]) && events[0]['allowed'], true);
    assert.equal(isObject(events[1]) && events[1]['allowed'], false);
    assert.equal(isObject(events[0]) && events[0]['application'], APP);
    assert.equal(formOf(pushes[0]!, 'scope'), undefined);
    assert.equal(server.seen('/oauth2/token').some((grant) => formOf(grant, 'scope') === 'xacml:pep-audit'), true);
    assert.equal(pep.status().recordsQueued, 0);
    await server.close();
  });

  it('a claim reaches the policy through the catalogue', async () => {
    const server = await stub();
    const pep = Pep.create(config(server, 'l-claim'));
    await pep.pullNow();
    assert.equal((await pep.decide(alice('urn:example:mfa'), on('update'))).isPermit(), true);
    assert.equal((await pep.decide(alice('urn:example:pwd'), on('update'))).isPermit(), false);
    assert.equal((await pep.decide(alice(), on('update'))).isPermit(), false);
    await server.close();
  });

  it('the pip is asked once for what the request does not carry', async () => {
    const server = await stub();
    server.script.pipAnswer =
      `<PIPResponse xmlns="urn:sts:xacml:pip:1.0"><Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="${SUBJECT}">` +
      `<Attribute AttributeId="urn:example:dept" IncludeInResult="false"><AttributeValue DataType="${STRING}">eng</AttributeValue></Attribute></Attributes></PIPResponse>`;
    const pep = Pep.create(config(server, 'l-pip'));
    await pep.pullNow();
    assert.equal((await pep.decide(alice('urn:example:mfa'), on('delete'))).isPermit(), true);
    const queries = server.seen('/xacml/pip');
    assert.equal(queries.length, 1);
    assert.match(queries[0]!.body, />alice</);
    assert.match(queries[0]!.body, /urn:example:dept/);
    assert.doesNotMatch(queries[0]!.body, /AttributeId="urn:example:acr" DataType/);
    server.script.pipAnswer = '';
    assert.equal((await pep.decide(alice(), on('delete'))).isPermit(), false);
    await server.close();
  });

  it('a second pull sends the tokens and keeps the set on 304', async () => {
    const server = await stub();
    const pep = Pep.create(config(server, 'l-304'));
    await pep.pullNow();
    await pep.pullNow();
    const pulls = server.seen('/xacml/pep/policies');
    assert.equal(pulls.length, 2);
    assert.equal(headerOf(pulls[0]!, 'If-None-Match'), undefined);
    assert.equal(headerOf(pulls[1]!, 'If-None-Match'), '"p1"');
    assert.equal(headerOf(server.seen('/xacml/pep/authzen-catalogue')[1]!, 'If-None-Match'), '"c1"');
    assert.equal((await pep.decide(alice(), on('read'))).isPermit(), true);
    await server.close();
  });

  it('the event makes the pep pull with its own token', async () => {
    const server = await stub();
    const c = config(server, 'l-event');
    c.signals = true;
    const pep = Pep.create(c);
    pep.setEventStream('requested');
    await pep.start();
    assert.equal((await pep.decide(alice(), on('read'))).isPermit(), true);
    server.script.policies = [ordersPolicy(false)];
    server.script.policyToken = 'p2';
    const before = server.count('/xacml/pep/policies');
    assert.equal(pep.onPolicyEvent({ pep: 'another-pep', changed: ['policies'], sync_token: 'p2' }), false);
    await sleep(1500);
    assert.equal(server.count('/xacml/pep/policies'), before);
    assert.equal(pep.onPolicyEvent({ pep: NAME, changed: ['policies'], sync_token: 'forged-token' }), true);
    assert.equal(
      await server.wait(5000, async () => !(await pep.decide(alice(), on('read'))).isPermit()),
      true,
    );
    assert.equal(pep.status().syncToken, 'p2');
    const pull = server.seen('/xacml/pep/policies').at(-1)!;
    assert.match(headerOf(pull, 'Authorization') ?? '', /^DPoP tok-xacml:pep-/);
    await pep.stop();
    await server.close();
  });

  it('without a signal stream the pep polls', async () => {
    const server = await stub();
    const c = config(server, 'l-poll');
    c.pollIntervalMs = 1000;
    const pep = Pep.create(c);
    await pep.start();
    assert.equal((await pep.decide(alice(), on('read'))).isPermit(), true);
    server.script.policies = [ordersPolicy(false)];
    server.script.policyToken = 'p2';
    assert.equal(
      await server.wait(5000, async () => !(await pep.decide(alice(), on('read'))).isPermit()),
      true,
    );
    await pep.stop();
    await server.close();
  });

  it('with a stream it waits for the event or a heartbeat saying it is stale', async () => {
    const server = await stub();
    const c = config(server, 'l-stale');
    c.signals = true;
    c.pollIntervalMs = 1000;
    const pep = Pep.create(c);
    pep.setEventStream('requested');
    await pep.start();
    server.script.policies = [ordersPolicy(false)];
    server.script.policyToken = 'p2';
    await sleep(2500);
    assert.equal((await pep.decide(alice(), on('read'))).isPermit(), true);
    server.script.heartbeatCurrent = false;
    assert.equal(
      await server.wait(5000, async () => !(await pep.decide(alice(), on('read'))).isPermit()),
      true,
    );
    await pep.stop();
    await server.close();
  });

  it('a set that does not compile keeps the one held', async () => {
    const server = await stub();
    const pep = Pep.create(config(server, 'l-broken'));
    await pep.pullNow();
    const broken = ordersPolicy(false);
    broken.document = '<Policy this is not xml';
    server.script.policies = [broken];
    server.script.policyToken = 'p3';
    await assert.rejects(() => pep.pullNow(), (error: unknown) => {
      assert.equal(error instanceof Error && 'code' in error ? error.code : '', 'policy');
      return true;
    });
    assert.equal((await pep.decide(alice(), on('read'))).isPermit(), true);
    assert.equal(pep.status().syncToken, 'p1');
    await server.close();
  });

  it('the heartbeat reports what is held and the stream', async () => {
    const server = await stub();
    const c = config(server, 'l-beat');
    c.signals = true;
    const pep = Pep.create(c);
    pep.setEventStream('requested');
    await pep.start();
    assert.equal(await server.wait(5000, () => server.count('/xacml/pep/heartbeat') >= 1), true);
    const beat = jsonOf(server.seen('/xacml/pep/heartbeat')[0]!);
    assert.equal(isObject(beat) && beat['mode'], 'local');
    assert.equal(isObject(beat) && beat['syncToken'], 'p1');
    assert.equal(isObject(beat) && beat['policyCount'], 1);
    assert.equal(isObject(beat) && beat['policyEvents'], 'requested');
    pep.setEventStream('excluded');
    assert.equal(
      await server.wait(5000, () => {
        const last = server.seen('/xacml/pep/heartbeat').at(-1);
        const body = last === undefined ? null : jsonOf(last);
        return isObject(body) && body['policyEvents'] === 'excluded';
      }),
      true,
    );
    await pep.stop();
    await server.close();
  });

  it('the status reports times, counters and what is held', async () => {
    const server = await stub();
    const c = config(server, 'l-status');
    c.signals = true;
    c.fallbackPollMs = 60_000;
    const pep = Pep.create(c);
    pep.setEventStream('requested');
    const before = pep.status();
    assert.deepEqual([before.uptimeMs, before.sinceLastPullMs, before.untilNextPullMs], [undefined, undefined, undefined]);
    await pep.start();
    assert.equal(
      await server.wait(5000, () => pep.status().untilNextPullMs !== undefined && pep.status().sinceLastHeartbeatMs !== undefined),
      true,
    );
    await pep.decide(alice(), on('read'));
    await pep.decide(alice(), on('write'));
    pep.onPolicyEvent({ pep: 'another-pep' });
    pep.onPolicyEvent({ pep: NAME });
    assert.equal(await server.wait(5000, () => pep.status().pulls >= 2), true);
    const status = pep.status();
    assert.ok(status.uptimeMs !== undefined);
    assert.equal(status.policyCount, 1);
    assert.deepEqual([status.decisions, status.allowed, status.refused], [2, 1, 1]);
    assert.equal(status.pullsChanged, 1);
    assert.equal(status.pullFailures, 0);
    assert.ok(status.sincePolicyUpdateMs !== undefined && status.sinceLastPullMs! <= status.sincePolicyUpdateMs);
    const next = status.untilNextPullMs!;
    assert.ok(next <= 60_000 && next > 50_000, `until next pull ${next}`);
    assert.ok(status.untilNextHeartbeatMs! <= 1000);
    assert.ok(status.heartbeats >= 1 && status.registrations === 1);
    assert.deepEqual([status.eventsReceived, status.eventsIgnored], [1, 1]);
    assert.ok(status.sinceLastEventMs !== undefined);
    assert.equal(status.catalogueToken, 'c1');
    assert.equal(status.catalogueSubjectProperties, 1);
    assert.equal(status.eventStream, 'requested');
    assert.ok(status.maxDecisionMicros >= status.meanDecisionMicros && status.meanDecisionMicros > 0);
    assert.equal(status.pdpUrl, server.base);
    await pep.stop();
    assert.equal(pep.status().untilNextPullMs, undefined);
    await server.close();
  });

  it('the caller fact is the dn the registration named', async () => {
    const server = await stub();
    server.script.policies = [callerPolicy(IDENTITY)];
    const unregistered = Pep.create(config(server, 'l-caller-name'));
    await unregistered.pullNow();
    assert.equal((await unregistered.decide(alice(), on('who'))).isPermit(), false);
    const pep = Pep.create(config(server, 'l-caller-dn'));
    await pep.start();
    assert.equal(pep.status().registered, true);
    assert.equal((await pep.decide(alice(), on('who'))).isPermit(), true);
    await pep.stop();
    server.script.policies = [callerPolicy(NAME)];
    server.script.policyToken = 'p-name';
    await unregistered.pullNow();
    assert.equal((await unregistered.decide(alice(), on('who'))).isPermit(), true);
    await server.close();
  });

  it('a stream that is down or not yet reported means polling', async () => {
    const server = await stub();
    const c = config(server, 'l-down');
    c.signals = true;
    c.pollIntervalMs = 1000;
    const pep = Pep.create(c);
    assert.equal(pep.status().eventStream, 'down');
    await pep.start();
    assert.equal((await pep.decide(alice(), on('read'))).isPermit(), true);
    server.script.policies = [ordersPolicy(false)];
    server.script.policyToken = 'p2';
    assert.equal(
      await server.wait(5000, async () => !(await pep.decide(alice(), on('read'))).isPermit()),
      true,
    );
    pep.setEventStream('requested');
    await sleep(1500);
    assert.ok(pep.status().untilNextPullMs! > 10_000);
    pep.setEventStream('down');
    await sleep(1500);
    assert.ok(pep.status().untilNextPullMs! <= 1000);
    assert.equal(
      server.seen('/xacml/pep/heartbeat').some((beat) => {
        const body = jsonOf(beat);
        return isObject(body) && body['policyEvents'] === 'down';
      }),
      true,
    );
    await pep.stop();
    await server.close();
  });
});

function callerPolicy(caller: string) {
  const environment = 'urn:oasis:names:tc:xacml:3.0:attribute-category:environment';
  const document =
    `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="caller" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>` +
    `<Rule RuleId="who" Effect="Permit">${actionIs('who')}<Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in">` +
    `<AttributeValue DataType="${STRING}">${caller}</AttributeValue><AttributeDesignator Category="${environment}" AttributeId="urn:sts:xacml:authzen:caller" DataType="${STRING}" MustBePresent="false"/></Apply></Condition></Rule></Policy>`;
  return {
    name: 'caller',
    policyId: 'caller',
    kind: 'Policy',
    version: '1.0',
    combiningAlgId: 'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit',
    isRoot: true,
    description: '',
    document,
  };
}
