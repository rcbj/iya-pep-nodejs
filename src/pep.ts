// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import type { Trusted } from './authzen.ts';
import { base, validate, type Mode, type PepConfig } from './config.ts';
import { Credential } from './credential.ts';
import {
  Decision,
  adviceFrom,
  evaluationBody,
  obligationFrom,
  pullSubjectRoots,
  type Access,
  type Obligation,
  type Subject,
} from './decision.ts';
import { PepError } from './error.ts';
import { Client } from './http.ts';
import { asObject, asString, isObject, type Json } from './json.ts';
import { randomId } from './key.ts';
import { decideLocal, fetchPull, settle, type Held } from './local.ts';
import { rootOf } from './pep-util.ts';
import { Records } from './records.ts';
import { USER_AGENT } from './version.ts';

/** The PEP protocol version this package speaks. */
export const PROTOCOL_VERSION = 1;

/** The Shared Signals event type that says policies or the catalogue changed. */
export const POLICIES_CHANGED_EVENT = 'urn:iya:sts:secevent:event-type:pep-policies-changed';

const RECORDS_INTERVAL_MS = 5_000;
const KEY_CHECK_INTERVAL_MS = 30_000;
const TICK_MS = 1_000;
const REGISTER_RETRY_FIRST_MS = 2_000;
/** A 503 temporarily_unavailable is asked again no sooner than this. */
const RETRY_FLOOR_MS = 1_000;

/** At most this many expired entries are dropped by one insert. */
const SWEEP_ON_INSERT = 8;

/** Whether the host's signal stream can carry `pep-policies-changed`. */
export type EventStream = 'none' | 'requested' | 'excluded' | 'down';

/** What the PEP is doing. Holds no secret. Durations are milliseconds. */
export interface Status {
  name: string;
  mode: Mode;
  application: string;
  registered: boolean;
  running: boolean;
  holdsPolicy: boolean;
  policyCount: number;
  syncToken: string;
  /**
   * `local`: the repository revision of the set held (iya-sts #2352), or
   * undefined when none is held or the server sends none. `central`: undefined.
   */
  policyRevision: number | undefined;
  decisions: number;
  allowed: number;
  refused: number;
  unavailable: number;
  undischargeable: number;
  recordsQueued: number;
  keyThumbprint: string;
  lastError: string;
  pdpUrl: string;
  protocolVersion: number;
  eventStream: EventStream;
  uptimeMs: number | undefined;
  sincePolicyUpdateMs: number | undefined;
  sinceLastPullMs: number | undefined;
  untilNextPullMs: number | undefined;
  sinceLastHeartbeatMs: number | undefined;
  untilNextHeartbeatMs: number | undefined;
  sinceLastEventMs: number | undefined;
  catalogueToken: string;
  catalogueSubjectProperties: number;
  pulls: number;
  pullsChanged: number;
  pullFailures: number;
  heartbeats: number;
  heartbeatFailures: number;
  registrations: number;
  eventsReceived: number;
  eventsIgnored: number;
  recordsShipped: number;
  recordsDropped: number;
  permitCacheEntries: number;
  permitCacheHits: number;
  meanDecisionMicros: number;
  maxDecisionMicros: number;
}

interface Counters {
  decisions: number;
  allowed: number;
  refused: number;
  unavailable: number;
  undischargeable: number;
  pulls: number;
  pullsChanged: number;
  pullFailures: number;
  heartbeats: number;
  heartbeatFailures: number;
  registrations: number;
  eventsReceived: number;
  eventsIgnored: number;
  permitCacheHits: number;
  decisionMicrosTotal: number;
  decisionMicrosMax: number;
}

function emptyCounters(): Counters {
  return {
    decisions: 0,
    allowed: 0,
    refused: 0,
    unavailable: 0,
    undischargeable: 0,
    pulls: 0,
    pullsChanged: 0,
    pullFailures: 0,
    heartbeats: 0,
    heartbeatFailures: 0,
    registrations: 0,
    eventsReceived: 0,
    eventsIgnored: 0,
    permitCacheHits: 0,
    decisionMicrosTotal: 0,
    decisionMicrosMax: 0,
  };
}

/** The embedded PEP. `decide` never throws for a failure it can turn into a decision. */
export class Pep {
  readonly config: PepConfig;
  private readonly credential: Credential;
  private registered = false;
  private readonly counters = emptyCounters();
  private readonly records: Records;
  private readonly problems = new Map<string, string>();
  private eventStream: EventStream;
  private pullAsked = false;
  private stopFlag = false;
  private wake: (() => void) | undefined;
  /**
   * A bounded LRU: a Map iterates in insertion order, so a hit deletes and
   * re-inserts its entry (most recently used last) and the first key is the
   * least recently used. Get and put are O(1). Past `permitCacheMaxEntries`
   * the first goes; an expired entry is dropped when read, a few from the
   * old end at each insert, and all of them on each tick of the loop.
   */
  private readonly permits = new Map<string, { at: number; decision: Decision }>();
  /**
   * Moves on every clearing of the Permit cache. A decision reads it before
   * it asks the service and caches its Permit only when it has not moved,
   * so an answer made under a policy an event has since replaced, and in
   * flight while the cache was cleared, is never cached after the clearing.
   */
  private permitGeneration = 0;
  /** The pull in flight. Pulls run one at a time, in the order asked. */
  private pulling: Promise<unknown> = Promise.resolve();
  /** start() and stop() run one at a time, in the order called. */
  private lifecycle: Promise<void> = Promise.resolve();
  private serviceFailing = false;
  private subjectRoots: { token: string; roots: Set<string> } = { token: '', roots: new Set() };
  private identity = '';
  /**
   * Replaced, never changed in place. A pull's answer is weighed against
   * the set held at the moment it arrives and installed in the same
   * synchronous step (no await between the compare and the install), so
   * pulls finishing in either order end on the newer revision.
   */
  private held: Held | undefined;
  private retryAt: number | undefined;
  private startedAt: number | undefined;
  private lastChangeAt: number | undefined;
  private lastPullAt: number | undefined;
  private nextPullAt: number | undefined;
  private lastHeartbeatAt: number | undefined;
  private nextHeartbeatAt: number | undefined;
  private lastEventAt: number | undefined;
  private worker: Promise<void> | undefined;

  private constructor(config: PepConfig, credential: Credential) {
    this.config = config;
    this.credential = credential;
    this.records = new Records(randomId());
    this.eventStream = config.signals ? 'down' : 'none';
  }

  /** Checks the configuration and reads the key. Sends nothing. */
  static create(config: PepConfig): Pep {
    validate(config);
    const client = Client.create(config.tlsCa, config.timeoutMs);
    const credential = Credential.create(config, client);
    return new Pep(config, credential);
  }

  keyThumbprint(): string {
    return this.credential.thumbprint();
  }

  /** Reads the key file again now. A changed key drops every token. */
  reloadKey(): boolean {
    return this.credential.reloadKey();
  }

  /**
   * Starts the background work. The first registration and the first pull
   * are attempted before this resolves.
   *
   * `start()` and `stop()` may be called from anywhere, at any time, and run
   * one at a time in the order they were called: two starts register once
   * and run one loop, a stop waits for a start under way and stops the loop
   * it began, and a start called while a stop is under way starts again
   * once that stop has finished. There is never more than one loop.
   */
  start(): Promise<void> {
    return this.inOrder(() => this.startNow());
  }

  /** Stops the background work. Queued records are sent once more first. */
  stop(): Promise<void> {
    return this.inOrder(() => this.stopNow());
  }

  private inOrder(step: () => Promise<void>): Promise<void> {
    const run = this.lifecycle.then(step, step);
    this.lifecycle = run.catch(() => undefined);
    return run;
  }

  private async startNow(): Promise<void> {
    if (this.worker) return;
    this.stopFlag = false;
    this.startedAt = Date.now();
    await this.register();
    await this.pull();
    this.worker = this.run();
  }

  private async stopNow(): Promise<void> {
    const worker = this.worker;
    if (!worker) return;
    this.stopFlag = true;
    this.notify();
    try {
      await worker;
    } finally {
      this.worker = undefined;
    }
  }

  /** Decides one access. A failure is `Unavailable`, never a thrown PEP error. */
  async decide(subject: Subject, item: Access): Promise<Decision> {
    const began = process.hrtime.bigint();
    let decision: Decision;
    try {
      decision = this.config.mode === 'central' ? await this.decideCentral(subject, item) : await this.decideInProcess(subject, item);
    } catch (error) {
      const what = error instanceof Error ? error.message : 'a failure';
      const why = `the PEP failed while deciding: ${what}`;
      this.note('decide', why);
      decision = Decision.unavailable(why);
    }
    const micros = Number((process.hrtime.bigint() - began) / 1000n);
    this.counters.decisionMicrosTotal += micros;
    if (micros > this.counters.decisionMicrosMax) this.counters.decisionMicrosMax = micros;
    this.counters.decisions += 1;
    if (decision.kind === 'Permit') this.counters.allowed += 1;
    else if (decision.kind === 'Deny') this.counters.refused += 1;
    else this.counters.unavailable += 1;
    return decision;
  }

  /**
   * Hands over a verified `pep-policies-changed` payload. The event is only
   * a hint: the pull uses the PEP's own token. Returns whether it was acted on.
   */
  onPolicyEvent(payload: Json): boolean {
    if (isObject(payload)) {
      const pep = asString(payload['pep']);
      if (pep !== undefined && pep !== this.config.name) {
        this.counters.eventsIgnored += 1;
        return false;
      }
    }
    this.counters.eventsReceived += 1;
    this.lastEventAt = Date.now();
    this.clearPermits();
    this.pullAsked = true;
    this.notify();
    return true;
  }

  /** Tells the PEP what the host's signal stream can deliver. */
  setEventStream(state: EventStream): void {
    this.eventStream = state;
  }

  /** Pulls now and waits for it. */
  async pullNow(): Promise<void> {
    await this.pullCounted();
  }

  status(): Status {
    const held = this.held;
    const holdsPolicy = held !== undefined;
    const policyCount = held ? held.policies.len() : 0;
    const syncToken = held?.policyToken ?? '';
    const catalogue = this.catalogueHeld();
    const running = this.worker !== undefined;
    const now = Date.now();
    const since = (at: number | undefined): number | undefined => (at === undefined ? undefined : Math.max(0, now - at));
    const until = (at: number | undefined): number | undefined => (at === undefined ? undefined : Math.max(0, at - now));
    const [shipped, dropped] = this.records.counts();
    const decisions = this.counters.decisions;
    return {
      name: this.config.name,
      mode: this.config.mode,
      application: this.config.application,
      registered: this.registered,
      running,
      holdsPolicy,
      policyCount,
      syncToken,
      policyRevision: held?.revision,
      decisions,
      allowed: this.counters.allowed,
      refused: this.counters.refused,
      unavailable: this.counters.unavailable,
      undischargeable: this.counters.undischargeable,
      recordsQueued: this.records.queued(),
      keyThumbprint: this.credential.thumbprint(),
      lastError: [...this.problems.keys()].sort().map((key) => this.problems.get(key)!).join('; '),
      pdpUrl: base(this.config),
      protocolVersion: PROTOCOL_VERSION,
      eventStream: this.eventStream,
      uptimeMs: since(this.startedAt),
      sincePolicyUpdateMs: since(this.lastChangeAt),
      sinceLastPullMs: since(this.lastPullAt),
      untilNextPullMs: running ? until(this.nextPullAt) : undefined,
      sinceLastHeartbeatMs: since(this.lastHeartbeatAt),
      untilNextHeartbeatMs: running ? until(this.nextHeartbeatAt) : undefined,
      sinceLastEventMs: since(this.lastEventAt),
      catalogueToken: catalogue.token,
      catalogueSubjectProperties: catalogue.count,
      pulls: this.counters.pulls,
      pullsChanged: this.counters.pullsChanged,
      pullFailures: this.counters.pullFailures,
      heartbeats: this.counters.heartbeats,
      heartbeatFailures: this.counters.heartbeatFailures,
      registrations: this.counters.registrations,
      eventsReceived: this.counters.eventsReceived,
      eventsIgnored: this.counters.eventsIgnored,
      recordsShipped: shipped,
      recordsDropped: dropped,
      permitCacheEntries: this.permits.size,
      permitCacheHits: this.counters.permitCacheHits,
      meanDecisionMicros: decisions === 0 ? 0 : Math.floor(this.counters.decisionMicrosTotal / decisions),
      maxDecisionMicros: this.counters.decisionMicrosMax,
    };
  }

  private serviceBase(): string {
    return base(this.config);
  }

  private pollPeriod(): number {
    return this.eventStream === 'requested' ? this.config.fallbackPollMs : this.config.pollIntervalMs;
  }

  private caller(): string {
    return this.identity.length === 0 ? this.config.name : this.identity;
  }

  private catalogueHeld(): { token: string; count: number } {
    if (this.held) {
      const roots = new Set<string>();
      for (const row of this.held.catalogue.rows) if (row.object === 'subject') roots.add(rootOf(row.property));
      return { token: this.held.catalogueToken, count: roots.size };
    }
    return { token: this.subjectRoots.token, count: this.subjectRoots.roots.size };
  }

  private note(area: string, problem: string): void {
    if (problem.length === 0) this.problems.delete(area);
    else this.problems.set(area, problem);
  }

  private identityBody(): { [key: string]: Json } {
    return {
      name: this.config.name,
      kind: 'embedded',
      application: this.config.application,
      mode: this.config.mode,
      protocolVersion: PROTOCOL_VERSION,
      version: USER_AGENT,
    };
  }

  private async register(): Promise<void> {
    const url = `${this.serviceBase()}/xacml/pep/register`;
    try {
      const answer = await this.credential.call('pep', 'POST', url, 'application/json', [], {
        kind: 'json',
        value: this.identityBody(),
      });
      if (answer.status === 200 || answer.status === 201) {
        const json = answer.json();
        const dn = isObject(json) ? asString(json['identity']) : undefined;
        if (dn && dn.length > 0) this.identity = dn;
        this.counters.registrations += 1;
        this.registered = true;
        this.note('register', '');
        return;
      }
      const json = answer.json();
      const error = isObject(json) ? (asString(json['error']) ?? '') : '';
      const description = isObject(json) ? (asString(json['error_description']) ?? '') : '';
      this.note('register', `registration answered ${answer.status} ${error} ${description}`.trimEnd());
    } catch (error) {
      this.note('register', `registration: ${error instanceof Error ? error.toString() : error}`);
    }
  }

  /** A failed call drops every cached Permit until the service answers an evaluation. */
  private serviceFailed(): void {
    if (this.config.mode === 'central' && this.config.permitCacheMs > 0) {
      this.serviceFailing = true;
      this.clearPermits();
    }
  }

  private clearPermits(): void {
    this.permitGeneration += 1;
    this.permits.clear();
  }

  /** Drops every cached Permit older than `permitCacheMs`. */
  private sweepPermits(now: number): void {
    const cacheFor = this.config.permitCacheMs;
    for (const [key, entry] of this.permits) {
      if (now - entry.at >= cacheFor) this.permits.delete(key);
    }
  }

  private cachePermit(key: string, decision: Decision): void {
    const now = Date.now();
    const cacheFor = this.config.permitCacheMs;
    this.permits.delete(key);
    // A few expired entries from the least recently used end, so an idle
    // PEP without a loop still sheds them, at a bounded cost per insert.
    for (let dropped = 0; dropped < SWEEP_ON_INSERT; dropped++) {
      const oldest = this.permits.entries().next();
      if (oldest.done || now - oldest.value[1].at < cacheFor) break;
      this.permits.delete(oldest.value[0]);
    }
    while (this.permits.size >= this.config.permitCacheMaxEntries) {
      const oldest = this.permits.keys().next();
      if (oldest.done) break;
      this.permits.delete(oldest.value);
    }
    this.permits.set(key, { at: now, decision });
  }

  /** One heartbeat. Returns whether the service says the PEP is not current. */
  private async heartbeat(): Promise<boolean> {
    const url = `${this.serviceBase()}/xacml/pep/heartbeat`;
    const body = this.identityBody();
    if (this.held) {
      body['syncToken'] = this.held.policyToken;
      body['policyCount'] = this.held.policies.len();
    }
    // The repository revision held, or null for none: a PEP that reports
    // one is current only at the token AND the revision.
    if (this.config.mode === 'local') body['policyRevision'] = this.held?.revision ?? null;
    body['decisions'] = this.counters.decisions;
    body['allowed'] = this.counters.allowed;
    body['refused'] = this.counters.refused + this.counters.unavailable;
    body['undischargeable'] = this.counters.undischargeable;
    body['policyEvents'] = this.eventStream;
    let answer;
    try {
      answer = await this.credential.call('pep', 'POST', url, 'application/json', [], { kind: 'json', value: body });
    } catch (error) {
      this.counters.heartbeatFailures += 1;
      this.serviceFailed();
      this.note('heartbeat', `the heartbeat: ${error instanceof Error ? error.toString() : error}`);
      return false;
    }
    if (answer.status === 200) {
      this.counters.heartbeats += 1;
      this.lastHeartbeatAt = Date.now();
      this.note('heartbeat', '');
      const json = answer.json();
      return isObject(json) && json['current'] === false;
    }
    this.counters.heartbeatFailures += 1;
    if (answer.status === 404) {
      this.registered = false;
      return false;
    }
    this.serviceFailed();
    this.note('heartbeat', `the heartbeat answered ${answer.status}`);
    return false;
  }

  /**
   * Pulls run one at a time, in the order asked. Two pulls at once (the
   * loop's and a `pullNow()`) would each start from the token held when it
   * began, and the one answered first could be the newer: the slower would
   * then install the older policy over it. In order, the second starts from
   * what the first installed.
   */
  private pullResult(): Promise<boolean> {
    const run = this.pulling.then(() => this.pullOnce(), () => this.pullOnce());
    this.pulling = run.catch(() => undefined);
    return run;
  }

  private async pullOnce(): Promise<boolean> {
    if (this.config.mode === 'local') {
      const fetched = await fetchPull(this.credential, this.serviceBase(), this.config.name, this.held);
      // From here to the install there is no await: the answer is weighed
      // against what is held now, whatever finished while it was in flight.
      const weighed = settle(fetched, this.held);
      if (weighed.fresh) this.held = weighed.fresh;
      if (weighed.unavailable) this.retrySoon(weighed.unavailable.retryAfterS);
      if (weighed.refused && weighed.refusalStarted) this.warnRefused(weighed.refused);
      if (weighed.adopted) {
        process.emitWarning(`iya-pep ${this.config.name}: ${weighed.adopted}`, { code: 'IYA_PEP_POLICY_REVISION' });
      }
      return weighed.changed;
    }
    const fresh = await pullSubjectRoots(this.credential, this.serviceBase(), this.subjectRoots.token);
    if (fresh) this.subjectRoots = fresh;
    return fresh !== undefined;
  }

  /**
   * A 503 temporarily_unavailable: pull again after Retry-After, or at the
   * next poll if that is sooner, and never within a second.
   */
  private retrySoon(retryAfterS: number | undefined): void {
    const period = this.pollPeriod();
    const delay = retryAfterS === undefined ? period : Math.min(retryAfterS * 1000, period);
    this.retryAt = Date.now() + Math.max(delay, RETRY_FLOOR_MS);
  }

  /**
   * An older set was discarded and the held one kept. Not an error: warned
   * when a run of answers going back to one revision and token starts, not
   * on every poll of it.
   */
  private warnRefused(why: string): void {
    process.emitWarning(`iya-pep ${this.config.name}: ${why}; the held set is kept`, { code: 'IYA_PEP_POLICY_REVISION' });
  }

  private async pullCounted(): Promise<boolean> {
    try {
      const changed = await this.pullResult();
      const now = Date.now();
      this.counters.pulls += 1;
      this.lastPullAt = now;
      if (changed) {
        this.counters.pullsChanged += 1;
        this.lastChangeAt = now;
      }
      return changed;
    } catch (error) {
      this.counters.pullFailures += 1;
      throw error;
    }
  }

  private async pull(): Promise<void> {
    try {
      await this.pullCounted();
      this.note('pull', '');
    } catch (error) {
      this.note('pull', `the pull: ${error instanceof Error ? error.toString() : error}`);
    }
  }

  private async run(): Promise<void> {
    const started = Date.now();
    let nextHeartbeat = started;
    let nextRecords = started + RECORDS_INTERVAL_MS;
    let nextKey = started + KEY_CHECK_INTERVAL_MS;
    let nextRegister = started;
    let registerRetry = REGISTER_RETRY_FIRST_MS;
    const registerRetryMax = Math.max(this.config.heartbeatIntervalMs, REGISTER_RETRY_FIRST_MS);
    let nextPull = started + this.pollPeriod();
    for (;;) {
      if (!this.stopFlag && !this.pullAsked) await this.wait(TICK_MS);
      if (this.stopFlag) break;
      const pullAsked = this.pullAsked;
      this.pullAsked = false;
      const now = Date.now();
      if (now >= nextKey) {
        nextKey = now + KEY_CHECK_INTERVAL_MS;
        try {
          this.credential.reloadKey();
          this.note('key', '');
        } catch (error) {
          this.note('key', `the assertion key: ${error instanceof Error ? error.toString() : error}`);
        }
      }
      if (!this.registered && now >= nextRegister) {
        await this.register();
        if (this.registered) registerRetry = REGISTER_RETRY_FIRST_MS;
        else {
          nextRegister = now + registerRetry;
          registerRetry = Math.min(registerRetry * 2, registerRetryMax);
        }
      }
      const period = this.pollPeriod();
      if (nextPull > now + period) nextPull = now + period;
      if (this.retryAt !== undefined) {
        if (this.retryAt < nextPull) nextPull = this.retryAt;
        this.retryAt = undefined;
      }
      let pullDue = pullAsked || now >= nextPull;
      if (now >= nextHeartbeat) {
        nextHeartbeat = now + this.config.heartbeatIntervalMs;
        pullDue = (await this.heartbeat()) || pullDue;
      }
      if (pullDue) {
        nextPull = Date.now() + this.pollPeriod();
        await this.pull();
      }
      if (this.permits.size > 0) this.sweepPermits(Date.now());
      if (now >= nextRecords) {
        nextRecords = now + RECORDS_INTERVAL_MS;
        await this.shipRecords();
      }
      this.nextPullAt = nextPull;
      this.nextHeartbeatAt = nextHeartbeat;
    }
    await this.shipRecords();
  }

  private async shipRecords(): Promise<void> {
    if (this.records.queued() === 0) return;
    const url = `${this.serviceBase()}/admin-api/pep-audit`;
    try {
      await this.records.ship(this.credential, url);
      this.note('records', '');
    } catch (error) {
      this.note('records', `the decision records: ${error instanceof Error ? error.toString() : error}`);
    }
  }

  private async decideCentral(subject: Subject, item: Access): Promise<Decision> {
    const generation = this.permitGeneration;
    const roots = this.subjectRoots.roots;
    const body = evaluationBody(declaredOnly(subject, roots), item, this.config.application, this.config.supportedObligations);
    const cacheFor = this.config.permitCacheMs;
    const cacheKey = JSON.stringify(body);
    if (cacheFor > 0 && !this.serviceFailing) {
      const cached = this.permits.get(cacheKey);
      if (cached && Date.now() - cached.at < cacheFor) {
        this.counters.permitCacheHits += 1;
        this.permits.delete(cacheKey);
        this.permits.set(cacheKey, cached);
        return cached.decision;
      }
      if (cached) this.permits.delete(cacheKey);
    }
    const url = `${this.serviceBase()}/access/v1/evaluation`;
    let answer;
    try {
      answer = await this.credential.call('access', 'POST', url, 'application/json', [], { kind: 'json', value: body });
    } catch (error) {
      this.serviceFailed();
      return Decision.unavailable(`the service could not be asked: ${error instanceof Error ? error.toString() : error}`);
    }
    const json = answer.json();
    const decided = isObject(json) && typeof json['decision'] === 'boolean' ? json['decision'] : undefined;
    let decision: Decision;
    if (answer.status === 200 && decided === true) {
      const context = isObject(json) ? asObject(json['context']) : undefined;
      const obligations = context && Array.isArray(context['obligations']) ? context['obligations'].flatMap((item) => {
        const obligation = obligationFrom(item);
        return obligation ? [obligation] : [];
      }) : [];
      const advice = context && Array.isArray(context['advice']) ? context['advice'].flatMap((item) => {
        const one = adviceFrom(item);
        return one ? [one] : [];
      }) : [];
      decision = Decision.permit(obligations, advice);
    } else if (answer.status === 200 && decided === false) {
      const context = isObject(json) ? asObject(json['context']) : undefined;
      const undischargeable = context?.['undischargeable_obligations'];
      if (Array.isArray(undischargeable) && undischargeable.length > 0) this.counters.undischargeable += 1;
      decision = Decision.deny(reason(json) ?? 'the service denied the access');
    } else if (answer.status === 400) {
      const error = isObject(json) ? (asString(json['error']) ?? asString(json['code']) ?? '') : '';
      const description = isObject(json) ? (asString(json['error_description']) ?? asString(json['message']) ?? '') : '';
      decision = Decision.deny(`the service refused the evaluation: ${error} ${description}`.trimEnd());
    } else {
      this.serviceFailed();
      decision = Decision.unavailable(`the service answered ${answer.status} to the evaluation`);
    }
    if (decision.kind !== 'Unavailable') this.serviceFailing = false;
    // Only when the cache has not been cleared since this decision began: a
    // policy event or a failure while the service was being asked means the
    // answer may have been made under what the clearing replaced.
    if (cacheFor > 0 && decision.isPermit() && this.permitGeneration === generation) {
      this.cachePermit(cacheKey, decision);
    }
    return decision;
  }

  private async decideInProcess(subject: Subject, item: Access): Promise<Decision> {
    const held = this.held;
    if (!held) return Decision.unavailable('no policy is held yet');
    const roots = new Set<string>();
    for (const row of held.catalogue.rows) if (row.object === 'subject') roots.add(rootOf(row.property));
    const body = evaluationBody(declaredOnly(subject, roots), item, this.config.application, this.config.supportedObligations);
    const trusted: Trusted = {
      realm: realmOf(this.config.pdpUrl),
      caller: this.caller(),
      application: this.config.application,
      fga: held.catalogue.fgaApplications.includes(this.config.application),
    };
    const made = await decideLocal(
      this.credential,
      this.serviceBase(),
      held,
      body,
      trusted,
      subject.id,
      subject.kind === 'application',
      Math.floor(Date.now() / 1000),
    );
    if (made.outcome) {
      if (made.outcome.undischargeable.length > 0) this.counters.undischargeable += 1;
      if (this.config.decisionRecords) {
        this.records.push({
          kind: 'authzen',
          endpoint: 'evaluation',
          decision: made.outcome.xacmlDecision,
          allowed: made.decision.isPermit(),
          fault: made.outcome.fault,
          subject: subject.id,
          subjectType: subject.kind,
          resource: `${item.resourceType}:${item.resourceId}`,
          action: item.action,
          application: this.config.application,
          caller: this.config.name,
          bias: 'deny-biased',
          why: made.outcome.why,
          discharged: made.outcome.discharged,
          undischargeable: made.outcome.undischargeable,
        });
      }
    }
    return made.decision;
  }

  private wait(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.wake = undefined;
        resolve();
      }, ms);
      this.wake = () => {
        clearTimeout(timer);
        resolve();
      };
    });
  }

  private notify(): void {
    const wake = this.wake;
    this.wake = undefined;
    wake?.();
  }
}

function declaredOnly(subject: Subject, roots: Set<string>): Subject {
  const properties: { [key: string]: Json } = {};
  for (const key of Object.keys(subject.properties)) {
    if (roots.has(key)) properties[key] = subject.properties[key]!;
  }
  return { kind: subject.kind, id: subject.id, properties };
}

function reason(json: Json): string | undefined {
  if (!isObject(json)) return undefined;
  const context = asObject(json['context']);
  if (!context) return undefined;
  for (const key of ['reason_admin', 'reason_user']) {
    const value = context[key];
    if (typeof value === 'string' && value.length > 0) return value;
    if (isObject(value)) {
      for (const text of Object.values(value)) {
        if (typeof text === 'string') return text;
      }
    }
  }
  return undefined;
}

function realmOf(pdpUrl: string): string {
  try {
    const url = new URL(pdpUrl);
    const segments = url.pathname.split('/').filter((part) => part.length > 0);
    const at = segments.indexOf('realm');
    return at < 0 ? '' : (segments[at + 1] ?? '');
  } catch {
    return '';
  }
}

export type { Obligation };
