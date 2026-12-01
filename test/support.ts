// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Json } from '../src/json.ts';

export const REALM = 'r1';
export const NAME = 'pep-orders';
export const IDENTITY = 'cn=pep-orders,ou=users,dc=example,dc=com';
export const APP = 'orders';

export interface Seen {
  method: string;
  path: string;
  query: string;
  headers: [string, string][];
  body: string;
}

export function headerOf(seen: Seen, name: string): string | undefined {
  return seen.headers.find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1];
}

export function jsonOf(seen: Seen): Json {
  try {
    return JSON.parse(seen.body) as Json;
  } catch {
    return null;
  }
}

export function formOf(seen: Seen, key: string): string | undefined {
  return new URLSearchParams(seen.body).get(key) ?? undefined;
}

function part(jws: string, index: number): Json {
  const piece = jws.split('.')[index];
  if (!piece) return null;
  try {
    return JSON.parse(Buffer.from(piece, 'base64url').toString('utf8')) as Json;
  } catch {
    return null;
  }
}

export function claims(jws: string): Json {
  return part(jws, 1);
}

export function proofOf(seen: Seen): Json {
  return claims(headerOf(seen, 'DPoP') ?? '');
}

export function proofHeader(seen: Seen): Json {
  return part(headerOf(seen, 'DPoP') ?? '', 0);
}

export interface Scripted {
  status: number;
  value: Json;
  headers: [string, string][];
}

export interface Script {
  tokenNonceFirst: boolean;
  tokenRefused: boolean;
  evaluations: Scripted[];
  evaluationDefault: { status: number; value: Json };
  heartbeatStatus: number;
  heartbeatCurrent: boolean;
  policies: Json[];
  policyToken: string;
  /** The repository revision (iya-sts #2352); undefined is a server from before revisions. */
  policyRevision: number | undefined;
  /**
   * Answers to the policy pull taken before the script's own, one per pull:
   * a node that lags, a 503 while a revision is being assigned.
   */
  policyAnswers: Scripted[];
  catalogueRows: Json[];
  catalogueToken: string;
  obligationsProfile: boolean;
  pipAnswer: string;
  registerStatus: number;
  /** How long the stub waits before answering a registration. */
  registerDelayMs: number;
  /** When set, answers each evaluation in place of `evaluations`. */
  evaluate: ((seen: Seen) => { status: number; value: Json }) | undefined;
  /**
   * When set, called as each request arrives, after its answer is made: a
   * promise it returns holds the answer back until it settles.
   */
  hold: ((seen: Seen) => Promise<void> | undefined) | undefined;
}

export function defaultScript(): Script {
  return {
    tokenNonceFirst: false,
    tokenRefused: false,
    evaluations: [],
    evaluationDefault: { status: 200, value: { decision: true } },
    heartbeatStatus: 200,
    heartbeatCurrent: true,
    policies: [],
    policyToken: 'p1',
    policyRevision: undefined,
    policyAnswers: [],
    catalogueRows: [],
    catalogueToken: 'c1',
    obligationsProfile: false,
    pipAnswer: '',
    registerStatus: 201,
    registerDelayMs: 0,
    evaluate: undefined,
    hold: undefined,
  };
}

export class Stub {
  readonly base: string;
  readonly script: Script;
  private readonly seenAll: Seen[];
  private readonly server: http.Server;

  private constructor(base: string, server: http.Server, script: Script, seenAll: Seen[]) {
    this.base = base;
    this.server = server;
    this.script = script;
    this.seenAll = seenAll;
  }

  static async start(): Promise<Stub> {
    const script = defaultScript();
    const seenAll: Seen[] = [];
    let tokens = 0;
    let nonceAsked = false;
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const url = req.url ?? '/';
        const q = url.indexOf('?');
        const path = q < 0 ? url : url.slice(0, q);
        const query = q < 0 ? '' : url.slice(q + 1);
        const headers: [string, string][] = [];
        for (const [name, value] of Object.entries(req.headers)) {
          if (Array.isArray(value)) for (const one of value) headers.push([name, one]);
          else if (value !== undefined) headers.push([name, value]);
        }
        const one: Seen = { method: req.method ?? 'GET', path, query, headers, body: Buffer.concat(chunks).toString('utf8') };
        seenAll.push(one);
        const answered = answer(one, script, () => {
          tokens += 1;
          return tokens;
        }, () => nonceAsked, (value) => {
          nonceAsked = value;
        });
        const send = (): void => {
          for (const [name, value] of answered.headers) res.setHeader(name, value);
          res.statusCode = answered.status;
          res.end(answered.body);
        };
        const held = script.hold?.(one);
        if (held) void held.then(send, send);
        else if (path.endsWith('/xacml/pep/register') && script.registerDelayMs > 0) setTimeout(send, script.registerDelayMs);
        else send();
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    return new Stub(`http://127.0.0.1:${port}/realm/${REALM}`, server, script, seenAll);
  }

  seen(pathEnds: string): Seen[] {
    return this.seenAll.filter((item) => item.path.endsWith(pathEnds));
  }

  count(pathEnds: string): number {
    return this.seen(pathEnds).length;
  }

  async wait(limitMs: number, ready: () => boolean | Promise<boolean>): Promise<boolean> {
    const until = Date.now() + limitMs;
    while (Date.now() < until) {
      if (await ready()) return true;
      await sleep(50);
    }
    return ready();
  }

  async close(): Promise<void> {
    await new Promise<void>((resolve, reject) => this.server.close((error) => (error ? reject(error) : resolve())));
  }

}

function answer(
  request: Seen,
  script: Script,
  nextToken: () => number,
  nonceAsked: () => boolean,
  setNonce: (value: boolean) => void,
): { status: number; body: string; headers: [string, string][] } {
  const prefix = `/realm/${REALM}`;
  const path = request.path.startsWith(prefix) ? request.path.slice(prefix.length) : request.path;
  const authorized = (headerOf(request, 'Authorization') ?? '').startsWith('DPoP ') && headerOf(request, 'DPoP') !== undefined;
  const json = (status: number, value: Json, extra: [string, string][] = []): { status: number; body: string; headers: [string, string][] } => ({
    status,
    body: JSON.stringify(value),
    headers: [['Content-Type', 'application/json'], ...extra],
  });
  if (request.method === 'POST' && path === '/oauth2/token') {
    if (script.tokenRefused) return json(400, { error: 'invalid_grant', error_description: 'no key is registered for the PEP' });
    if (script.tokenNonceFirst && !nonceAsked()) {
      setNonce(true);
      return json(400, { error: 'use_dpop_nonce' }, [['DPoP-Nonce', 'n-token']]);
    }
    const n = nextToken();
    const scope = formOf(request, 'scope') ?? '';
    return json(200, { access_token: `tok-${scope}-${n}`, token_type: 'DPoP', expires_in: 300 });
  }
  if (!authorized) return json(401, { error: 'invalid_token' }, [['WWW-Authenticate', 'DPoP error="invalid_token"']]);
  if (request.method === 'POST' && path === '/xacml/pep/register') {
    return json(script.registerStatus, { registered: true, name: NAME, created: true, identity: IDENTITY });
  }
  if (request.method === 'POST' && path === '/xacml/pep/heartbeat') {
    return json(script.heartbeatStatus, {
      acknowledged: true,
      name: NAME,
      syncToken: script.policyToken,
      current: script.heartbeatCurrent,
      action: '',
    });
  }
  if (request.method === 'GET' && path === '/xacml/pep/policies') {
    const scripted = script.policyAnswers.shift();
    if (scripted && scripted.status === 304) return { status: 304, body: '', headers: scripted.headers };
    if (scripted) return json(scripted.status, scripted.value, scripted.headers);
    const etag = `"${script.policyToken}"`;
    const revised: [string, string][] = script.policyRevision === undefined ? [] : [['Policy-Revision', String(script.policyRevision)]];
    if (headerOf(request, 'If-None-Match') === etag) return { status: 304, body: '', headers: [['ETag', etag], ...revised] };
    return json(200, policySet(script.policyToken, script.policies, script.policyRevision), [['ETag', etag], ...revised]);
  }
  if (request.method === 'GET' && path === '/xacml/pep/authzen-catalogue') {
    const etag = `"${script.catalogueToken}"`;
    if (headerOf(request, 'If-None-Match') === etag) return { status: 304, body: '', headers: [['ETag', etag]] };
    return json(
      200,
      {
        syncToken: script.catalogueToken,
        realm: REALM,
        apiObject: null,
        rows: script.catalogueRows,
        leftOut: 0,
        settings: {
          enabled: true,
          resolveSubjectTypes: ['user'],
          batchEnabled: true,
          maxEvaluations: 100,
          maxBodyBytes: 65536,
          returnReasons: false,
          obligationsProfile: script.obligationsProfile,
          tokenExchange: false,
          tokenExchangeDetailTypes: [],
          tokenExchangeTokenTypes: [],
        },
        note: '',
      },
      [['ETag', etag]],
    );
  }
  if (request.method === 'POST' && path === '/xacml/pip') {
    return { status: 200, body: script.pipAnswer, headers: [['Content-Type', 'application/xml']] };
  }
  if (request.method === 'POST' && path === '/access/v1/evaluation' && script.evaluate) {
    const made = script.evaluate(request);
    return json(made.status, made.value);
  }
  if (request.method === 'POST' && path === '/access/v1/evaluation') {
    const scripted = script.evaluations.shift() ?? {
      status: script.evaluationDefault.status,
      value: script.evaluationDefault.value,
      headers: [],
    };
    return json(scripted.status, scripted.value, scripted.headers);
  }
  if (request.method === 'POST' && path === '/admin-api/pep-audit') {
    const body = jsonOf(request);
    const events = body && typeof body === 'object' && !Array.isArray(body) ? body['events'] : undefined;
    const last = Array.isArray(events) ? events[events.length - 1] : undefined;
    const seq = last && typeof last === 'object' && !Array.isArray(last) && typeof last['seq'] === 'number' ? last['seq'] : 0;
    return json(200, { acknowledged: seq, recorded: 1, duplicates: 0, ignored: 0, recording: true });
  }
  return json(404, { error: 'not_found' });
}

/** The body of a 200 to the policy pull; revision undefined is a server from before revisions. */
export function policySet(token: string, policies: Json[], revision: number | undefined): Json {
  const body: { [key: string]: Json } = { syncToken: token, root: 'root', policies, withheld: [], note: '' };
  if (revision !== undefined) body['revision'] = revision;
  return body;
}

/** A scripted 200 to the policy pull, with the ETag and Policy-Revision headers a server sends. */
export function policyAnswer(token: string, policies: Json[], revision: number | undefined): Scripted {
  const headers: [string, string][] = [['ETag', `"${token}"`]];
  if (revision !== undefined) headers.push(['Policy-Revision', String(revision)]);
  return { status: 200, value: policySet(token, policies, revision), headers };
}

/** A policy row carrying the revision at which it last changed. */
export function revised(row: { [key: string]: Json }, revision: number): { [key: string]: Json } {
  return { ...row, revision };
}

export function keyFile(tag: string): string {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const dir = mkdtempSync(join(tmpdir(), `iya-pep-${tag}-`));
  const path = join(dir, 'key.pem');
  writeFileSync(path, pem);
  return path;
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
