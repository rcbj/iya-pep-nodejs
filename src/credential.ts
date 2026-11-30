// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { createHash } from 'node:crypto';
import { statSync, readFileSync } from 'node:fs';
import { base, type PepConfig } from './config.ts';
import { PepError } from './error.ts';
import { Answer, type Body, Client, htu } from './http.ts';
import { asString, asUint, isObject, type Json } from './json.ts';
import { b64url, randomId, SigningKey } from './key.ts';

/** The token endpoint, under the PDP URL. */
export const TOKEN_PATH = '/oauth2/token';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ASSERTION_LIFETIME_S = 120;
const RENEW_BEFORE_S = 30;
const REFUSED_HOLD_MS = 5_000;

/** The three audiences a token is asked for. */
export type AudienceName = 'pep' | 'audit' | 'access';

const AUDIENCES: Record<AudienceName, { path: string; scope: string }> = {
  pep: { path: '/xacml/pep', scope: 'xacml:pep' },
  audit: { path: '/admin-api', scope: 'xacml:pep-audit' },
  access: { path: '/access/v1', scope: 'authzen:evaluate' },
};

interface Held {
  value: string;
  renewAt: number;
}

interface LoadedKey {
  key: SigningKey;
  modifiedMs: number | undefined;
}

/** The PEP's one credential: an RFC 7523 assertion for a DPoP-bound token. */
export class Credential {
  private readonly name: string;
  private readonly clientId: string;
  private readonly serviceBase: string;
  private readonly keyPath: string;
  private readonly client: Client;
  private loaded: LoadedKey;
  private readonly tokens: Partial<Record<AudienceName, Held>> = {};
  private readonly refusedUntil: Partial<Record<AudienceName, { until: number; why: string }>> = {};
  private readonly gates: Record<AudienceName, Promise<void>> = { pep: Promise.resolve(), audit: Promise.resolve(), access: Promise.resolve() };
  private readonly nonces = new Map<string, string>();

  private constructor(config: PepConfig, client: Client, loaded: LoadedKey) {
    this.name = config.name;
    this.clientId = config.clientId;
    this.serviceBase = base(config);
    this.keyPath = config.assertionKey;
    this.client = client;
    this.loaded = loaded;
  }

  /** Reads the key. A key that can't be used is refused here. */
  static create(config: PepConfig, client: Client): Credential {
    return new Credential(config, client, readKey(config.assertionKey));
  }

  thumbprint(): string {
    return this.loaded.key.thumbprint;
  }

  /**
   * Reads the key again when its file changed. A key that no longer loads
   * keeps the one held. A changed key drops every token.
   */
  reloadKey(): boolean {
    const modifiedMs = mtime(this.keyPath);
    if (modifiedMs === this.loaded.modifiedMs) return false;
    const loaded = readKey(this.keyPath);
    const changed = this.loaded.key.thumbprint !== loaded.key.thumbprint;
    this.loaded = loaded;
    if (changed) {
      delete this.tokens.pep;
      delete this.tokens.audit;
      delete this.tokens.access;
    }
    return changed;
  }

  /** Whether a token is held for `audience`. */
  holds(audience: AudienceName): boolean {
    return this.fresh(audience) !== undefined;
  }

  /** Drops the token held for `audience` when it is still `token`. */
  dropToken(audience: AudienceName, token: string): void {
    if (this.tokens[audience]?.value === token) delete this.tokens[audience];
  }

  /** The token for `audience`: the one held, or one fetch shared by waiters. */
  async token(audience: AudienceName): Promise<string> {
    const held = this.fresh(audience);
    if (held) return held;
    const previous = this.gates[audience];
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.gates[audience] = previous.then(() => gate);
    await previous;
    try {
      const again = this.fresh(audience);
      if (again) return again;
      const refused = this.refusedUntil[audience];
      if (refused && Date.now() < refused.until) throw new PepError('refused', refused.why);
      try {
        const fetched = await this.fetch(audience);
        this.tokens[audience] = fetched;
        delete this.refusedUntil[audience];
        return fetched.value;
      } catch (error) {
        if (error instanceof PepError && error.code === 'refused') {
          this.refusedUntil[audience] = { until: Date.now() + REFUSED_HOLD_MS, why: error.message };
        }
        throw error;
      }
    } finally {
      release();
    }
  }

  /**
   * One call to a resource of `audience`. A nonce demand is answered once,
   * and a refused token is replaced once. A call with no token is not made.
   */
  async call(
    audience: AudienceName,
    method: string,
    url: string,
    accept: string,
    extra: [string, string][] = [],
    body?: Body,
  ): Promise<Answer> {
    const role = AUDIENCES[audience].scope;
    let nonceRetried = false;
    let tokenReplaced = false;
    for (;;) {
      const token = await this.token(audience);
      const nonce = this.nonce(url, role);
      const headers: [string, string][] = [
        ['Authorization', `DPoP ${token}`],
        ['DPoP', this.proof(method, url, token, nonce)],
        ['Accept', accept],
        ...extra,
      ];
      const answer = await this.client.send(method, url, headers, body);
      this.rememberNonce(url, role, answer);
      if (answer.status === 401) {
        const challenge = answer.wwwAuthenticate.toLowerCase();
        if (challenge.includes('use_dpop_nonce') && !nonceRetried && answer.dpopNonce.length > 0) {
          nonceRetried = true;
          continue;
        }
        if (challenge.includes('invalid_token') && !tokenReplaced) {
          tokenReplaced = true;
          this.dropToken(audience, token);
          continue;
        }
      }
      return answer;
    }
  }

  private fresh(audience: AudienceName): string | undefined {
    const held = this.tokens[audience];
    if (held && Date.now() < held.renewAt) return held.value;
    return undefined;
  }

  private nonce(url: string, role: string): string | undefined {
    return this.nonces.get(`${originOf(url)} ${role}`);
  }

  private rememberNonce(url: string, role: string, answer: Answer): void {
    const nonce = answer.dpopNonce.trim();
    if (nonce.length > 0) this.nonces.set(`${originOf(url)} ${role}`, nonce);
  }

  private proof(method: string, url: string, token: string | undefined, nonce: string | undefined): string {
    const claims: { [key: string]: Json } = { jti: randomId(), htm: method, htu: htu(url), iat: nowSeconds() };
    if (token !== undefined) claims['ath'] = b64url(createHash('sha256').update(token).digest());
    if (nonce !== undefined) claims['nonce'] = nonce;
    const jwk: { [key: string]: Json } = {};
    for (const key of Object.keys(this.loaded.key.jwk)) {
      const value = this.loaded.key.jwk[key];
      if (value !== undefined) jwk[key] = value;
    }
    return this.loaded.key.jws({ typ: 'dpop+jwt', jwk }, claims);
  }

  private assertion(audience: string): string {
    const now = nowSeconds();
    return this.loaded.key.jws(
      { typ: 'JWT' },
      { iss: this.name, sub: this.name, aud: audience, iat: now, exp: now + ASSERTION_LIFETIME_S, jti: randomId() },
    );
  }

  private async fetch(audience: AudienceName): Promise<Held> {
    const tokenUrl = `${this.serviceBase}${TOKEN_PATH}`;
    const spec = AUDIENCES[audience];
    let retried = false;
    for (;;) {
      const nonce = this.nonce(tokenUrl, 'token');
      const dpop = this.proof('POST', tokenUrl, undefined, nonce);
      const form: [string, string][] = [
        ['grant_type', JWT_BEARER],
        ['assertion', this.assertion(tokenUrl)],
        ['client_id', this.clientId],
        ['scope', spec.scope],
        ['resource', `${this.serviceBase}${spec.path}`],
      ];
      const answer = await this.client.send(
        'POST',
        tokenUrl,
        [
          ['DPoP', dpop],
          ['Accept', 'application/json'],
        ],
        { kind: 'form', pairs: form },
      );
      this.rememberNonce(tokenUrl, 'token', answer);
      const json = answer.json();
      const error = isObject(json) ? (asString(json['error']) ?? '') : '';
      if (answer.status === 400 && error === 'use_dpop_nonce' && !retried && answer.dpopNonce.length > 0) {
        retried = true;
        continue;
      }
      if (answer.status !== 200) {
        const description = isObject(json) ? (asString(json['error_description']) ?? '') : '';
        const message = `the token endpoint refused ${spec.scope} for ${this.name}: ${answer.status} ${error} ${description}`.trimEnd();
        throw new PepError('refused', message);
      }
      const value = isObject(json) ? asString(json['access_token']) : undefined;
      if (!value) throw new PepError('transport', 'the token endpoint answered 200 without an access_token');
      const tokenType = isObject(json) ? (asString(json['token_type']) ?? '') : '';
      if (tokenType.toLowerCase() !== 'dpop') throw new PepError('refused', 'the token endpoint issued a token that is not DPoP-bound');
      const expiresIn = (isObject(json) ? asUint(json['expires_in']) : undefined) ?? 60;
      const renewIn = Math.max(0, expiresIn - RENEW_BEFORE_S);
      return { value, renewAt: Date.now() + renewIn * 1000 };
    }
  }
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function originOf(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.origin;
  } catch {
    return '';
  }
}

function mtime(path: string): number | undefined {
  try {
    return statSync(path).mtimeMs;
  } catch {
    return undefined;
  }
}

function readKey(path: string): LoadedKey {
  let pem: string;
  try {
    pem = readFileSync(path, 'utf8');
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new PepError('config', `the assertion key ${path} could not be read: ${message}`);
  }
  return { key: SigningKey.fromPem(pem), modifiedMs: mtime(path) };
}
