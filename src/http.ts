// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { X509Certificate } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import { PepError } from './error.ts';
import type { Json } from './json.ts';
import { USER_AGENT } from './version.ts';

/** The most a response body may be. */
export const MAX_BODY = 8 * 1024 * 1024;

/** One answer. Any status is an answer; only a transport failure is an error. */
export class Answer {
  status = 0;
  contentType = '';
  body = '';
  /** `DPoP-Nonce`, or empty. */
  dpopNonce = '';
  /** `WWW-Authenticate`, every value joined, or empty. */
  wwwAuthenticate = '';
  /** `ETag`, or empty. */
  etag = '';
  /** Every response header, by lower-case name; several values joined with ", ". */
  headers: { [name: string]: string } = {};

  /** One response header by name in any case, or undefined. */
  header(name: string): string | undefined {
    return this.headers[name.toLowerCase()];
  }

  json(): Json {
    try {
      return JSON.parse(this.body) as Json;
    } catch {
      return null;
    }
  }
}

export type Body = { kind: 'json'; value: Json } | { kind: 'form'; pairs: [string, string][] } | { kind: 'xml'; text: string };

/** An HTTP client. Redirects are not followed and the proxy environment is ignored. */
export class Client {
  private readonly timeoutMs: number;
  private readonly ca: string[] | undefined;

  private constructor(timeoutMs: number, ca: string[] | undefined) {
    this.timeoutMs = timeoutMs;
    this.ca = ca;
  }

  /**
   * `ca` is PEM trust anchors added to the platform's roots, or empty.
   * A value that is not a certificate is refused here, before anything is dialled.
   */
  static create(ca: string, timeoutMs: number): Client {
    const blocks = pemBlocks(ca);
    if (ca.trim().length > 0 && blocks.length === 0) throw new PepError('config', 'tlsCa holds no PEM certificate');
    for (const block of blocks) {
      try {
        new X509Certificate(block);
      } catch {
        throw new PepError('config', 'tlsCa is not a PEM trust anchor');
      }
    }
    return new Client(timeoutMs, blocks.length === 0 ? undefined : trustStore(blocks));
  }

  /** Sends one request. Any status is an `Answer`; only a transport failure is an error. */
  send(method: string, url: string, headers: [string, string][], body: Body | undefined): Promise<Answer> {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch (error) {
      return Promise.reject(new PepError('transport', `${url}: ${error instanceof Error ? error.message : error}`));
    }
    const lib = parsed.protocol === 'https:' ? https : http;
    const headerMap: http.OutgoingHttpHeaders = { 'User-Agent': USER_AGENT, Accept: '*/*' };
    for (const [name, value] of headers) headerMap[name] = value;
    let payload: Buffer | undefined;
    if (body?.kind === 'json') {
      payload = Buffer.from(JSON.stringify(body.value));
      headerMap['Content-Type'] = 'application/json';
    } else if (body?.kind === 'form') {
      const params = new URLSearchParams();
      for (const [key, value] of body.pairs) params.append(key, value);
      payload = Buffer.from(params.toString());
      headerMap['Content-Type'] = 'application/x-www-form-urlencoded';
    } else if (body?.kind === 'xml') {
      payload = Buffer.from(body.text);
      headerMap['Content-Type'] = 'application/xml';
    } else if (method === 'POST') {
      payload = Buffer.alloc(0);
    }
    if (payload) headerMap['Content-Length'] = payload.length;
    const options: https.RequestOptions = {
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port === '' ? undefined : parsed.port,
      path: `${parsed.pathname}${parsed.search}`,
      method,
      headers: headerMap,
      timeout: this.timeoutMs,
      servername: parsed.hostname,
    };
    if (this.ca) options.ca = this.ca;
    // `timeout` above is the socket's idle timeout: it fires only after that
    // long with nothing received, so a server that drips a byte at a time
    // would hold the request, and the decision waiting on it, for ever. The
    // signal is the overall deadline, connection to last byte, as the Rust
    // package's request timeout is.
    const deadline = AbortSignal.timeout(this.timeoutMs);
    options.signal = deadline;
    return new Promise((resolve, reject) => {
      let response: http.IncomingMessage | undefined;
      const late = (): void => {
        response?.destroy();
        reject(new PepError('transport', `${url}: no complete answer within ${this.timeoutMs} ms`));
      };
      if (deadline.aborted) {
        late();
        return;
      }
      deadline.addEventListener('abort', late, { once: true });
      const done = (): void => deadline.removeEventListener('abort', late);
      const req = lib.request(options, (res) => {
        response = res;
        const chunks: Buffer[] = [];
        let size = 0;
        let failed = false;
        res.on('data', (chunk: Buffer) => {
          if (failed) return;
          size += chunk.length;
          if (size > MAX_BODY) {
            failed = true;
            done();
            res.destroy();
            reject(new PepError('transport', `${url} answered more than ${MAX_BODY} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          done();
          if (failed) return;
          const answer = new Answer();
          answer.status = res.statusCode ?? 0;
          answer.contentType = headerFirst(res.headers['content-type']);
          answer.dpopNonce = headerFirst(res.headers['dpop-nonce']);
          answer.wwwAuthenticate = headerJoin(res.headers['www-authenticate']);
          answer.etag = headerFirst(res.headers['etag']);
          for (const [name, value] of Object.entries(res.headers)) {
            if (value !== undefined) answer.headers[name] = Array.isArray(value) ? value.join(', ') : value;
          }
          answer.body = Buffer.concat(chunks).toString('utf8');
          resolve(answer);
        });
        res.on('error', (error) => {
          done();
          if (!failed) reject(new PepError('transport', `${url}: ${error.message}`));
        });
      });
      req.on('timeout', () => req.destroy(new Error('timeout')));
      req.on('error', (error) => {
        if (deadline.aborted) {
          late();
          return;
        }
        done();
        reject(new PepError('transport', `${url}: ${error.message}`));
      });
      if (payload) req.end(payload);
      else req.end();
    });
  }
}

function headerFirst(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value[0] ?? '';
  return value ?? '';
}

function headerJoin(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value.join(', ');
  return value ?? '';
}

/** Each PEM certificate in `ca`, once. */
export function pemBlocks(ca: string): string[] {
  const seen: string[] = [];
  for (const part of ca.split('-----END CERTIFICATE-----')) {
    const block = part.trim();
    if (!block.includes('BEGIN CERTIFICATE')) continue;
    const pem = `${block}\n-----END CERTIFICATE-----\n`;
    if (!seen.includes(pem)) seen.push(pem);
  }
  return seen;
}

/** Platform roots plus `extras`, each certificate once, by fingerprint. */
function trustStore(extras: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const add = (pem: string): void => {
    let fingerprint: string;
    try {
      fingerprint = new X509Certificate(pem).fingerprint256;
    } catch {
      return;
    }
    if (seen.has(fingerprint)) return;
    seen.add(fingerprint);
    out.push(pem);
  };
  for (const pem of tls.rootCertificates) add(pem);
  for (const pem of extras) add(pem);
  return out;
}

/** `url` without its query and fragment: a DPoP proof's `htu`. */
export function htu(url: string): string {
  const end = url.search(/[?#]/);
  return end < 0 ? url : url.slice(0, end);
}
