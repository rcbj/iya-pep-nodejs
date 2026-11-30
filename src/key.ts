// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { createHash, createPrivateKey, randomBytes, sign, type KeyObject } from 'node:crypto';
import { PepError } from './error.ts';
import type { Json } from './json.ts';

/** The smallest RSA modulus accepted, in bits. */
export const MIN_RSA_BITS = 2048;

export function b64url(data: Buffer | Uint8Array | string): string {
  const buffer = typeof data === 'string' ? Buffer.from(data) : Buffer.from(data);
  return buffer.toString('base64url');
}

export interface PublicJwk {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
  [key: string]: Json | undefined;
}

/** A loaded signing key, its public JWK and its RFC 7638 thumbprint. */
export class SigningKey {
  readonly alg: 'ES256' | 'RS256';
  readonly jwk: PublicJwk;
  readonly thumbprint: string;
  private readonly key: KeyObject;

  private constructor(alg: 'ES256' | 'RS256', key: KeyObject, jwk: PublicJwk, thumbprint: string) {
    this.alg = alg;
    this.key = key;
    this.jwk = jwk;
    this.thumbprint = thumbprint;
  }

  /** Reads a PEM private key: PKCS #8, SEC 1, or PKCS #1. */
  static fromPem(pem: string): SigningKey {
    let key: KeyObject;
    try {
      key = createPrivateKey(pem);
    } catch {
      throw new PepError('config', 'the assertion key is neither an EC P-256 nor an RSA private key in PEM');
    }
    if (key.asymmetricKeyType === 'ec') {
      const curve = key.asymmetricKeyDetails?.namedCurve;
      if (curve !== 'prime256v1') {
        throw new PepError('config', 'the assertion key is neither an EC P-256 nor an RSA private key in PEM');
      }
      const exported = key.export({ format: 'jwk' }) as { x?: string; y?: string };
      const x = exported.x ?? '';
      const y = exported.y ?? '';
      const jwk: PublicJwk = { kty: 'EC', crv: 'P-256', x, y };
      const canonical = `{"crv":"P-256","kty":"EC","x":"${x}","y":"${y}"}`;
      return new SigningKey('ES256', key, jwk, b64url(createHash('sha256').update(canonical).digest()));
    }
    if (key.asymmetricKeyType === 'rsa') {
      const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
      if (bits < MIN_RSA_BITS) {
        throw new PepError('config', `the assertion key is RSA of ${bits} bits; at least ${MIN_RSA_BITS} are required`);
      }
      const exported = key.export({ format: 'jwk' }) as { n?: string; e?: string };
      const n = exported.n ?? '';
      const e = exported.e ?? '';
      const jwk: PublicJwk = { kty: 'RSA', n, e };
      const canonical = `{"e":"${e}","kty":"RSA","n":"${n}"}`;
      return new SigningKey('RS256', key, jwk, b64url(createHash('sha256').update(canonical).digest()));
    }
    throw new PepError('config', 'the assertion key is neither an EC P-256 nor an RSA private key in PEM');
  }

  /** A compact JWS of `claims` under `header` (to which `alg` is added). */
  jws(header: { [key: string]: Json }, claims: { [key: string]: Json }): string {
    const full: { [key: string]: Json } = {};
    for (const key of Object.keys(header)) full[key] = header[key]!;
    full['alg'] = this.alg;
    const input = `${b64url(JSON.stringify(full))}.${b64url(JSON.stringify(claims))}`;
    const signature =
      this.alg === 'ES256'
        ? sign('sha256', Buffer.from(input), { key: this.key, dsaEncoding: 'ieee-p1363' })
        : sign('sha256', Buffer.from(input), this.key);
    return `${input}.${b64url(signature)}`;
  }
}

function member(jwk: { [key: string]: Json }, name: string): string | undefined {
  const value = jwk[name];
  return typeof value === 'string' ? value : undefined;
}

/** The RFC 7638 thumbprint of a public JWK (EC, RSA or OKP). */
export function jwkThumbprint(jwk: { [key: string]: Json }): string | undefined {
  const kty = member(jwk, 'kty');
  let canonical: string;
  if (kty === 'EC') {
    const crv = member(jwk, 'crv');
    const x = member(jwk, 'x');
    const y = member(jwk, 'y');
    if (!crv || !x || !y) return undefined;
    canonical = `{"crv":"${crv}","kty":"EC","x":"${x}","y":"${y}"}`;
  } else if (kty === 'RSA') {
    const e = member(jwk, 'e');
    const n = member(jwk, 'n');
    if (!e || !n) return undefined;
    canonical = `{"e":"${e}","kty":"RSA","n":"${n}"}`;
  } else if (kty === 'OKP') {
    const crv = member(jwk, 'crv');
    const x = member(jwk, 'x');
    if (!crv || !x) return undefined;
    canonical = `{"crv":"${crv}","kty":"OKP","x":"${x}"}`;
  } else return undefined;
  return b64url(createHash('sha256').update(canonical).digest());
}

/** The RFC 7638 thumbprint of a PEM private key's public half. */
export function pemThumbprint(pem: string): string | undefined {
  try {
    return SigningKey.fromPem(pem).thumbprint;
  } catch {
    return undefined;
  }
}

/** 128 random bits as hex, for a `jti`. */
export function randomId(): string {
  return randomBytes(16).toString('hex');
}
