// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { base, DEFAULT_CLIENT_ID, fromJson, realm } from '../src/config.ts';
import { PepError } from '../src/error.ts';
import type { Json } from '../src/json.ts';

function section(extra: { [key: string]: Json }): Json {
  return { name: 'pep-1', assertionKey: '/k.pem', mode: 'central', ...extra };
}

function refused(extra: { [key: string]: Json }, mentions: string): void {
  assert.throws(
    () => fromJson(section(extra), 'https://sts.example', 'app'),
    (error: unknown) => error instanceof PepError && error.message.includes(mentions),
    JSON.stringify(extra),
  );
}

describe('config', () => {
  // The Rust package's `config::tests::a_section_reads_with_defaults_and_refuses_unknown_members`.
  it('a section reads with defaults and refuses unknown members', () => {
    const defaulted = fromJson({ name: 'pep-1', assertionKey: '/k.pem' }, 'https://sts.example/realm/r1/', 'app');
    assert.equal(defaulted.mode, 'local', 'local is the default');
    const c = fromJson(section({}), 'https://sts.example/realm/r1/', 'app');
    assert.equal(c.clientId, DEFAULT_CLIENT_ID);
    assert.equal(base(c), 'https://sts.example/realm/r1');
    assert.equal(realm(c), 'r1');
    assert.equal(c.fallbackPollMs, 300_000);
    assert.throws(() => fromJson({ name: 'p', assertionKey: 'k', polIntervalMs: 5 }, 'https://s', 'a'), /polIntervalMs/);
  });

  // The Rust package's `config::tests::bad_values_are_refused`.
  it('bad values are refused', () => {
    refused({ mode: 'remote' }, 'pep.mode');
    refused({ name: 'a b' }, 'pep.name');
    refused({ pdpUrl: 'ftp://x' }, 'pep.pdpUrl');
    refused({ pollIntervalMs: 10 }, 'pep.pollIntervalMs');
    refused({ permitCacheMs: 120000 }, 'pep.permitCacheMs');
    refused({ application: '' }, 'pep.application');
    assert.equal(realm(fromJson(section({}), 'https://sts.example', 'a')), '');
  });

  it('permitCacheMaxEntries defaults to 10000 and is refused outside 1 to 1000000', () => {
    assert.equal(fromJson(section({}), 'https://sts.example', 'app').permitCacheMaxEntries, 10_000);
    for (const value of [1, 64, 1_000_000]) {
      assert.equal(fromJson(section({ permitCacheMaxEntries: value }), 'https://sts.example', 'app').permitCacheMaxEntries, value);
    }
    for (const value of [0, 1_000_001, -1, 2.5, '100'] as Json[]) refused({ permitCacheMaxEntries: value }, 'pep.permitCacheMaxEntries');
  });

  it('a pdpUrl with a query or a fragment is refused, even an empty one', () => {
    for (const pdpUrl of [
      'https://sts.example/?',
      'https://sts.example/realm/r1?',
      'https://sts.example/#',
      'https://sts.example/realm/r1#',
      'https://sts.example/?#',
      'https://sts.example/?a=b',
      'https://sts.example/#top',
    ]) {
      refused({ pdpUrl }, 'pep.pdpUrl');
    }
    for (const pdpUrl of ['https://sts.example', 'https://sts.example/realm/r1/', 'http://localhost:8081/realm/a%3Fb']) {
      assert.doesNotThrow(() => fromJson(section({ pdpUrl }), 'https://sts.example', 'app'), pdpUrl);
    }
  });
});
