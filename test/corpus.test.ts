// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import {
  NoResolver,
  Policies,
  type Assignment,
  type AttributeValue,
  type Decision,
  type Obligation,
  type PolicyDocument,
  type Request,
} from '../src/engine/engine.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CORPUS = join(ROOT, 'src/test/resources/corpus');
const CORPUS_VERSION = 1;
const CORPUS_SHA256 = 'd28672aefda0f4c4d6135afce21ac32030b66f4502043d5ebc6f17351d31cc91';

function readJson(path: string): Record<string, unknown> {
  return JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
}

function manifest(): Record<string, unknown> {
  return readJson(join(CORPUS, 'MANIFEST.json'));
}

function caseFiles(): string[] {
  return readdirSync(join(CORPUS, 'oasis'))
    .filter((name) => name.endsWith('.json'))
    .sort()
    .map((name) => join(CORPUS, 'oasis', name));
}

/** `YYYY-MM-DDTHH:MM:SSZ` as seconds since the epoch. */
function instant(text: string): number {
  const number = (from: number, to: number): number => {
    const n = Number(text.slice(from, to));
    if (!Number.isInteger(n)) throw new Error(`now is not a UTC instant: ${text}`);
    return n;
  };
  if (text.length !== 20 || !text.endsWith('Z')) throw new Error(`now is not a UTC instant: ${text}`);
  const year = number(0, 4);
  const month = number(5, 7);
  const day = number(8, 10);
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * ((month + 9) % 12) + 2) / 5) + day - 1;
  const days = era * 146097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719468;
  return days * 86400 + number(11, 13) * 3600 + number(14, 16) * 60 + number(17, 19);
}

function string(v: Record<string, unknown>, key: string): string {
  const value = v[key];
  if (typeof value !== 'string') throw new Error(`missing string ${key}`);
  return value;
}

function optional(v: Record<string, unknown>, key: string): string | undefined {
  const value = v[key];
  return typeof value === 'string' ? value : undefined;
}

function array(v: Record<string, unknown>, key: string): Record<string, unknown>[] {
  const value = v[key];
  if (!Array.isArray(value)) return [];
  return value as Record<string, unknown>[];
}

function policies(caseFile: Record<string, unknown>): PolicyDocument[] {
  return array(caseFile, 'policies').map((p) => ({
    policyId: string(p, 'policyId'),
    kind: string(p, 'kind'),
    version: string(p, 'version'),
    isRoot: p['isRoot'] === true,
    document: string(p, 'document'),
  }));
}

function requestOf(caseFile: Record<string, unknown>): Request {
  const r = caseFile['request'] as Record<string, unknown>;
  return {
    returnPolicyIdList: r['returnPolicyIdList'] === true,
    combinedDecision: r['combinedDecision'] === true,
    categories: array(r, 'categories').map((c) => ({
      category: string(c, 'category'),
      hasContent: c['hasContent'] === true,
      attributes: array(c, 'attributes').map((a) => ({
        attributeId: string(a, 'attributeId'),
        issuer: optional(a, 'issuer'),
        includeInResult: a['includeInResult'] === true,
        values: array(a, 'values').map(
          (v): AttributeValue => ({ dataType: string(v, 'dataType'), value: string(v, 'value') }),
        ),
      })),
    })),
  };
}

function obligations(list: Record<string, unknown>[]): Obligation[] {
  return list.map((o) => ({
    id: string(o, 'id'),
    assignments: array(o, 'assignments').map(
      (a): Assignment => ({
        attributeId: string(a, 'attributeId'),
        category: optional(a, 'category'),
        issuer: optional(a, 'issuer'),
        dataType: string(a, 'dataType'),
        value: string(a, 'value'),
      }),
    ),
  }));
}

function sameMultiset<T>(expected: T[], got: T[], same: (a: T, b: T) => boolean): boolean {
  if (expected.length !== got.length) return false;
  const used = new Array<boolean>(got.length).fill(false);
  return expected.every((e) => {
    const i = got.findIndex((g, index) => !used[index] && same(e, g));
    if (i < 0) return false;
    used[i] = true;
    return true;
  });
}

function sameAssignment(a: Assignment, b: Assignment): boolean {
  return (
    a.attributeId === b.attributeId &&
    a.category === b.category &&
    a.issuer === b.issuer &&
    a.dataType === b.dataType &&
    a.value === b.value
  );
}

function sameObligation(a: Obligation, b: Obligation): boolean {
  return a.id === b.id && sameMultiset(a.assignments, b.assignments, sameAssignment);
}

function decision(text: string): Decision {
  if (text === 'Permit' || text === 'Deny' || text === 'NotApplicable' || text === 'Indeterminate') return text;
  throw new Error(`not a decision: ${text}`);
}

/**
 * The digest the corpus generator writes into the manifest
 * (iya-sts `rust/crates/sts-xacml/tests/pep_corpus.rs`): for each case in
 * name order, its name and then its file; then `enforcement.json` and that
 * file. `alter` lets a test change what is read.
 */
function corpusDigest(alter: (path: string, bytes: Buffer) => Buffer = (_path, bytes) => bytes): string {
  const hash = createHash('sha256');
  const names = readdirSync(join(CORPUS, 'oasis'))
    .filter((name) => name.endsWith('.json'))
    .map((name) => name.slice(0, -'.json'.length))
    .sort();
  for (const name of names) {
    const path = join(CORPUS, 'oasis', `${name}.json`);
    hash.update(name);
    hash.update(alter(path, readFileSync(path)));
  }
  const enforcement = join(CORPUS, 'enforcement.json');
  hash.update('enforcement.json');
  hash.update(alter(enforcement, readFileSync(enforcement)));
  return hash.digest('hex');
}

describe('corpus', () => {
  it('pins the corpus version and digest', () => {
    const file = manifest();
    assert.equal(file['version'], CORPUS_VERSION);
    assert.equal(file['sha256'], CORPUS_SHA256);
    assert.equal(corpusDigest(), CORPUS_SHA256, 'the files are the corpus the manifest names');
  });

  it('every case file is present', () => {
    const file = manifest();
    assert.equal((file['cases'] as Record<string, unknown>)['oasis'], caseFiles().length);
  });

  it('the digest moves when a case changes', () => {
    const files = caseFiles();
    const changed = corpusDigest((path, bytes) => (path === files[0] ? Buffer.concat([bytes, Buffer.from(' ')]) : bytes));
    assert.notEqual(changed, CORPUS_SHA256);
    const enforcement = corpusDigest((path, bytes) => (path.endsWith('enforcement.json') ? Buffer.from('{}') : bytes));
    assert.notEqual(enforcement, CORPUS_SHA256);
  });

  it('every oasis case gets the reference answer', () => {
    const file = manifest();
    const now = instant(String(file['now']));
    const files = caseFiles();
    const mismatches: string[] = [];
    for (const path of files) {
      const caseFile = readJson(path);
      const name = string(caseFile, 'name');
      let compiled: Policies;
      try {
        compiled = Policies.compile(policies(caseFile));
      } catch (error) {
        mismatches.push(`${name}: does not compile: ${error instanceof Error ? error.message : error}`);
        continue;
      }
      const response = compiled.evaluate(requestOf(caseFile), now, NoResolver);
      const expected = caseFile['expected'] as Record<string, unknown>;
      const want = decision(typeof expected['decision'] === 'string' ? expected['decision'] : '');
      if (response.decision !== want) {
        mismatches.push(`${name}: decision ${want}, got ${response.decision} (${response.statusCode})`);
      }
      for (const key of ['obligations', 'advice'] as const) {
        const wantObligations = obligations(array(expected, key));
        const got = key === 'obligations' ? response.obligations : response.advice;
        if (!sameMultiset(wantObligations, got, sameObligation)) {
          mismatches.push(
            `${name}: ${key} ${JSON.stringify(wantObligations)}, got ${JSON.stringify(got)}`,
          );
        }
      }
    }
    assert.equal(
      mismatches.length,
      0,
      `${mismatches.length} of ${files.length} cases differ from the reference:\n${mismatches.slice(0, 40).join('\n')}`,
    );
  });
});
