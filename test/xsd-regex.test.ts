// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { describe, it } from 'node:test';
import { ACCESS_SUBJECT, NoResolver, Policies, STRING, stringValue, type Request } from '../src/engine/engine.ts';
import { compileXsd } from '../src/engine/xsd-regex.ts';

const NS = 'xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"';
const REGEXP_MATCH = 'urn:oasis:names:tc:xacml:1.0:function:string-regexp-match';

/** A policy that permits when subject-id matches `pattern`, given as a literal. */
function policyText(pattern: string): string {
  return (
    `<Policy ${NS} PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">` +
    `<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="${REGEXP_MATCH}">` +
    `<AttributeValue DataType="${STRING}">${pattern}</AttributeValue>` +
    `<Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-one-and-only">` +
    `<AttributeDesignator Category="${ACCESS_SUBJECT}" AttributeId="subject-id" DataType="${STRING}" MustBePresent="true"/>` +
    `</Apply></Apply></Condition></Rule></Policy>`
  );
}

function matching(pattern: string) {
  const document = policyText(pattern);
  return Policies.compile([{ policyId: 'p', kind: 'Policy', version: '1.0', isRoot: true, document }]);
}

function subject(id: string): Request {
  return {
    returnPolicyIdList: false,
    combinedDecision: false,
    categories: [
      {
        category: ACCESS_SUBJECT,
        hasContent: false,
        attributes: [{ attributeId: 'subject-id', issuer: undefined, includeInResult: false, values: [stringValue(id)] }],
      },
    ],
  };
}

describe('xsd-regex', () => {
  // The Rust package's `xsd_regex::tests::anchored_and_translated`.
  it('anchored and translated', () => {
    const re = compileXsd('bc')!;
    assert.ok(re.test('bc') && !re.test('abcd'));
    assert.ok(!compileXsd('a|b')!.test('ab'));
    assert.ok(compileXsd('\\i\\c*')!.test('x-1'));
    assert.equal(compileXsd('[a-z-[aeiou]]'), undefined);
  });

  it('backreferences and lookaround are refused, as the Rust regex crate refuses them', () => {
    assert.equal(compileXsd('(a)\\1'), undefined);
    assert.equal(compileXsd('a(?=b)'), undefined);
    assert.equal(compileXsd('a(?!b)'), undefined);
    assert.equal(compileXsd('(?<=a)b'), undefined);
  });

  it('a pathological pattern matches in linear time', () => {
    // Under a backtracking engine each of these takes exponential time in
    // the length of the run of `a`: thirty characters is already seconds,
    // and the event loop is blocked meanwhile. The matches run in a child
    // process, so a regression fails here at the deadline instead of
    // hanging the suite.
    const program =
      `import { compileXsd } from ${JSON.stringify(new URL('../src/engine/xsd-regex.ts', import.meta.url).href)};\n` +
      `const value = 'a'.repeat(50000) + '!';\n` +
      `const results = ['(a+)+b', '(a|a)*b', '(a*)*b', '(a|aa)+b', '([a-z]+)*[0-9]'].map((p) => compileXsd(p).test(value));\n` +
      `process.stdout.write(JSON.stringify(results));\n`;
    const began = process.hrtime.bigint();
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', program], { encoding: 'utf8', timeout: 10_000 });
    const millis = Number((process.hrtime.bigint() - began) / 1_000_000n);
    assert.equal(run.signal, null, `the matches were still running after ${millis} ms`);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(JSON.parse(run.stdout), [false, false, false, false, false]);
  });

  it('a pathological pattern in a policy is decided quickly', () => {
    // In a child process, for the reason above.
    const program =
      `import { ACCESS_SUBJECT, NoResolver, Policies, STRING, stringValue } from ${JSON.stringify(new URL('../src/engine/engine.ts', import.meta.url).href)};\n` +
      `const document = ${JSON.stringify(policyText('(a+)+b'))};\n` +
      `const policies = Policies.compile([{ policyId: 'p', kind: 'Policy', version: '1.0', isRoot: true, document }]);\n` +
      `const request = (id) => ({ returnPolicyIdList: false, combinedDecision: false, categories: [{ category: ACCESS_SUBJECT, hasContent: false, attributes: [{ attributeId: 'subject-id', issuer: undefined, includeInResult: false, values: [stringValue(id)] }] }] });\n` +
      `process.stdout.write(JSON.stringify([policies.evaluate(request('a'.repeat(10000) + '!'), 0, NoResolver).decision, policies.evaluate(request('aaab'), 0, NoResolver).decision]));\n`;
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', program], { encoding: 'utf8', timeout: 10_000 });
    assert.equal(run.signal, null, 'the decision was still running at the deadline');
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(JSON.parse(run.stdout), ['NotApplicable', 'Permit']);
  });

  it('\\d, \\w and \\s are Unicode, as the Rust regex crate has them', () => {
    const digit = compileXsd('\\d+')!;
    assert.ok(digit.test('42'));
    assert.ok(digit.test('\u0663\u0664'), 'Arabic-Indic digits are \\p{Nd}');
    assert.ok(digit.test('\u096A'), 'a Devanagari digit is \\p{Nd}');
    assert.ok(!digit.test('\u00B2'), 'a superscript two is No, not Nd');
    assert.ok(!compileXsd('\\D')!.test('\u0663'));
    assert.ok(compileXsd('\\D')!.test('x'));
    const word = compileXsd('\\w+')!;
    for (const value of ['abc_9', '\u00E9t\u00E9', '\u0416\u0438\u0437\u043D\u044C', '\u65E5\u672C', 'e\u0301', '\u2167', '\u200C', '\u24B6', '\u{1D400}']) {
      assert.ok(word.test(value), `\\w matches ${JSON.stringify(value)}`);
    }
    for (const value of ['-', ' ', '!', '\u00A0', '\u{1F600}']) {
      assert.ok(!word.test(value), `\\w does not match ${JSON.stringify(value)}`);
    }
    assert.ok(compileXsd('\\W')!.test('-'));
    assert.ok(!compileXsd('\\W')!.test('\u00E9'));
    const space = compileXsd('\\s')!;
    for (const value of [' ', '\t', '\n', '\r', '\u000B', '\f', '\u0085', '\u00A0', '\u1680', '\u2003', '\u2028', '\u202F', '\u3000']) {
      assert.ok(space.test(value), `\\s matches U+${value.codePointAt(0)!.toString(16)}`);
    }
    assert.ok(!space.test('\u200B'), 'a zero-width space is not White_Space');
    assert.ok(!compileXsd('\\S')!.test('\u3000'));
    assert.ok(compileXsd('\\S')!.test('x'));
  });

  it('escapes inside a character class are its members', () => {
    assert.ok(compileXsd('[\\d-]+')!.test('\u0663-1'));
    assert.ok(compileXsd('[\\w.]+')!.test('\u00E9.a'));
    assert.ok(compileXsd('[^\\s]+')!.test('ab'));
    assert.ok(!compileXsd('[^\\s]+')!.test('a\u3000b'));
    assert.ok(compileXsd('[\\i][\\c]*')!.test('x-1'));
    assert.ok(!compileXsd('[\\i]')!.test('1'));
    assert.ok(compileXsd('[]a]')!.test(']'), 'a ] first in a class is a member');
    for (const pattern of ['[\\W]', '[\\S]', '[\\I]', '[\\C]']) {
      assert.equal(compileXsd(pattern), undefined, `${pattern} cannot be a union, so it is refused`);
    }
  });

  it('a Unicode digit decides a policy as Rust decides it', () => {
    const policies = matching('\\d{3}');
    assert.equal(policies.evaluate(subject('\u0661\u0662\u0663'), 0, NoResolver).decision, 'Permit');
    assert.equal(policies.evaluate(subject('12a'), 0, NoResolver).decision, 'NotApplicable');
  });

  it('a refused pattern in a policy is Indeterminate', () => {
    const response = matching('(a)\\1').evaluate(subject('aa'), 0, NoResolver);
    assert.equal(response.decision, 'Indeterminate');
  });
});
