// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  asRefusal,
  catalogueFromPull,
  mapEvaluation,
  outcome,
  readRow,
  type Catalogue,
  type Row,
  type Trusted,
} from '../src/authzen.ts';
import { ACCESS_SUBJECT, ACTION, ENVIRONMENT, RESOURCE, STATUS_OK, STRING, type Request, type Response } from '../src/engine/engine.ts';
import { isObject, type Json } from '../src/json.ts';

const TABLE = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../src/test/resources/authzen/authzen_cases.json'), 'utf8'),
) as { [key: string]: Json };

const SUPPLIED = 'urn:sts:xacml:authzen:supplied';
const FIXED = [
  'urn:oasis:names:tc:xacml:1.0:subject:subject-id',
  'urn:sts:xacml:authzen:subject-type',
  'urn:oasis:names:tc:xacml:1.0:action:action-id',
  'urn:oasis:names:tc:xacml:1.0:resource:resource-id',
  'urn:sts:xacml:authzen:resource-type',
  'urn:sts:xacml:protocol',
  'urn:sts:xacml:realm',
  'urn:sts:xacml:authzen:caller',
  'urn:sts:xacml:authzen:application',
  SUPPLIED,
];

function trusted(): Trusted {
  return { realm: 'acme', caller: 'cn=pep-1,ou=users,dc=acme', application: 'portal', fga: false };
}

function what(caseFile: { [key: string]: Json }): string {
  return typeof caseFile['what'] === 'string' ? caseFile['what'] : '?';
}

function suppliedOf(request: Request): string[] {
  return request.categories.flatMap((category) =>
    category.attributes.filter((attribute) => attribute.attributeId === SUPPLIED).flatMap((attribute) => attribute.values.map((value) => value.value)),
  );
}

function mappedOf(request: Request): Json {
  return request.categories.flatMap((category) =>
    category.attributes
      .filter((attribute) => !FIXED.includes(attribute.attributeId))
      .map((attribute) => ({ attributeId: attribute.attributeId, values: attribute.values.map((value) => value.value) })),
  );
}

type Case = { [key: string]: Json };

/** A section of the table: an array of objects, or a failure naming the malformed entry. */
function section(name: string, failures: string[], table: Case = TABLE): Case[] {
  const list = table[name];
  if (!Array.isArray(list)) {
    failures.push(`${name}: not an array`);
    return [];
  }
  const cases: Case[] = [];
  list.forEach((entry, index) => {
    if (isObject(entry)) cases.push(entry);
    else failures.push(`${name}[${index}]: malformed case ${JSON.stringify(entry)}`);
  });
  return cases;
}

function total(name: string): number {
  const list = TABLE[name];
  return Array.isArray(list) ? list.length : 0;
}

function runCatalogue(failures: string[]): number {
  let passed = 0;
  for (const caseFile of section('catalogue', failures)) {
    let got = '';
    try {
      readRow(caseFile['value'] ?? null);
    } catch (error) {
      got = asRefusal(error)?.code ?? 'throw';
    }
    const want = typeof caseFile['code'] === 'string' ? caseFile['code'] : '';
    if (got === want) passed += 1;
    else failures.push(`catalogue ${what(caseFile)}: code ${got}, want ${want}`);
  }
  return passed;
}

function runRequests(failures: string[]): number {
  const rows = (Array.isArray(TABLE['rows']) ? TABLE['rows'] : []).map((value) => readRow(value));
  const catalogue: Catalogue = { rows, obligationsProfile: false, fgaApplications: [] };
  let passed = 0;
  for (const caseFile of section('requests', failures)) {
    const before = failures.length;
    let mapped;
    let refusal;
    try {
      mapped = mapEvaluation(caseFile['body'] ?? null, catalogue, trusted());
    } catch (error) {
      refusal = asRefusal(error);
      if (!refusal) failures.push(`request ${what(caseFile)}: ${error}`);
    }
    const want = typeof caseFile['code'] === 'string' ? caseFile['code'] : '';
    if (mapped && want.length > 0) failures.push(`request ${what(caseFile)}: accepted, want ${want}`);
    if (refusal && refusal.code !== want) failures.push(`request ${what(caseFile)}: code ${refusal.code}, want ${want} (${refusal.message})`);
    else if (refusal && refusal.status !== 400) failures.push(`request ${what(caseFile)}: status ${refusal.status}, want 400`);
    if (mapped && caseFile['supplied'] !== undefined && JSON.stringify(suppliedOf(mapped.request)) !== JSON.stringify(caseFile['supplied'])) {
      failures.push(`request ${what(caseFile)}: supplied ${JSON.stringify(suppliedOf(mapped.request))}, want ${JSON.stringify(caseFile['supplied'])}`);
    }
    if (mapped && caseFile['attributes'] !== undefined && JSON.stringify(mappedOf(mapped.request)) !== JSON.stringify(caseFile['attributes'])) {
      failures.push(`request ${what(caseFile)}: attributes ${JSON.stringify(mappedOf(mapped.request))}, want ${JSON.stringify(caseFile['attributes'])}`);
    }
    if (failures.length === before) passed += 1;
  }
  return passed;
}

function runObligations(failures: string[]): number {
  let passed = 0;
  for (const caseFile of section('obligations', failures)) {
    const said = caseFile['answer'];
    const expect = caseFile['expect'];
    const rawSupported = caseFile['supported'];
    const supportedOk =
      rawSupported === null || (Array.isArray(rawSupported) && rawSupported.every((item) => typeof item === 'string'));
    if (!isObject(said) || !isObject(expect) || !supportedOk) {
      failures.push(`obligations ${what(caseFile)}: malformed case (answer, expect and supported)`);
      continue;
    }
    const text = typeof said['decision'] === 'string' ? said['decision'] : '';
    const decision = text === 'Permit' || text === 'Deny' || text === 'NotApplicable' ? text : 'Indeterminate';
    const response: Response = {
      decision,
      obligations: Array.isArray(said['obligations'])
        ? said['obligations'].map((one) => ({
            id: isObject(one) && typeof one['id'] === 'string' ? one['id'] : '',
            assignments: isObject(one) && Array.isArray(one['assignments'])
              ? one['assignments'].map((assignment) => ({
                  attributeId: isObject(assignment) && typeof assignment['attributeId'] === 'string' ? assignment['attributeId'] : '',
                  category: undefined,
                  issuer: undefined,
                  dataType: STRING,
                  value: isObject(assignment) && typeof assignment['value'] === 'string' ? assignment['value'] : '',
                }))
              : [],
          }))
        : [],
      advice: [],
      statusCode: STATUS_OK,
    };
    const supported = Array.isArray(rawSupported) ? (rawSupported as string[]) : undefined;
    const got = outcome(response, supported, caseFile['profile'] === true);
    const handed = got.handed.map((item) => item.kind);
    const wantHanded = Array.isArray(expect['handed']) ? expect['handed'].filter((item): item is string => typeof item === 'string') : [];
    const wrong: string[] = [];
    if (got.decision !== expect['decision']) wrong.push(`decision ${got.decision}, want ${String(expect['decision'])}`);
    if (JSON.stringify(handed) !== JSON.stringify(wantHanded)) wrong.push(`handed ${JSON.stringify(handed)}, want ${JSON.stringify(wantHanded)}`);
    if (got.obligationProblems.length !== expect['problems']) wrong.push(`${got.obligationProblems.length} problem(s), want ${String(expect['problems'])}`);
    got.handed.forEach((item, index) => {
      const obligation = item.obligation;
      const shaped =
        isObject(obligation) &&
        obligation['id'] === `obligation-${index + 1}` &&
        obligation['type'] === item.kind &&
        isObject(obligation['properties']);
      if (!shaped) wrong.push(`handed object ${JSON.stringify(obligation)} is not {id, type, properties}`);
    });
    if (wrong.length === 0) passed += 1;
    else failures.push(`obligations ${what(caseFile)}: ${wrong.join('; ')}`);
  }
  return passed;
}

describe('authzen cases', () => {
  // The Rust package's `agrees_with_the_shared_authzen_table`: every case of
  // every section passes, counted per section, and a malformed case fails.
  it('agrees with the shared table', (t) => {
    const failures: string[] = [];
    const counts = {
      catalogue: [runCatalogue(failures), total('catalogue')],
      requests: [runRequests(failures), total('requests')],
      obligations: [runObligations(failures), total('obligations')],
    };
    t.diagnostic(
      `authzen_cases: ${Object.entries(counts)
        .map(([name, [passed, all]]) => `${name} ${passed}/${all}`)
        .join(', ')}; binding skipped (token exchange)`,
    );
    for (const [name, [passed, all]] of Object.entries(counts)) {
      assert.ok(all! > 0, `the ${name} section has cases`);
      assert.equal(passed, all, `${name}: ${passed} of ${all} passed\n${failures.slice(0, 30).join('\n')}`);
    }
    assert.equal(failures.length, 0, failures.slice(0, 30).join('\n'));
  });

  it('a malformed case is a failure, not passed over', () => {
    const failures: string[] = [];
    const cases = section('catalogue', failures, { catalogue: [{ what: 'ok' }, 7, null] });
    assert.equal(cases.length, 1);
    assert.equal(failures.length, 2);
    section('requests', failures, {});
    assert.match(failures.at(-1) ?? '', /requests: not an array/);
  });

  it('hands a step-up in the service shape', () => {
    const response: Response = {
      decision: 'Permit',
      statusCode: STATUS_OK,
      obligations: [
        {
          id: 'urn:sts:xacml:authzen:obligation:step-up',
          assignments: [
            { attributeId: 'urn:sts:xacml:authzen:acr_value', category: undefined, issuer: undefined, dataType: STRING, value: 'urn:acr:loa2' },
            { attributeId: 'amr_values', category: undefined, issuer: undefined, dataType: STRING, value: 'pwd' },
            { attributeId: 'amr_values', category: undefined, issuer: undefined, dataType: STRING, value: 'otp' },
          ],
        },
      ],
      advice: [],
    };
    const got = outcome(response, ['step-up'], true);
    assert.equal(got.decision, true);
    assert.equal(got.fault, false);
    assert.deepEqual(got.handed[0]?.obligation, {
      id: 'obligation-1',
      type: 'step-up',
      properties: { acr_value: 'urn:acr:loa2', amr_values: ['pwd', 'otp'] },
    });
    const refused = outcome(response, ['step-up'], false);
    assert.equal(refused.decision, false);
    assert.equal(refused.handed.length, 0);
    assert.deepEqual(refused.undischargeable, ['urn:sts:xacml:authzen:obligation:step-up']);
  });

  it('builds the request the container builds', () => {
    const rows = (Array.isArray(TABLE['rows']) ? TABLE['rows'] : []).map((value) => readRow(value));
    const catalogue: Catalogue = { rows, obligationsProfile: false, fgaApplications: [] };
    const body = {
      subject: { type: 'user', id: 'alice', properties: { clearance: 4 } },
      action: { name: 'read' },
      resource: { type: 'document', id: 'doc-1' },
      context: { application: 'portal', source_ip: '192.0.2.25' },
    };
    const mapped = mapEvaluation(body, catalogue, trusted());
    assert.equal(mapped.request.returnPolicyIdList, true);
    assert.equal(mapped.request.combinedDecision, false);
    const order = mapped.request.categories.map((category) => [category.category, category.attributes.map((attribute) => attribute.attributeId)]);
    assert.deepEqual(order, [
      [ACCESS_SUBJECT, ['urn:oasis:names:tc:xacml:1.0:subject:subject-id', 'urn:sts:xacml:authzen:subject-type', 'urn:example:clearance']],
      [ACTION, ['urn:oasis:names:tc:xacml:1.0:action:action-id']],
      [RESOURCE, ['urn:oasis:names:tc:xacml:1.0:resource:resource-id', 'urn:sts:xacml:authzen:resource-type']],
      [
        ENVIRONMENT,
        [
          'urn:sts:xacml:protocol',
          'urn:sts:xacml:realm',
          'urn:sts:xacml:authzen:caller',
          'urn:sts:xacml:authzen:application',
          SUPPLIED,
          'urn:example:source-ip',
        ],
      ],
    ]);
    const all = mapped.request.categories.flatMap((category) => category.attributes);
    assert.ok(all.every((attribute) => attribute.includeInResult && attribute.issuer === undefined));
    const clearance = all.find((attribute) => attribute.attributeId === 'urn:example:clearance');
    assert.equal(clearance?.values[0]?.dataType, 'http://www.w3.org/2001/XMLSchema#integer');
    assert.equal(clearance?.values[0]?.value, '4');
    const bare: Trusted = { realm: '', caller: 'c', application: '', fga: false };
    const empty = mapEvaluation({ subject: { type: 'user', id: 'a' }, action: { name: 'r' }, resource: { type: 'd', id: '1' } }, catalogue, bare);
    const env = empty.request.categories.find((category) => category.category.endsWith(':environment'));
    const realm = env?.attributes.find((attribute) => attribute.attributeId === 'urn:sts:xacml:realm');
    assert.equal(realm?.values.length, 0);
    assert.throws(
      () =>
        mapEvaluation(
          { subject: { type: 'user', id: 'a' }, action: { name: 'r' }, resource: { type: 'd', id: '1' }, context: { application: 'other' } },
          catalogue,
          trusted(),
        ),
      (error: unknown) => {
        const refusal = asRefusal(error);
        assert.deepEqual(refusal ? [refusal.status, refusal.code] : [], [403, 'STS-AUTHZEN-0025']);
        return true;
      },
    );
  });

  it('reads a pulled catalogue and adds the fga facts', () => {
    const catalogue = catalogueFromPull({
      rows: [
        { object: 'resource', property: 'x', attributeId: 'u:1' },
        { object: 'resource', property: 'x', attributeId: 'u:2' },
        { object: 'subject', property: 'r', attributeId: 'urn:sts:xacml:role' },
      ],
      settings: { obligationsProfile: true },
    });
    assert.equal(catalogue.rows.length, 1);
    assert.equal(catalogue.rows[0]?.attributeId, 'u:1');
    assert.equal(catalogue.obligationsProfile, true);
    assert.equal(catalogueFromPull({ rows: [] }).obligationsProfile, false);
    assert.throws(() => catalogueFromPull({}));
    const fga = catalogueFromPull({ rows: [], settings: {}, fgaApplications: ['portal'] });
    assert.deepEqual(fga.fgaApplications, ['portal']);
    const body = { subject: { type: 'user', id: 'alice' }, action: { name: 'read' }, resource: { type: 'doc', id: '1' } };
    const plain = mapEvaluation(body, fga, trusted()).request;
    const marked = mapEvaluation(body, fga, { ...trusted(), fga: true }).request;
    const find = (request: Request, category: string, id: string): string[] | undefined =>
      request.categories
        .filter((item) => item.category === category)
        .flatMap((item) => item.attributes)
        .find((attribute) => attribute.attributeId === id)
        ?.values.map((value) => value.value);
    assert.equal(find(plain, RESOURCE, 'urn:sts:xacml:fga:application'), undefined);
    assert.deepEqual(find(marked, RESOURCE, 'urn:sts:xacml:fga:application'), ['portal']);
    assert.deepEqual(find(marked, ENVIRONMENT, 'urn:sts:xacml:fga:stage'), ['access']);
    const last = marked.categories.find((category) => category.category === RESOURCE)?.attributes.at(-1);
    assert.equal(last?.attributeId, 'urn:sts:xacml:fga:application');
  });
});

void readRow;
type _Row = Row;
