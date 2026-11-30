// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { outcome } from '../src/authzen.ts';
import { STATUS_OK, type Decision, type Response } from '../src/engine/engine.ts';

const table = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../src/test/resources/corpus/enforcement.json'), 'utf8'),
) as { cases: { decision: string; obligations: string[]; 'deny-biased': boolean }[] };

function decision(name: string): Decision {
  if (name === 'Permit' || name === 'Deny' || name === 'NotApplicable') return name;
  return 'Indeterminate';
}

describe('enforcement', () => {
  it('every row of the table is enforced deny-biased', () => {
    assert.equal(table.cases.length, 7);
    const wrong: string[] = [];
    table.cases.forEach((caseFile, index) => {
      const response: Response = {
        decision: decision(caseFile.decision),
        obligations: caseFile.obligations.map((id) => ({ id, assignments: [] })),
        advice: [],
        statusCode: caseFile.decision === 'Indeterminate' ? 'urn:oasis:names:tc:xacml:1.0:status:missing-attribute' : STATUS_OK,
      };
      const got = outcome(response, undefined, false);
      if (got.decision !== caseFile['deny-biased']) wrong.push(`case ${index}: allowed ${got.decision}`);
    });
    assert.deepEqual(wrong, []);
  });

  it('only a processing or syntax error is a fault', () => {
    const indeterminate = (status: string): Response => ({
      decision: 'Indeterminate',
      obligations: [],
      advice: [],
      statusCode: status,
    });
    const missing = outcome(indeterminate('urn:oasis:names:tc:xacml:1.0:status:missing-attribute'), undefined, false);
    assert.equal(missing.decision, false);
    assert.equal(missing.fault, false);
    for (const status of ['urn:oasis:names:tc:xacml:1.0:status:processing-error', 'urn:oasis:names:tc:xacml:1.0:status:syntax-error']) {
      const got = outcome(indeterminate(status), undefined, false);
      assert.equal(got.decision, false);
      assert.equal(got.fault, true, status);
    }
  });
});
