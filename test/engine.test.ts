// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  ACCESS_SUBJECT,
  NoResolver,
  Policies,
  RESOURCE,
  STATUS_OK,
  STRING,
  stringValue,
  type PolicyDocument,
  type Request,
  type Resolver,
} from '../src/engine/engine.ts';
import { CompileError } from '../src/engine/compile.ts';

const NS = 'xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"';
const F = 'urn:oasis:names:tc:xacml:1.0:function:';
const INTEGER = 'http://www.w3.org/2001/XMLSchema#integer';

function row(id: string, isRoot: boolean, document: string): PolicyDocument {
  const kind = document.trimStart().startsWith('<PolicySet') ? 'PolicySet' : 'Policy';
  return { policyId: id, kind, version: '1.0', isRoot, document };
}

function designator(category: string, id: string, dataType: string, must: boolean): string {
  return `<AttributeDesignator Category="${category}" AttributeId="${id}" DataType="${dataType}" MustBePresent="${must}"/>`;
}

function permitFor(id: string, who: string): string {
  return `<Policy ${NS} PolicyId="${id}" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides"><Target><AnyOf><AllOf><Match MatchId="${F}string-equal"><AttributeValue DataType="${STRING}">${who}</AttributeValue>${designator(ACCESS_SUBJECT, 'subject-id', STRING, false)}</Match></AllOf></AnyOf></Target><Rule RuleId="r" Effect="Permit"/></Policy>`;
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

function setOf(id: string, alg: string, children: string): string {
  return `<PolicySet ${NS} PolicySetId="${id}" PolicyCombiningAlgId="urn:oasis:names:tc:xacml:${alg}"><Target/>${children}</PolicySet>`;
}

describe('engine', () => {
  it('designators cover referenced policies, conditions, variables and obligations', () => {
    const referenced =
      `<Policy ${NS} PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable">` +
      `<VariableDefinition VariableId="age"><Apply FunctionId="${F}integer-one-and-only">${designator(ACCESS_SUBJECT, 'age', INTEGER, true)}</Apply></VariableDefinition>` +
      `<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="${F}integer-greater-than"><VariableReference VariableId="age"/>` +
      `<AttributeValue DataType="${INTEGER}">17</AttributeValue></Apply></Condition>` +
      `<ObligationExpressions><ObligationExpression ObligationId="o" FulfillOn="Permit">` +
      `<AttributeAssignmentExpression AttributeId="mail">${designator(ACCESS_SUBJECT, 'mail', STRING, false)}</AttributeAssignmentExpression>` +
      `</ObligationExpression></ObligationExpressions></Rule></Policy>`;
    const root = setOf('root', '3.0:policy-combining-algorithm:deny-overrides', `<PolicyIdReference>p</PolicyIdReference>${permitFor('inline', 'alice')}`);
    const policies = Policies.compile([row('root', true, root), row('p', false, referenced)]);
    assert.equal(policies.len(), 2);
    assert.deepEqual(
      policies.designators(ACCESS_SUBJECT).map((item) => item.attributeId),
      ['age', 'mail', 'subject-id'],
    );
    assert.equal(policies.designators(RESOURCE).length, 0);
    const request = subject('bob');
    request.categories[0]!.attributes.push({
      attributeId: 'age',
      issuer: undefined,
      includeInResult: false,
      values: [{ dataType: INTEGER, value: '42' }],
    });
    const response = policies.evaluate(request, 0, NoResolver);
    assert.equal(response.decision, 'Permit');
    assert.equal(response.obligations.length, 1);
    assert.equal(response.obligations[0]?.assignments.length, 0);
    assert.equal(response.statusCode, STATUS_OK);
  });

  it('a compile error names its policy', () => {
    const bad = permitFor('broken', 'x').replace('string-equal', 'string-equal-ish');
    const root = setOf('root', '3.0:policy-combining-algorithm:deny-overrides', '<PolicyIdReference>broken</PolicyIdReference>');
    assert.throws(() => Policies.compile([row('root', true, root), row('broken', false, bad)]), (error: CompileError) => {
      assert.equal(error.policyId, 'broken');
      assert.match(error.message, /string-equal-ish/);
      return true;
    });
    assert.throws(() => Policies.compile([row('root', true, root)]), (error: CompileError) => {
      assert.equal(error.policyId, 'root');
      assert.match(error.message, /broken/);
      return true;
    });
    const looped = setOf('a', '3.0:policy-combining-algorithm:deny-overrides', '<PolicySetIdReference>a</PolicySetIdReference>');
    assert.throws(() => Policies.compile([row('a', true, looped)]), (error: CompileError) => {
      assert.equal(error.policyId, 'a');
      return true;
    });
  });

  it('a missing must-be-present attribute is missing-attribute', () => {
    const policy =
      `<Policy ${NS} PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">` +
      `<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="${F}string-is-in"><AttributeValue DataType="${STRING}">a</AttributeValue>` +
      `${designator(RESOURCE, 'owner', STRING, true)}</Apply></Condition></Rule></Policy>`;
    const policies = Policies.compile([row('p', true, policy)]);
    const missing = policies.evaluate(subject('alice'), 0, NoResolver);
    assert.equal(missing.decision, 'Indeterminate');
    assert.equal(missing.statusCode, 'urn:oasis:names:tc:xacml:1.0:status:missing-attribute');
    const owner: Resolver = {
      resolve(designator) {
        return designator.attributeId === 'owner' ? [stringValue('a')] : undefined;
      },
    };
    assert.equal(policies.evaluate(subject('alice'), 0, owner).decision, 'Permit');
  });

  it('deep but bounded policies permit and absurd documents do not compile', () => {
    for (const document of ['', 'not xml', '<Policy/>', "<!DOCTYPE x [<!ENTITY a 'b'>]><Policy/>"]) {
      assert.throws(() => Policies.compile([row('x', true, document)]));
    }
    const deep =
      `<Policy ${NS} PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">` +
      `<Rule RuleId="r" Effect="Permit"><Condition>${`<Apply FunctionId="${F}not">`.repeat(150)}` +
      `<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#boolean">true</AttributeValue>${'</Apply>'.repeat(150)}</Condition></Rule></Policy>`;
    const policies = Policies.compile([row('p', true, deep)]);
    assert.equal(policies.evaluate(subject('x'), 0, NoResolver).decision, 'Permit');
    assert.throws(() => Policies.compile([]));
  });
});
