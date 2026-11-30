// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { asRefusal, catalogueFromPull, mapEvaluation, outcome, type Catalogue, type Outcome, type Trusted } from './authzen.ts';
import type { Credential } from './credential.ts';
import { Decision, obligationFrom, type Obligation } from './decision.ts';
import {
  ACCESS_SUBJECT,
  Policies,
  STRING,
  type AttributeValue,
  type Designator,
  type PolicyDocument,
  type Request,
  type Resolver,
} from './engine/engine.ts';
import { PepError } from './error.ts';
import { asBool, asObject, asString, isObject, type Json } from './json.ts';
import { parseDocument, textOf, type XmlElement } from './engine/xml.ts';

const PIP_NS = 'urn:sts:xacml:pip:1.0';
const XACML_NS = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17';
const SUBJECT_ID = 'urn:oasis:names:tc:xacml:1.0:subject:subject-id';
const SUBJECT_KIND = 'urn:sts:xacml:subject-kind';
/** The service refuses more designators than this in one PIP query. */
export const MAX_DESIGNATORS = 50;

/** What a `local` PEP holds. */
export interface Held {
  policies: Policies;
  catalogue: Catalogue;
  policyToken: string;
  catalogueToken: string;
  subjectDesignators: Designator[];
}

export type Pulled = 'unchanged' | 'changed';

function quoted(token: string): string {
  return `"${token}"`;
}

function unquote(etag: string): string {
  let text = etag.trim();
  if (text.startsWith('W/')) text = text.slice(2).trim();
  if (text.startsWith('"') && text.endsWith('"') && text.length >= 2) text = text.slice(1, -1);
  return text;
}

/**
 * Pulls the policies and the catalogue, and compiles. `held` is what is held
 * now. A set that does not compile keeps the one held.
 */
export async function pull(
  credential: Credential,
  serviceBase: string,
  name: string,
  held: Held | undefined,
): Promise<{ pulled: Pulled; fresh: Held | undefined }> {
  const policiesUrl = `${serviceBase}/xacml/pep/policies?scope=bound-application&pep=${encodeURIComponent(name)}`;
  const catalogueUrl = `${serviceBase}/xacml/pep/authzen-catalogue`;
  const etag = (token: string | undefined): [string, string][] =>
    token && token.length > 0 ? [['If-None-Match', quoted(token)]] : [];

  const policyAnswer = await credential.call('pep', 'GET', policiesUrl, 'application/json', etag(held?.policyToken));
  let policies: { rows: PolicyDocument[]; token: string } | undefined;
  if (policyAnswer.status === 304 && held) policies = undefined;
  else if (policyAnswer.status === 200) {
    const json = policyAnswer.json();
    if (!isObject(json)) throw new PepError('policy', 'the policy pull is not JSON');
    const token = asString(json['syncToken']) ?? unquote(policyAnswer.etag);
    policies = { rows: rowsOf(json), token };
  } else throw refusal('the policy pull', policyAnswer.status, policyAnswer.body);

  const catalogueAnswer = await credential.call('pep', 'GET', catalogueUrl, 'application/json', etag(held?.catalogueToken));
  let catalogue: { catalogue: Catalogue; token: string } | undefined;
  if (catalogueAnswer.status === 304 && held) catalogue = undefined;
  else if (catalogueAnswer.status === 200) {
    const json = catalogueAnswer.json();
    if (!isObject(json)) throw new PepError('policy', 'the catalogue pull is not JSON');
    const token = asString(json['syncToken']) ?? unquote(catalogueAnswer.etag);
    let parsed: Catalogue;
    try {
      parsed = catalogueFromPull(json);
    } catch (error) {
      const why = asRefusal(error);
      throw new PepError('policy', `the catalogue was refused: ${why ? `${why.code} ${why.message}` : error}`);
    }
    catalogue = { catalogue: parsed, token };
  } else throw refusal('the catalogue pull', catalogueAnswer.status, catalogueAnswer.body);

  if (!policies && !catalogue) return { pulled: 'unchanged', fresh: undefined };
  let compiled: Policies;
  let policyToken: string;
  if (policies) {
    try {
      compiled = Policies.compile(policies.rows);
    } catch (error) {
      throw new PepError('policy', `the pulled set does not compile: ${error instanceof Error ? error.message : error}`);
    }
    policyToken = policies.token;
  } else {
    compiled = held!.policies;
    policyToken = held!.policyToken;
  }
  const cataloguePair = catalogue ?? { catalogue: held!.catalogue, token: held!.catalogueToken };
  return {
    pulled: 'changed',
    fresh: {
      policies: compiled,
      catalogue: cataloguePair.catalogue,
      policyToken,
      catalogueToken: cataloguePair.token,
      subjectDesignators: compiled.designators(ACCESS_SUBJECT),
    },
  };
}

function refusal(what: string, status: number, body: string): PepError {
  let json: Json = null;
  try {
    json = JSON.parse(body) as Json;
  } catch {
    json = null;
  }
  const error = isObject(json) ? (asString(json['error']) ?? '') : '';
  const description = isObject(json) ? (asString(json['error_description']) ?? '') : '';
  return new PepError('refused', `${what} answered ${status} ${error} ${description}`.trimEnd());
}

function rowsOf(json: { [key: string]: Json }): PolicyDocument[] {
  const list = json['policies'];
  if (!Array.isArray(list)) throw new PepError('policy', 'the policy pull has no policies array');
  const rows: PolicyDocument[] = list.map((row) => {
    const object = isObject(row) ? row : {};
    return {
      policyId: asString(object['policyId']) ?? '',
      kind: asString(object['kind']) ?? '',
      version: asString(object['version']) ?? '',
      isRoot: asBool(object['isRoot']) === true,
      document: asString(object['document']) ?? '',
    };
  });
  if (rows.filter((row) => row.isRoot).length !== 1) {
    const note = asString(json['rootNote']) ?? '';
    throw new PepError('policy', `the pulled set has no single root policy ${note}`.trimEnd());
  }
  return rows;
}

/** What the PIP answered, by category, attribute id and datatype. */
export class PipAnswers implements Resolver {
  private readonly answers = new Map<string, AttributeValue[]>();

  resolve(designator: Designator): AttributeValue[] | undefined {
    return this.answers.get(keyOf(designator.category, designator.attributeId, designator.dataType));
  }

  put(category: string, attributeId: string, dataType: string, value: AttributeValue): void {
    const key = keyOf(category, attributeId, dataType);
    const list = this.answers.get(key);
    if (list) list.push(value);
    else this.answers.set(key, [value]);
  }
}

function keyOf(category: string, attributeId: string, dataType: string): string {
  return `${category}\n${attributeId}\n${dataType}`;
}

function escapeXml(text: string): string {
  return text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
}

/** The PIP query: the subject, and what to resolve for it. */
export function pipQuery(subjectId: string, applicationSubject: boolean, designators: Designator[]): string {
  let out =
    `<?xml version="1.0" encoding="UTF-8"?>\n<PIPRequest xmlns="${PIP_NS}">\n` +
    `  <Request xmlns="${XACML_NS}" CombinedDecision="false" ReturnPolicyIdList="false">\n` +
    `    <Attributes Category="${ACCESS_SUBJECT}">\n` +
    `      <Attribute AttributeId="${SUBJECT_ID}" IncludeInResult="true">\n` +
    `        <AttributeValue DataType="${STRING}">${escapeXml(subjectId)}</AttributeValue>\n` +
    `      </Attribute>\n`;
  if (applicationSubject) {
    out +=
      `      <Attribute AttributeId="${SUBJECT_KIND}" IncludeInResult="false">\n` +
      `        <AttributeValue DataType="${STRING}">application</AttributeValue>\n` +
      `      </Attribute>\n`;
  }
  out += '    </Attributes>\n  </Request>\n';
  for (const designator of designators) {
    out +=
      `  <AttributeDesignator xmlns="${XACML_NS}" Category="${escapeXml(designator.category)}" ` +
      `AttributeId="${escapeXml(designator.attributeId)}" DataType="${escapeXml(designator.dataType)}" MustBePresent="false"/>\n`;
  }
  out += '</PIPRequest>\n';
  return out;
}

/** Reads a `<PIPResponse>`. An answer that can't be read is no answers. */
export function readPipAnswer(text: string): PipAnswers {
  const out = new PipAnswers();
  let root: XmlElement;
  try {
    root = parseDocument(text);
  } catch {
    return out;
  }
  if (root.name !== 'PIPResponse') return out;
  for (const attributes of descendantsNamed(root, 'Attributes')) {
    const category = attributes.attrs.find((attr) => attr.name === 'Category')?.value ?? '';
    for (const attribute of attributes.children.flatMap((child) => (child.kind === 'element' && child.element.name === 'Attribute' ? [child.element] : []))) {
      const id = attribute.attrs.find((attr) => attr.name === 'AttributeId')?.value ?? '';
      for (const value of attribute.children.flatMap((child) => (child.kind === 'element' && child.element.name === 'AttributeValue' ? [child.element] : []))) {
        const dataType = value.attrs.find((attr) => attr.name === 'DataType')?.value ?? STRING;
        const lexical = textOf(value).trim();
        out.put(category, id, dataType, { dataType, value: lexical });
      }
    }
  }
  return out;
}

function descendantsNamed(node: XmlElement, name: string): XmlElement[] {
  const found: XmlElement[] = [];
  const walk = (current: XmlElement, includeSelf: boolean): void => {
    if (includeSelf && current.name === name) found.push(current);
    for (const child of current.children) if (child.kind === 'element') walk(child.element, true);
  };
  walk(node, false);
  return found;
}

async function resolveSubject(
  credential: Credential,
  serviceBase: string,
  held: Held,
  request: Request,
  subjectId: string,
  applicationSubject: boolean,
): Promise<PipAnswers> {
  const carried = new Set<string>();
  for (const category of request.categories) {
    if (category.category !== ACCESS_SUBJECT) continue;
    for (const attribute of category.attributes) carried.add(`${category.category}\n${attribute.attributeId}`);
  }
  const wanted = held.subjectDesignators
    .filter((designator) => !carried.has(`${designator.category}\n${designator.attributeId}`))
    .slice(0, MAX_DESIGNATORS);
  if (wanted.length === 0 || subjectId.length === 0) return new PipAnswers();
  const url = `${serviceBase}/xacml/pip`;
  const query = pipQuery(subjectId, applicationSubject, wanted);
  try {
    const answer = await credential.call('pep', 'POST', url, 'application/xml', [], { kind: 'xml', text: query });
    if (answer.status === 200) return readPipAnswer(answer.body);
  } catch {
    return new PipAnswers();
  }
  return new PipAnswers();
}

export interface Made {
  decision: Decision;
  outcome: Outcome | undefined;
}

/** Decides one evaluation body in process. */
export async function decideLocal(
  credential: Credential,
  serviceBase: string,
  held: Held,
  body: Json,
  trusted: Trusted,
  subjectId: string,
  applicationSubject: boolean,
  nowSeconds: number,
): Promise<Made> {
  let mapped;
  try {
    mapped = mapEvaluation(body, held.catalogue, trusted);
  } catch (error) {
    // Only an AuthZEN refusal of the request is a Deny. Anything else is a
    // fault in the PEP, and a fault is `Unavailable`: `Pep.decide()` turns
    // the rethrown error into one, as the Rust package does.
    const why = asRefusal(error);
    if (!why) throw error;
    return { decision: Decision.deny(`the evaluation was refused (${why.code}): ${why.message}`), outcome: undefined };
  }
  const pip = await resolveSubject(credential, serviceBase, held, mapped.request, subjectId, applicationSubject);
  const response = held.policies.evaluate(mapped.request, nowSeconds, pip);
  const decided = outcome(response, mapped.supportedObligations, held.catalogue.obligationsProfile);
  let decision: Decision;
  if (decided.fault) decision = Decision.unavailable(decided.why);
  else if (decided.decision) {
    decision = Decision.permit(
      decided.handed.flatMap((handed) => {
        const obligation = obligationFrom(handed.obligation);
        return obligation ? [obligation] : [];
      }),
      response.advice.map(adviceOf),
    );
  } else decision = Decision.deny(decided.why);
  return { decision, outcome: decided };
}

function adviceOf(item: XacmlObligation): Obligation {
  const properties: { [key: string]: Json } = {};
  for (const assignment of item.assignments) {
    const existing = properties[assignment.attributeId];
    if (Array.isArray(existing)) existing.push(assignment.value);
    else if (existing !== undefined) properties[assignment.attributeId] = [existing, assignment.value];
    else properties[assignment.attributeId] = assignment.value;
  }
  return { id: item.id, kind: item.id, properties };
}

type XacmlObligation = import('./engine/engine.ts').Obligation;
