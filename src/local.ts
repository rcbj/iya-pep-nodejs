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
import { asBool, asObject, asString, asUint, isObject, type Json } from './json.ts';
import type { Answer } from './http.ts';
import { parseDocument, textOf, type XmlElement } from './engine/xml.ts';

const PIP_NS = 'urn:sts:xacml:pip:1.0';
const XACML_NS = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17';
const SUBJECT_ID = 'urn:oasis:names:tc:xacml:1.0:subject:subject-id';
const SUBJECT_KIND = 'urn:sts:xacml:subject-kind';
/** The service refuses more designators than this in one PIP query. */
export const MAX_DESIGNATORS = 50;

/** What a `local` PEP holds. Replaced, never changed in place. */
export interface Held {
  policies: Policies;
  catalogue: Catalogue;
  policyToken: string;
  catalogueToken: string;
  subjectDesignators: Designator[];
  /** The repository revision of the set (iya-sts #2352); undefined from a server that sends none. */
  revision: number | undefined;
  /** Per document (by name): the copy held and the highest revision seen for it. */
  documents: Map<string, HeldDocument>;
}

export interface HeldDocument {
  row: PolicyDocument;
  revision: number | undefined;
}

/** What the policy pull answered, before it is weighed against what is held. */
export type PolicyAnswer =
  | { kind: 'set'; askedToken: string | undefined; token: string; revision: number | undefined; rows: KeyedRow[] }
  | { kind: 'unchanged'; askedToken: string | undefined; revision: number | undefined }
  | { kind: 'unavailable'; retryAfterS: number | undefined };

interface KeyedRow {
  key: string;
  row: PolicyDocument;
  revision: number | undefined;
}

/** Both answers of one pull. `catalogue` is undefined when it did not change. */
export interface Fetched {
  policies: PolicyAnswer;
  catalogue: { catalogue: Catalogue; token: string } | undefined;
}

/**
 * The outcome of weighing a `Fetched` against one held set. `fresh` is what
 * to install in its place, or undefined to keep it. `changed` is true when
 * the policies or the catalogue changed; a revision a 304 raised is not a
 * change. `refused` names an older set that was discarded.
 */
export interface Settled {
  changed: boolean;
  fresh: Held | undefined;
  refused?: string;
  unavailable?: { retryAfterS: number | undefined };
}

const MAX_REVISION = Number.MAX_SAFE_INTEGER;
const MAX_RETRY_AFTER_S = 86_400;

function quoted(token: string): string {
  return `"${token}"`;
}

function unquote(etag: string): string {
  let text = etag.trim();
  if (text.startsWith('W/')) text = text.slice(2).trim();
  if (text.startsWith('"') && text.endsWith('"') && text.length >= 2) text = text.slice(1, -1);
  return text;
}

/** A revision: a non-negative integer of at most 2^53 - 1; anything else is none. */
function revisionOf(value: Json | undefined): number | undefined {
  const number = asUint(value);
  return number === undefined || number > MAX_REVISION ? undefined : number;
}

function revisionHeader(answer: Answer): number | undefined {
  const text = answer.header('policy-revision')?.trim();
  if (text === undefined || !/^[0-9]{1,16}$/.test(text)) return undefined;
  return revisionOf(Number(text));
}

/** Retry-After in seconds; an HTTP date or anything unreadable is undefined. */
function retryAfter(answer: Answer): number | undefined {
  const text = answer.header('retry-after')?.trim();
  if (text === undefined || !/^[0-9]{1,9}$/.test(text)) return undefined;
  return Math.min(Number(text), MAX_RETRY_AFTER_S);
}

/**
 * Asks for the policies and the catalogue, conditionally on `held`. It
 * installs nothing: `settle()` weighs the answers against the set held when
 * they arrive, which may not be the one asked about.
 */
export async function fetchPull(
  credential: Credential,
  serviceBase: string,
  name: string,
  held: Held | undefined,
): Promise<Fetched> {
  const policiesUrl = `${serviceBase}/xacml/pep/policies?scope=bound-application&pep=${encodeURIComponent(name)}`;
  const catalogueUrl = `${serviceBase}/xacml/pep/authzen-catalogue`;
  const etag = (token: string | undefined): [string, string][] =>
    token && token.length > 0 ? [['If-None-Match', quoted(token)]] : [];

  const askedToken = held?.policyToken;
  const policyAnswer = await credential.call('pep', 'GET', policiesUrl, 'application/json', etag(askedToken));
  let policies: PolicyAnswer;
  if (policyAnswer.status === 304 && held) {
    policies = { kind: 'unchanged', askedToken, revision: revisionHeader(policyAnswer) };
  } else if (policyAnswer.status === 200) {
    const json = policyAnswer.json();
    if (!isObject(json)) throw new PepError('policy', 'the policy pull is not JSON');
    const token = asString(json['syncToken']) ?? unquote(policyAnswer.etag);
    const revision = revisionOf(json['revision']) ?? revisionHeader(policyAnswer);
    policies = { kind: 'set', askedToken, token, revision, rows: rowsOf(json) };
  } else if (policyAnswer.status === 503 && errorOf(policyAnswer.body) === 'temporarily_unavailable') {
    // The repository changed and its revision is still being assigned:
    // nothing is wrong with what is held. Keep it and ask again soon.
    return { policies: { kind: 'unavailable', retryAfterS: retryAfter(policyAnswer) }, catalogue: undefined };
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
  return { policies, catalogue };
}

/**
 * Weighs a pull's answers against one held set: what to install, if
 * anything. Synchronous, so the caller weighs against the set held at the
 * moment it installs, with no await between the two.
 *
 * The rules (the repository revision, iya-sts #2352): a set whose revision
 * is lower than the one held is discarded. One at the same revision under
 * another token is installed and its token adopted: the service moves the
 * token without a new revision for a change that alters no decision (a
 * description, an orphan mark), and refusing it would strand the PEP on a
 * stale token. A 304's Policy-Revision raises the held
 * revision and never lowers it; each document keeps the copy with the
 * highest revision seen. A server that sends no revision is followed by its
 * token alone, as before revisions, and never lowers the one held. A set
 * that does not compile keeps the one held.
 */
export function settle(fetched: Fetched, held: Held | undefined): Settled {
  const answer = fetched.policies;
  if (answer.kind === 'unavailable') return { changed: false, fresh: undefined, unavailable: { retryAfterS: answer.retryAfterS } };
  if (!held && (answer.kind !== 'set' || !fetched.catalogue)) {
    throw new PepError('policy', 'the first pull did not answer a policy set and a catalogue');
  }
  let refused: string | undefined;
  let next: Held | undefined = held;
  let changed = false;
  if (answer.kind === 'set') {
    const heldRevision = held?.revision;
    if (held && heldRevision !== undefined && answer.revision !== undefined && answer.revision < heldRevision) {
      refused = `an older policy set (revision ${answer.revision}, below the ${heldRevision} held) was discarded`;
    } else if (held && answer.revision !== undefined && answer.revision === heldRevision && answer.token === held.policyToken) {
      // The set held, answered again: nothing to install.
    } else {
      next = install(answer, held);
      changed = true;
    }
  } else if (
    held &&
    answer.revision !== undefined &&
    answer.askedToken === held.policyToken &&
    (held.revision === undefined || answer.revision > held.revision)
  ) {
    // A 304 about the token held: the set did not move, and the repository
    // is at this revision now. One about a token no longer held says
    // nothing about the set that is.
    next = { ...held, revision: answer.revision };
  }
  if (fetched.catalogue) {
    next = { ...next!, catalogue: fetched.catalogue.catalogue, catalogueToken: fetched.catalogue.token };
    changed = true;
  }
  const out: Settled = { changed, fresh: next === held ? undefined : next };
  if (refused !== undefined) out.refused = refused;
  return out;
}

function install(answer: Extract<PolicyAnswer, { kind: 'set' }>, held: Held | undefined): Held {
  const documents = new Map<string, HeldDocument>();
  const rows: PolicyDocument[] = [];
  for (const { key, row, revision } of answer.rows) {
    const before = held?.documents.get(key);
    let kept = row;
    let highest = revision;
    if (before && before.revision !== undefined) {
      if (revision !== undefined && revision < before.revision) {
        // An older copy of this document: keep the newer one held, with the
        // root flag this set gives it.
        kept = { ...before.row, isRoot: row.isRoot };
      }
      if (revision === undefined || revision < before.revision) highest = before.revision;
    }
    documents.set(key, { row: kept, revision: highest });
    rows.push(kept);
  }
  let compiled: Policies;
  try {
    compiled = Policies.compile(rows);
  } catch (error) {
    throw new PepError('policy', `the pulled set does not compile: ${error instanceof Error ? error.message : error}`);
  }
  let revision = answer.revision;
  if (held?.revision !== undefined && (revision === undefined || held.revision > revision)) revision = held.revision;
  return {
    policies: compiled,
    // The caller sets a fresh catalogue on top; the first pull always has one.
    catalogue: held?.catalogue as Catalogue,
    policyToken: answer.token,
    catalogueToken: held?.catalogueToken ?? '',
    subjectDesignators: compiled.designators(ACCESS_SUBJECT),
    revision,
    documents,
  };
}

/** `fetchPull()` and `settle()` against the same held set. */
export async function pull(
  credential: Credential,
  serviceBase: string,
  name: string,
  held: Held | undefined,
): Promise<Settled> {
  return settle(await fetchPull(credential, serviceBase, name, held), held);
}

function errorOf(body: string): string {
  try {
    const json = JSON.parse(body) as Json;
    return isObject(json) ? (asString(json['error']) ?? '') : '';
  } catch {
    return '';
  }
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

function rowsOf(json: { [key: string]: Json }): KeyedRow[] {
  const list = json['policies'];
  if (!Array.isArray(list)) throw new PepError('policy', 'the policy pull has no policies array');
  const rows: KeyedRow[] = list.map((item) => {
    const object = isObject(item) ? item : {};
    const row: PolicyDocument = {
      policyId: asString(object['policyId']) ?? '',
      kind: asString(object['kind']) ?? '',
      version: asString(object['version']) ?? '',
      isRoot: asBool(object['isRoot']) === true,
      document: asString(object['document']) ?? '',
    };
    const name = asString(object['name']);
    return { key: name && name.length > 0 ? name : row.policyId, row, revision: revisionOf(object['revision']) };
  });
  if (rows.filter((keyed) => keyed.row.isRoot).length !== 1) {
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
