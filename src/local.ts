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
  /**
   * The run of answers in a row that went back below this set, or undefined
   * when the last one did not. It lives on the set it is weighed against, so
   * counting it and adopting a lowered revision happen in the same
   * synchronous weigh-and-install as every other pull.
   */
  regression?: Regression;
}

/** Consecutive answers that went back: the lower revision they agree on, their sync token, and how many in a row. */
export interface Regression {
  revision: number | undefined;
  token: string;
  count: number;
}

/**
 * How many answers in a row must agree on the same LOWER revision and the
 * same sync token before local mode believes the service went back (a
 * database restore, or a memory-store server restarting its numbering) and
 * installs that set. Pulls run one at a time, so a node lagging behind
 * another can leave at most one stale answer between newer ones; three in a
 * row that agree are the service itself, and the held set would otherwise be
 * enforced forever.
 */
export const RESTORE_AGREEMENTS = 3;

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
 * change. `refused` names an older set that was discarded, and
 * `refusalStarted` says it is the first of a run that agree (the one to
 * warn about). `adopted` names a lowered revision taken after
 * `RESTORE_AGREEMENTS` of them.
 */
export interface Settled {
  changed: boolean;
  fresh: Held | undefined;
  refused?: string;
  refusalStarted?: boolean;
  adopted?: string;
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
 *
 * The service's revision can go DOWN for real: a database restored from a
 * backup rolls the counter back with the policies, and a memory-store server
 * starts numbering again when it restarts. So:
 *
 * - a full pull (one that sent no sync token) is authoritative: what it
 *   answers is installed whatever its revision, and its revisions replace the
 *   held ones;
 * - `RESTORE_AGREEMENTS` answers in a row that go back to the same revision
 *   under the same token are the service, not a lagging node: the last of
 *   them is installed as a full pull is, or, for a 304, the held revision is
 *   lowered to it. Any other answer ends the run.
 */
export function settle(fetched: Fetched, held: Held | undefined): Settled {
  const answer = fetched.policies;
  if (answer.kind === 'unavailable') return { changed: false, fresh: undefined, unavailable: { retryAfterS: answer.retryAfterS } };
  if (!held && (answer.kind !== 'set' || !fetched.catalogue)) {
    throw new PepError('policy', 'the first pull did not answer a policy set and a catalogue');
  }
  let refused: string | undefined;
  let refusalStarted = false;
  let adopted: string | undefined;
  let next: Held | undefined = held;
  let changed = false;
  if (answer.kind === 'set' && (!held || answer.askedToken === undefined)) {
    // A full pull: nothing was asked about, so nothing is compared.
    next = install(answer, held, { authoritative: true });
    changed = true;
  } else if (answer.kind === 'set' && held) {
    const wentBack = wentBackFrom(answer, held);
    if (wentBack !== undefined) {
      const run = runOf(held, answer.revision, answer.token);
      if (run.count >= RESTORE_AGREEMENTS) {
        next = install(answer, held, { authoritative: true });
        changed = true;
        adopted =
          `the service went back to policy revision ${shown(answer.revision)} (from ${shown(held.revision)}), ` +
          `answered ${run.count} times in a row; its set is installed`;
      } else {
        refused = wentBack;
        refusalStarted = run.count === 1;
        if (answer.revision !== undefined && held.revision !== undefined) {
          next = { ...held, regression: run };
        } else {
          // A server sending per-document revisions only: the set is taken
          // with the newer copies held, and the held sync token is kept so
          // the next pull asks the same question and the run can reach its
          // count.
          next = { ...install(answer, held, { authoritative: false, keepToken: true }), regression: run };
          changed = true;
        }
      }
    } else if (answer.revision !== undefined && answer.revision === held.revision && answer.token === held.policyToken) {
      // The set held, answered again: nothing to install.
      if (held.regression) next = withoutRegression(held);
    } else {
      next = install(answer, held, { authoritative: false });
      changed = true;
    }
  } else if (answer.kind === 'unchanged' && held && answer.askedToken === held.policyToken) {
    // A 304 about the token held: the set did not move. One about a token no
    // longer held says nothing about the set that is.
    if (answer.revision !== undefined && held.revision !== undefined && answer.revision < held.revision) {
      const run = runOf(held, answer.revision, answer.askedToken ?? '');
      if (run.count >= RESTORE_AGREEMENTS) {
        next = loweredTo(held, answer.revision);
        adopted =
          `the service went back to policy revision ${answer.revision} (from ${held.revision}) with the set ` +
          `unchanged, answered ${run.count} times in a row; the held revision is lowered`;
      } else {
        refused = `a 304 at policy revision ${answer.revision}, below the ${held.revision} held, was not followed`;
        refusalStarted = run.count === 1;
        next = { ...held, regression: run };
      }
    } else if (answer.revision !== undefined && (held.revision === undefined || answer.revision > held.revision)) {
      next = { ...withoutRegression(held), revision: answer.revision };
    } else if (held.regression) {
      next = withoutRegression(held);
    }
  }
  if (fetched.catalogue) {
    next = { ...next!, catalogue: fetched.catalogue.catalogue, catalogueToken: fetched.catalogue.token };
    changed = true;
  }
  const out: Settled = { changed, fresh: next === held ? undefined : next };
  if (refused !== undefined) {
    out.refused = refused;
    out.refusalStarted = refusalStarted;
  }
  if (adopted !== undefined) out.adopted = adopted;
  return out;
}

/**
 * Why a set is older than the one held, or undefined when it is not: its
 * revision is lower, or, from a server that numbers only the documents, a
 * document comes at a lower revision than the copy held.
 */
function wentBackFrom(answer: Extract<PolicyAnswer, { kind: 'set' }>, held: Held): string | undefined {
  if (answer.revision !== undefined && held.revision !== undefined) {
    return answer.revision < held.revision
      ? `an older policy set (revision ${answer.revision}, below the ${held.revision} held) was discarded`
      : undefined;
  }
  if (answer.revision !== undefined) return undefined;
  for (const { key, revision } of answer.rows) {
    const before = held.documents.get(key);
    if (before?.revision !== undefined && revision !== undefined && revision < before.revision) {
      return `an older copy of policy ${key} (revision ${revision}, below the ${before.revision} held) was not taken`;
    }
  }
  return undefined;
}

/** The run of answers that went back, with this one counted. */
function runOf(held: Held, revision: number | undefined, token: string): Regression {
  const before = held.regression;
  if (before && before.revision === revision && before.token === token) return { revision, token, count: before.count + 1 };
  return { revision, token, count: 1 };
}

function withoutRegression(held: Held): Held {
  const { regression: _ended, ...rest } = held;
  return rest;
}

/**
 * The same set at a lowered repository revision. The documents' revisions
 * came from the numbering the service left, so they are forgotten rather
 * than compared with the new one; the next set names them again.
 */
function loweredTo(held: Held, revision: number): Held {
  const documents = new Map<string, HeldDocument>();
  for (const [key, document] of held.documents) documents.set(key, { row: document.row, revision: undefined });
  return { ...withoutRegression(held), revision, documents };
}

function shown(revision: number | undefined): string {
  return revision === undefined ? 'none' : String(revision);
}

/**
 * The set to hold after this answer. Authoritative (a full pull, or a run
 * that went back), it is the server's set at the server's revisions;
 * otherwise each document keeps the copy with the higher revision and the
 * repository revision never goes down. `keepToken` keeps the held sync
 * token, so the next pull asks again.
 */
function install(
  answer: Extract<PolicyAnswer, { kind: 'set' }>,
  held: Held | undefined,
  how: { authoritative: boolean; keepToken?: boolean },
): Held {
  const documents = new Map<string, HeldDocument>();
  const rows: PolicyDocument[] = [];
  for (const { key, row, revision } of answer.rows) {
    const before = how.authoritative ? undefined : held?.documents.get(key);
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
  if (!how.authoritative && held?.revision !== undefined && (revision === undefined || held.revision > revision)) {
    revision = held.revision;
  }
  return {
    policies: compiled,
    // The caller sets a fresh catalogue on top; the first pull always has one.
    catalogue: held?.catalogue as Catalogue,
    policyToken: how.keepToken && held ? held.policyToken : answer.token,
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
