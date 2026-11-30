// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import {
  type AssignmentExpr,
  type Body,
  type Designator,
  type Effect,
  type Expr,
  type Holder,
  type MatchExpr,
  type Node,
  type Rule,
  type Target,
  type Tree,
  parseEffect,
} from './expr.ts';
import { type Bag, type Func, lookup, precompile } from './function.ts';
import { Bag as BagValue } from './function.ts';
import { TargetIndex } from './target-index.ts';
import { attribute, elements, first, named, parseDocument, rawAttribute, textOf, type XmlElement, XmlParseError } from './xml.ts';
import { canonicalUri, parse, typeFromUri, type TypeName, type Value } from './value.ts';

const MAX_DEPTH = 200;
const MAX_XML_DEPTH = 256;

export class CompileError extends Error {
  readonly policyId: string;
  constructor(policyId: string, message: string) {
    super(message);
    this.name = 'CompileError';
    this.policyId = policyId;
  }
  override toString(): string {
    return `policy ${this.policyId}: ${this.message}`;
  }
}

export interface PolicyDocument {
  policyId: string;
  kind: string;
  version: string;
  isRoot: boolean;
  document: string;
}

interface PendingReference {
  node: number;
  slot: number;
  target: string;
  row: number;
}

class Compiler {
  nodes: Node[] = [];
  variables: Expr[] = [];
  designators: Designator[] = [];
  designatorTypes: TypeName[] = [];
  private interned = new Map<string, number>();
  pending: PendingReference[] = [];
  row = 0;

  document(xml: string): number {
    if (nestsDeeperThan(xml, MAX_XML_DEPTH)) {
      throw new Error(`the document's elements nest more than ${MAX_XML_DEPTH} deep`);
    }
    let root: XmlElement;
    try {
      root = parseDocument(xml);
    } catch (error) {
      const message = error instanceof XmlParseError || error instanceof Error ? error.message : 'not well-formed';
      throw new Error(`the document is not well-formed XML: ${message}`);
    }
    if (root.name === 'Policy') return this.policy(root, 1);
    if (root.name === 'PolicySet') return this.policySet(root, 1);
    throw new Error(`a policy document's root must be <Policy> or <PolicySet>, not <${root.name}>`);
  }

  private push(node: Node): number {
    this.nodes.push(node);
    return this.nodes.length - 1;
  }

  private policySet(node: XmlElement, depth: number): number {
    if (depth > MAX_DEPTH) throw new Error(`policies nest more than ${MAX_DEPTH} deep`);
    const id = required(node, 'PolicySetId');
    const algId = required(node, 'PolicyCombiningAlgId');
    const alg = algorithm(algId, true);
    if (!alg) throw new Error(`unknown policy-combining algorithm "${algId}"`);
    const target = this.target(first(node, 'Target'));
    const children: number[] = [];
    const references: [number, string][] = [];
    for (const child of elements(node)) {
      if (child.name === 'Policy') children.push(this.policy(child, depth + 1));
      else if (child.name === 'PolicySet') children.push(this.policySet(child, depth + 1));
      else if (child.name === 'PolicyIdReference' || child.name === 'PolicySetIdReference') {
        references.push([children.length, textOf(child).trim()]);
        children.push(0xffffffff);
      }
    }
    const obligations = this.holders(node, 'ObligationExpressions', 'ObligationExpression', 'ObligationId', 'FulfillOn', undefined);
    const advice = this.holders(node, 'AdviceExpressions', 'AdviceExpression', 'AdviceId', 'AppliesTo', undefined);
    const index = this.push({
      id,
      target,
      alg,
      body: { k: 'children', children },
      index: undefined,
      obligations,
      advice,
    });
    for (const [slot, targetId] of references) {
      this.pending.push({ node: index, slot, target: targetId, row: this.row });
    }
    return index;
  }

  private policy(node: XmlElement, depth: number): number {
    if (depth > MAX_DEPTH) throw new Error(`policies nest more than ${MAX_DEPTH} deep`);
    const id = required(node, 'PolicyId');
    const algId = required(node, 'RuleCombiningAlgId');
    const alg = algorithm(algId, false);
    if (!alg) throw new Error(`unknown rule-combining algorithm "${algId}"`);
    const scope = new Map<string, number>();
    const definitions = named(node, 'VariableDefinition');
    const base = this.variables.length;
    for (let i = 0; i < definitions.length; i += 1) {
      const variable = required(definitions[i]!, 'VariableId');
      if (scope.has(variable)) throw new Error(`VariableId "${variable}" is defined twice`);
      scope.set(variable, base + i);
      this.variables.push({ k: 'badLiteral' });
    }
    for (let i = 0; i < definitions.length; i += 1) {
      this.variables[base + i] = this.expression(onlyChild(definitions[i]!), scope, 0);
    }
    this.checkVariables(base, definitions.length);
    const target = this.target(first(node, 'Target'));
    const rules: Rule[] = [];
    const ruleIds = new Set<string>();
    for (const rule of named(node, 'Rule')) {
      const ruleId = required(rule, 'RuleId');
      if (ruleIds.has(ruleId)) throw new Error(`RuleId "${ruleId}" appears twice`);
      ruleIds.add(ruleId);
      rules.push(this.rule(rule, scope));
    }
    const obligations = this.holders(node, 'ObligationExpressions', 'ObligationExpression', 'ObligationId', 'FulfillOn', scope);
    const advice = this.holders(node, 'AdviceExpressions', 'AdviceExpression', 'AdviceId', 'AppliesTo', scope);
    return this.push({ id, target, alg, body: { k: 'rules', rules }, index: undefined, obligations, advice });
  }

  private checkVariables(base: number, count: number): void {
    const depends: number[][] = [];
    for (let i = 0; i < count; i += 1) {
      const found: number[] = [];
      references(this.variables[base + i]!, found);
      depends.push(found.map((v) => v - base));
    }
    const marks = new Array<number>(count).fill(0);
    for (let start = 0; start < count; start += 1) {
      if (marks[start] !== 0) continue;
      marks[start] = 1;
      const stack: [number, number][] = [[start, 0]];
      while (stack.length > 0) {
        const top = stack.pop()!;
        const next = depends[top[0]]![top[1]];
        if (next !== undefined) {
          stack.push([top[0], top[1] + 1]);
          const mark = marks[next];
          if (mark === 1) throw new Error('a VariableDefinition refers to itself, directly or through another');
          if (mark === 0) {
            marks[next] = 1;
            stack.push([next, 0]);
          }
        } else marks[top[0]] = 2;
      }
    }
  }

  private rule(node: XmlElement, scope: Map<string, number>): Rule {
    const effectText = required(node, 'Effect');
    const effect = parseEffect(effectText);
    if (!effect) throw new Error(`a Rule's Effect cannot be "${effectText}"`);
    const condition = first(node, 'Condition');
    return {
      effect,
      target: this.target(first(node, 'Target')),
      condition: condition ? this.expression(onlyChild(condition), scope, 0) : undefined,
      obligations: this.holders(node, 'ObligationExpressions', 'ObligationExpression', 'ObligationId', 'FulfillOn', scope),
      advice: this.holders(node, 'AdviceExpressions', 'AdviceExpression', 'AdviceId', 'AppliesTo', scope),
    };
  }

  private holders(
    parent: XmlElement,
    wrapper: string,
    item: string,
    idAttribute: string,
    onAttribute: string,
    scope: Map<string, number> | undefined,
  ): Holder[] {
    const container = first(parent, wrapper);
    if (!container) return [];
    const holders: Holder[] = [];
    for (const node of named(container, item)) {
      const assignments: AssignmentExpr[] = [];
      for (const assignment of named(node, 'AttributeAssignmentExpression')) {
        assignments.push({
          attributeId: required(assignment, 'AttributeId'),
          category: attribute(assignment, 'Category'),
          issuer: attribute(assignment, 'Issuer'),
          expr: this.expression(onlyChild(assignment), scope, 0),
        });
      }
      holders.push({
        id: required(node, idAttribute),
        on: parseEffect(required(node, onAttribute)),
        assignments,
      });
    }
    return holders;
  }

  private target(node: XmlElement | undefined): Target {
    if (!node) return [];
    const target: Target = [];
    for (const anyOf of named(node, 'AnyOf')) {
      const alls: MatchExpr[][] = [];
      for (const allOf of named(anyOf, 'AllOf')) {
        const matches = named(allOf, 'Match').map((m) => this.matchElement(m));
        if (matches.length === 0) throw new Error('<AllOf> must hold at least one <Match>');
        alls.push(matches);
      }
      if (alls.length === 0) throw new Error('<AnyOf> must hold at least one <AllOf>');
      target.push(alls);
    }
    return target;
  }

  private matchElement(node: XmlElement): MatchExpr {
    const matchId = required(node, 'MatchId');
    const func = lookup(matchId);
    if (!func) throw new Error(`unknown function "${matchId}"`);
    const literalNode = first(node, 'AttributeValue');
    if (!literalNode) throw new Error('<Match> must hold an <AttributeValue>');
    const attributeNode = first(node, 'AttributeDesignator') ?? first(node, 'AttributeSelector');
    if (!attributeNode) throw new Error('<Match> must hold an <AttributeDesignator> or an <AttributeSelector>');
    const literal = this.expression(literalNode, undefined, 0);
    return { func: precompile(func, literal), literal, attribute: this.expression(attributeNode, undefined, 0) };
  }

  private intern(designator: Designator): number {
    const key = `${designator.category}\u0000${designator.attributeId}\u0000${designator.dataType}\u0000${designator.issuer ?? ''}`;
    const existing = this.interned.get(key);
    if (existing !== undefined) return existing;
    const id = this.designators.length;
    this.designatorTypes.push(typeFromUri(designator.dataType));
    this.designators.push(designator);
    this.interned.set(key, id);
    return id;
  }

  private expression(node: XmlElement, scope: Map<string, number> | undefined, depth: number): Expr {
    if (depth > MAX_DEPTH) throw new Error(`an expression nests more than ${MAX_DEPTH} deep`);
    switch (node.name) {
      case 'AttributeValue': {
        const ty = typeFromUri(required(node, 'DataType'));
        const parsed = parse(ty, textOf(node));
        if (!parsed) return { k: 'badLiteral' };
        return { k: 'literal', bag: BagValue.one(ty, parsed) };
      }
      case 'AttributeDesignator': {
        const designator: Designator = {
          category: required(node, 'Category'),
          attributeId: required(node, 'AttributeId'),
          dataType: canonicalUri(required(node, 'DataType')),
          issuer: attribute(node, 'Issuer'),
        };
        return { k: 'designator', id: this.intern(designator), mustBePresent: flag(node, 'MustBePresent') };
      }
      case 'AttributeSelector': {
        for (const name of ['Category', 'Path', 'DataType']) required(node, name);
        return { k: 'selector' };
      }
      case 'Apply': {
        const functionId = required(node, 'FunctionId');
        const func = lookup(functionId);
        if (!func) throw new Error(`unknown function "${functionId}"`);
        const args = elements(node)
          .filter((c) => c.name !== 'Description')
          .map((c) => this.expression(c, scope, depth + 1));
        return { k: 'apply', func: precompile(func, args[0]), args };
      }
      case 'Function': {
        const functionId = required(node, 'FunctionId');
        const func = lookup(functionId);
        if (!func) throw new Error(`unknown function "${functionId}"`);
        return { k: 'function', func };
      }
      case 'VariableReference': {
        const variable = required(node, 'VariableId');
        const index = scope?.get(variable);
        if (index === undefined) {
          throw new Error(`VariableReference names "${variable}", which no VariableDefinition of the Policy defines`);
        }
        return { k: 'variable', index };
      }
      default:
        throw new Error(`<${node.name}> is not a XACML expression`);
    }
  }
}

function references(expr: Expr, out: number[]): void {
  if (expr.k === 'variable') out.push(expr.index);
  else if (expr.k === 'apply') for (const arg of expr.args) references(arg, out);
}

function required(node: XmlElement, name: string): string {
  const value = attribute(node, name);
  if (value === undefined) throw new Error(`<${node.name}> lacks its ${name} attribute`);
  return value;
}

function flag(node: XmlElement, name: string): boolean {
  const value = rawAttribute(node, name);
  return value === 'true' || value === '1';
}

function onlyChild(node: XmlElement): XmlElement {
  const children = elements(node);
  if (children.length !== 1) throw new Error(`<${node.name}> must hold exactly one expression`);
  return children[0]!;
}

function algorithm(uri: string, inPolicySet: boolean): import('./expr.ts').Alg | undefined {
  if (!uri.startsWith('urn:oasis:names:tc:xacml:')) return undefined;
  const rest = uri.slice('urn:oasis:names:tc:xacml:'.length);
  const colon = rest.indexOf(':');
  if (colon < 0) return undefined;
  const version = rest.slice(0, colon);
  const after = rest.slice(colon + 1);
  const wanted = inPolicySet ? 'policy-combining-algorithm:' : 'rule-combining-algorithm:';
  let name = after.startsWith(wanted) ? after.slice(wanted.length) : undefined;
  if (name === undefined && after.startsWith('policy-combining-algorithm:')) name = after.slice('policy-combining-algorithm:'.length);
  if (name === undefined && after.startsWith('rule-combining-algorithm:')) name = after.slice('rule-combining-algorithm:'.length);
  if (name === undefined) return undefined;
  const policyLevel = after.startsWith('policy-');
  const legacy = (effect: Effect): import('./expr.ts').Alg =>
    policyLevel ? { k: 'legacyPolicy', effect } : { k: 'legacyRule', effect };
  if (version === '3.0' && (name === 'deny-overrides' || name === 'ordered-deny-overrides')) return { k: 'denyOverrides' };
  if (version === '3.0' && (name === 'permit-overrides' || name === 'ordered-permit-overrides')) return { k: 'permitOverrides' };
  if (version === '3.0' && name === 'deny-unless-permit') return { k: 'denyUnlessPermit' };
  if (version === '3.0' && name === 'permit-unless-deny') return { k: 'permitUnlessDeny' };
  if (version === '1.0' && name === 'first-applicable') return { k: 'firstApplicable' };
  if (version === '1.0' && name === 'only-one-applicable' && policyLevel && inPolicySet) return { k: 'onlyOneApplicable' };
  if ((version === '1.0' && name === 'deny-overrides') || (version === '1.1' && name === 'ordered-deny-overrides')) return legacy('Deny');
  if ((version === '1.0' && name === 'permit-overrides') || (version === '1.1' && name === 'ordered-permit-overrides')) return legacy('Permit');
  return undefined;
}

export function compile(rows: PolicyDocument[]): Tree {
  const fail = (policyId: string, message: string): never => {
    throw new CompileError(policyId, message);
  };
  const roots = rows.filter((row) => row.isRoot);
  if (roots.length !== 1) {
    fail(roots.map((row) => row.policyId).join(', '), `a set needs exactly one root row, and this one has ${roots.length}`);
  }
  const compiler = new Compiler();
  const byId = new Map<string, number>();
  let root = 0;
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i]!;
    compiler.row = i;
    let node: number;
    try {
      node = compiler.document(row.document);
    } catch (error) {
      if (error instanceof CompileError) throw error;
      fail(row.policyId, error instanceof Error ? error.message : String(error));
    }
    if (byId.has(row.policyId)) fail(row.policyId, 'two rows of the set carry this policy id');
    byId.set(row.policyId, node!);
    if (row.isRoot) root = node!;
  }
  const pending = compiler.pending.splice(0);
  for (const reference of pending) {
    const row = rows[reference.row]!;
    const target = byId.get(reference.target);
    if (target === undefined) fail(row.policyId, `the reference to "${reference.target}" names no row of the set`);
    const body = compiler.nodes[reference.node]!.body;
    if (body.k === 'children') body.children[reference.slot] = target!;
  }
  const tree: Tree = {
    nodes: compiler.nodes,
    root,
    variables: compiler.variables,
    designators: compiler.designators,
    designatorTypes: compiler.designatorTypes,
  };
  const cycle = checkAcyclic(tree);
  if (cycle !== undefined) fail(tree.nodes[cycle]!.id, 'the policy references itself, directly or through others');
  const deep = tooDeep(tree);
  if (deep !== undefined) {
    let id = tree.nodes[deep]!.id;
    for (const [policyId, node] of byId) if (node === deep) id = policyId;
    fail(id, `policies nest more than ${MAX_DEPTH} deep`);
  }
  buildIndexes(tree);
  return tree;
}

function checkAcyclic(tree: Tree): number | undefined {
  const marks = new Array<number>(tree.nodes.length).fill(0);
  for (let start = 0; start < tree.nodes.length; start += 1) {
    if (marks[start] !== 0) continue;
    marks[start] = 1;
    const stack: [number, number][] = [[start, 0]];
    while (stack.length > 0) {
      const [node, next] = stack.pop()!;
      const body = tree.nodes[node]!.body;
      const children = body.k === 'children' ? body.children : [];
      const child = children[next];
      if (child !== undefined) {
        stack.push([node, next + 1]);
        const mark = marks[child];
        if (mark === 1) return node;
        if (mark === 0) {
          marks[child] = 1;
          stack.push([child, 0]);
        }
      } else marks[node] = 2;
    }
  }
  return undefined;
}

function tooDeep(tree: Tree): number | undefined {
  const depth = new Array<number>(tree.nodes.length).fill(1);
  for (let round = 0; round <= MAX_DEPTH; round += 1) {
    let changed = false;
    for (let i = 0; i < tree.nodes.length; i += 1) {
      const body = tree.nodes[i]!.body;
      if (body.k !== 'children') continue;
      let deepest = 0;
      for (const child of body.children) deepest = Math.max(deepest, depth[child] ?? 0);
      deepest += 1;
      if (deepest > (depth[i] ?? 0)) {
        depth[i] = deepest;
        changed = true;
      }
      if ((depth[i] ?? 0) > MAX_DEPTH) return i;
    }
    if (!changed) return undefined;
  }
  return undefined;
}

function buildIndexes(tree: Tree): void {
  for (let i = 0; i < tree.nodes.length; i += 1) {
    const node = tree.nodes[i]!;
    const targets =
      node.body.k === 'rules' ? node.body.rules.map((rule) => rule.target) : node.body.children.map((c) => tree.nodes[c]!.target);
    node.index = TargetIndex.build(targets);
  }
}

function nestsDeeperThan(xml: string, limit: number): boolean {
  const skipPast = (from: number, end: string): number => {
    const at = xml.indexOf(end, from);
    return at < 0 ? xml.length : at + end.length;
  };
  let i = 0;
  let depth = 0;
  while (i < xml.length) {
    const at = xml.indexOf('<', i);
    if (at < 0) break;
    i = at;
    if (xml.startsWith('<!--', i)) i = skipPast(i, '-->');
    else if (xml.startsWith('<![CDATA[', i)) i = skipPast(i, ']]>');
    else if (xml.startsWith('<?', i)) i = skipPast(i, '?>');
    else if (xml.startsWith('<!', i)) i = skipPast(i, '>');
    else if (xml.startsWith('</', i)) {
      depth = Math.max(0, depth - 1);
      i = skipPast(i, '>');
    } else {
      let quote = '';
      let j = i + 1;
      while (j < xml.length) {
        const c = xml[j]!;
        if (quote === '' && (c === '"' || c === "'")) quote = c;
        else if (quote !== '' && c === quote) quote = '';
        else if (quote === '' && c === '>') break;
        j += 1;
      }
      if (xml[j - 1] !== '/' || j === i + 1) {
        depth += 1;
        if (depth > limit) return true;
      }
      i = Math.min(xml.length, j + 1);
    }
  }
  return false;
}

export type { Bag, Func, Value, Body };
