// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import type { AssignmentExpr, Effect, Expr, Holder, Node, Rule, Target, Tree } from './expr.ts';
import { type Bag, Indet, call, callLazy, isLazy, statusUri, type StatusKind } from './function.ts';
import { Bag as BagValue } from './function.ts';
import { canonicalUri, nowTemporal, parse, typeUri, write, type TypeName, type Value } from './value.ts';
import type { AttributeValue, Designator, Request, Resolver, Response } from './engine.ts';

const CURRENT_TIME = 'urn:oasis:names:tc:xacml:1.0:environment:current-time';
const CURRENT_DATE = 'urn:oasis:names:tc:xacml:1.0:environment:current-date';
const CURRENT_DATETIME = 'urn:oasis:names:tc:xacml:1.0:environment:current-dateTime';
const ENVIRONMENT = 'urn:oasis:names:tc:xacml:3.0:attribute-category:environment';
const STATUS_OK = 'urn:oasis:names:tc:xacml:1.0:status:ok';

type Ext = 'Permit' | 'Deny' | 'NotApplicable' | 'IndD' | 'IndP' | 'IndDP';

function isIndeterminate(d: Ext): boolean {
  return d === 'IndD' || d === 'IndP' || d === 'IndDP';
}

function ofEffect(effect: Effect): Ext {
  return effect === 'Permit' ? 'Permit' : 'Deny';
}

function failedEffect(effect: Effect): Ext {
  return effect === 'Permit' ? 'IndP' : 'IndD';
}

interface XacmlObligation {
  id: string;
  assignments: XacmlAssignment[];
}

interface XacmlAssignment {
  attributeId: string;
  category: string | undefined;
  issuer: string | undefined;
  dataType: string;
  value: string;
}

interface Outcome {
  decision: Ext;
  status: StatusKind | undefined;
  obligations: XacmlObligation[];
  advice: XacmlObligation[];
}

function outcomeOf(decision: Ext, status?: StatusKind): Outcome {
  return { decision, status, obligations: [], advice: [] };
}

type MatchResult = 'Match' | 'NoMatch' | 'Indeterminate';

class Context {
  private readonly bags: (Bag | undefined)[] = [];
  private readonly bagErrors: (Indet | undefined)[] = [];
  private readonly variables: (Bag | undefined)[] = [];
  private readonly variableErrors: (Indet | undefined)[] = [];
  private readonly seenBag: boolean[];
  private readonly seenVar: boolean[];

  private readonly tree: Tree;
  private readonly request: Request;
  private readonly resolver: Resolver;
  private readonly now: number;

  constructor(tree: Tree, request: Request, resolver: Resolver, now: number) {
    this.tree = tree;
    this.request = request;
    this.resolver = resolver;
    this.now = now;
    this.seenBag = new Array<boolean>(tree.designators.length).fill(false);
    this.seenVar = new Array<boolean>(tree.variables.length).fill(false);
  }

  evaluate(): Response {
    let outcome: Outcome;
    try {
      outcome = this.node(this.tree.root);
    } catch (error) {
      if (error instanceof Indet) outcome = outcomeOf('IndDP', error.status);
      else throw error;
    }
    const decision =
      outcome.decision === 'Permit'
        ? 'Permit'
        : outcome.decision === 'Deny'
          ? 'Deny'
          : outcome.decision === 'NotApplicable'
            ? 'NotApplicable'
            : 'Indeterminate';
    const statusCode = decision === 'Indeterminate' && outcome.status ? statusUri(outcome.status) : STATUS_OK;
    return {
      decision,
      obligations: outcome.obligations,
      advice: outcome.advice,
      statusCode,
    };
  }

  designator(id: number): Bag {
    if (this.seenBag[id]) {
      const error = this.bagErrors[id];
      if (error) throw error;
      return this.bags[id]!;
    }
    try {
      const result = this.resolve(id);
      this.seenBag[id] = true;
      this.bags[id] = result;
      return result;
    } catch (error) {
      if (error instanceof Indet) {
        this.seenBag[id] = true;
        this.bagErrors[id] = error;
      }
      throw error;
    }
  }

  private resolve(id: number): Bag {
    const designator = this.tree.designators[id]!;
    const ty = this.tree.designatorTypes[id]!;
    const values: Value[] = [];
    const parseOne = (dataType: string, lexical: string): Value | undefined => {
      if (canonicalUri(dataType) !== designator.dataType) return undefined;
      const parsed = parse(ty, lexical);
      if (!parsed) throw Indet.syntax('a request value is not a valid lexical form of its type');
      return parsed;
    };
    for (const category of this.request.categories) {
      if (category.category !== designator.category) continue;
      for (const attribute of category.attributes) {
        if (attribute.attributeId !== designator.attributeId) continue;
        if (designator.issuer !== undefined && attribute.issuer !== designator.issuer) continue;
        for (const v of attribute.values) {
          const parsed = parseOne(v.dataType, v.value);
          if (parsed) values.push(parsed);
        }
      }
    }
    if (values.length === 0) {
      for (const v of this.resolver.resolve(designator) ?? []) {
        const parsed = parseOne(v.dataType, v.value);
        if (parsed) values.push(parsed);
      }
    }
    if (values.length === 0 && designator.category === ENVIRONMENT) {
      let shape: 'dateTime' | 'date' | 'time' | undefined;
      if (designator.attributeId === CURRENT_DATETIME && ty === 'dateTime') shape = 'dateTime';
      else if (designator.attributeId === CURRENT_DATE && ty === 'date') shape = 'date';
      else if (designator.attributeId === CURRENT_TIME && ty === 'time') shape = 'time';
      if (shape) values.push({ k: 'temporal', t: nowTemporal(this.now, shape) });
    }
    return BagValue.fromVec(ty, values);
  }

  private variable(index: number): Bag {
    if (this.seenVar[index]) {
      const error = this.variableErrors[index];
      if (error) throw error;
      return this.variables[index]!;
    }
    try {
      const expr = this.tree.variables[index];
      if (!expr) throw Indet.syntax('an unknown variable');
      const result = this.expr(expr);
      this.seenVar[index] = true;
      this.variables[index] = result;
      return result;
    } catch (error) {
      if (error instanceof Indet) {
        this.seenVar[index] = true;
        this.variableErrors[index] = error;
      }
      throw error;
    }
  }

  expr(expr: Expr): Bag {
    switch (expr.k) {
      case 'literal':
        return expr.bag;
      case 'badLiteral':
        throw Indet.syntax('a literal is not a valid lexical form of its type');
      case 'designator': {
        const bag = this.designator(expr.id);
        if (expr.mustBePresent && bag.length === 0) throw Indet.missing('a MustBePresent attribute is absent');
        return bag;
      }
      case 'selector':
        throw Indet.processing('AttributeSelector needs XPath, which this engine does not evaluate');
      case 'variable':
        return this.variable(expr.index);
      case 'function':
        throw Indet.syntax('a <Function> is only an argument of a higher-order function');
      case 'apply':
        if (isLazy(expr.func)) return callLazy(expr.func, expr.args, (arg) => this.expr(arg));
        return call(expr.func, expr.args.map((arg) => this.expr(arg)));
    }
  }

  private matches(m: { func: Expr extends never ? never : import('./expr.ts').MatchExpr['func']; literal: Expr; attribute: Expr }): boolean {
    const bag = this.expr(m.attribute);
    const literal = this.expr(m.literal);
    let first: Indet | undefined;
    for (const v of bag.values) {
      try {
        const result = call(m.func, [literal, BagValue.one(bag.ty, v)]);
        if (result.values.length === 1 && result.values[0]!.k === 'boolean' && result.values[0]!.b) return true;
      } catch (error) {
        if (error instanceof Indet && !first) first = error;
        else if (!(error instanceof Indet)) throw error;
      }
    }
    if (first) throw first;
    return false;
  }

  private target(target: Target): [MatchResult, Indet | undefined] {
    let error: Indet | undefined;
    for (const anyOf of target) {
      let anyError: Indet | undefined;
      let indeterminate = false;
      let matched = false;
      for (const allOf of anyOf) {
        let allError: Indet | undefined;
        let noMatch = false;
        for (const m of allOf) {
          try {
            if (!this.matches(m)) {
              noMatch = true;
              break;
            }
          } catch (e) {
            if (e instanceof Indet && !allError) allError = e;
            else if (!(e instanceof Indet)) throw e;
          }
        }
        if (noMatch) continue;
        if (!allError) {
          matched = true;
          break;
        }
        indeterminate = true;
        if (!anyError) anyError = allError;
      }
      if (matched) continue;
      if (!indeterminate) return ['NoMatch', undefined];
      if (!error) error = anyError ?? Indet.processing('a Target could not be evaluated');
    }
    if (error) return ['Indeterminate', error];
    return ['Match', undefined];
  }

  private rule(rule: Rule): Outcome {
    const failed = failedEffect(rule.effect);
    const [result, error] = this.target(rule.target);
    if (result === 'NoMatch') return outcomeOf('NotApplicable');
    if (result === 'Indeterminate') return outcomeOf(failed, (error ?? Indet.processing('a Target could not be evaluated')).status);
    if (rule.condition) {
      try {
        const bag = this.expr(rule.condition);
        let holds: boolean;
        try {
          holds = bag.asBoolean();
        } catch {
          throw Indet.processing('a Condition must evaluate to exactly one boolean');
        }
        if (!holds) return outcomeOf('NotApplicable');
      } catch (e) {
        if (e instanceof Indet) return outcomeOf(failed, e.status);
        throw e;
      }
    }
    const decision = ofEffect(rule.effect);
    try {
      return { decision, status: undefined, obligations: this.collect(rule.obligations, decision), advice: this.collect(rule.advice, decision) };
    } catch (e) {
      if (e instanceof Indet) return outcomeOf(failed, e.status);
      throw e;
    }
  }

  private node(index: number): Outcome {
    const node = this.tree.nodes[index]!;
    const [result, error] = this.target(node.target);
    if (result === 'NoMatch') return outcomeOf('NotApplicable');
    if (result === 'Indeterminate') return outcomeOf('IndDP', (error ?? Indet.processing('a Target could not be evaluated')).status);
    const candidates = node.index?.candidates((d) => this.designator(d));
    const skip = (i: number): boolean => candidates !== undefined && !candidates.has(i);
    let combined: Outcome;
    if (node.body.k === 'rules') {
      combined = combine(node, node.body.rules.length, (i) => (skip(i) ? outcomeOf('NotApplicable') : this.rule(node.body.k === 'rules' ? node.body.rules[i]! : neverRule())));
    } else if (node.alg.k === 'onlyOneApplicable') {
      const only = this.onlyOne(node.body.children, skip);
      if ('refusal' in only) return only.refusal;
      combined = only.outcome;
    } else {
      combined = combine(node, node.body.children.length, (i) => (skip(i) ? outcomeOf('NotApplicable') : this.node(node.body.k === 'children' ? node.body.children[i]! : 0)));
    }
    return this.attach(node, combined);
  }

  private onlyOne(children: number[], skip: (i: number) => boolean): { outcome: Outcome } | { refusal: Outcome } {
    let selected: number | undefined;
    for (let i = 0; i < children.length; i += 1) {
      if (skip(i)) continue;
      const child = children[i]!;
      const [result, error] = this.target(this.tree.nodes[child]!.target);
      if (result === 'Indeterminate') {
        return { refusal: outcomeOf('IndDP', (error ?? Indet.processing('a Target could not be evaluated')).status) };
      }
      if (result === 'Match') {
        if (selected !== undefined) {
          return { refusal: outcomeOf('IndDP', Indet.processing('more than one policy of an only-one-applicable set applies').status) };
        }
        selected = child;
      }
    }
    if (selected === undefined) return { outcome: outcomeOf('NotApplicable') };
    return { outcome: this.node(selected) };
  }

  private attach(node: Node, outcome: Outcome): Outcome {
    if (outcome.decision === 'Permit' || outcome.decision === 'Deny') {
      outcome.obligations.push(...this.collect(node.obligations, outcome.decision));
      outcome.advice.push(...this.collect(node.advice, outcome.decision));
    }
    return outcome;
  }

  private collect(holders: Holder[], decision: Ext): XacmlObligation[] {
    const resolved: XacmlObligation[] = [];
    for (const holder of holders) {
      if (!holder.on || ofEffect(holder.on) !== decision) continue;
      const assignments: XacmlAssignment[] = [];
      for (const assignment of holder.assignments) this.assign(assignment, assignments);
      resolved.push({ id: holder.id, assignments });
    }
    return resolved;
  }

  private assign(assignment: AssignmentExpr, out: XacmlAssignment[]): void {
    const bag = this.expr(assignment.expr);
    const dataType = typeUri(bag.ty);
    if (!dataType) throw Indet.syntax("an assignment's datatype is unknown");
    for (const v of bag.values) {
      const value = write(bag.ty, v);
      if (value === undefined) throw Indet.syntax("an assignment's value cannot be written");
      out.push({
        attributeId: assignment.attributeId,
        category: assignment.category,
        issuer: assignment.issuer,
        dataType,
        value,
      });
    }
  }
}

function neverRule(): Rule {
  throw new Error('unreachable');
}

interface Gathered {
  status: StatusKind | undefined;
  permit: [XacmlObligation[], XacmlObligation[]];
  deny: [XacmlObligation[], XacmlObligation[]];
}

function add(gathered: Gathered, outcome: Outcome): Ext {
  if (gathered.status === undefined) gathered.status = outcome.status;
  if (outcome.decision === 'Permit') {
    gathered.permit[0].push(...outcome.obligations);
    gathered.permit[1].push(...outcome.advice);
  } else if (outcome.decision === 'Deny') {
    gathered.deny[0].push(...outcome.obligations);
    gathered.deny[1].push(...outcome.advice);
  }
  return outcome.decision;
}

function finish(gathered: Gathered, decision: Ext): Outcome {
  const pair = decision === 'Permit' ? gathered.permit : decision === 'Deny' ? gathered.deny : [[], []];
  return { decision, status: gathered.status, obligations: pair[0], advice: pair[1] };
}

function combine(node: Node, count: number, child: (i: number) => Outcome): Outcome {
  const gathered: Gathered = { status: undefined, permit: [[], []], deny: [[], []] };
  const alg = node.alg;
  if (alg.k === 'denyOverrides' || alg.k === 'permitOverrides') {
    const wins: Ext = alg.k === 'denyOverrides' ? 'Deny' : 'Permit';
    const loses: Ext = alg.k === 'denyOverrides' ? 'Permit' : 'Deny';
    let d = false;
    let p = false;
    let dp = false;
    let sawLoser = false;
    for (let i = 0; i < count; i += 1) {
      const decision = add(gathered, child(i));
      if (decision === wins) return finish(gathered, wins);
      if (decision === loses) sawLoser = true;
      if (decision === 'IndD') d = true;
      else if (decision === 'IndP') p = true;
      else if (decision === 'IndDP') dp = true;
    }
    const winInd = wins === 'Deny' ? d : p;
    const loseInd = wins === 'Deny' ? p : d;
    const winExt: Ext = wins === 'Deny' ? 'IndD' : 'IndP';
    const loseExt: Ext = wins === 'Deny' ? 'IndP' : 'IndD';
    let decision: Ext;
    if (dp || (winInd && (loseInd || sawLoser))) decision = 'IndDP';
    else if (winInd) decision = winExt;
    else if (sawLoser) decision = loses;
    else if (loseInd) decision = loseExt;
    else decision = 'NotApplicable';
    return finish(gathered, decision);
  }
  if (alg.k === 'denyUnlessPermit' || alg.k === 'permitUnlessDeny') {
    const wins: Ext = alg.k === 'denyUnlessPermit' ? 'Permit' : 'Deny';
    const otherwise: Ext = alg.k === 'denyUnlessPermit' ? 'Deny' : 'Permit';
    for (let i = 0; i < count; i += 1) if (add(gathered, child(i)) === wins) return finish(gathered, wins);
    return finish(gathered, otherwise);
  }
  if (alg.k === 'firstApplicable') {
    for (let i = 0; i < count; i += 1) {
      const decision = add(gathered, child(i));
      if (decision === 'NotApplicable') continue;
      if (isIndeterminate(decision)) return finish(gathered, 'IndDP');
      return finish(gathered, decision);
    }
    return finish(gathered, 'NotApplicable');
  }
  if (alg.k === 'legacyRule' || alg.k === 'legacyPolicy') {
    const overriding = ofEffect(alg.effect);
    const other: Ext = alg.effect === 'Deny' ? 'Permit' : 'Deny';
    const could: Ext = alg.effect === 'Deny' ? 'IndD' : 'IndP';
    let error = false;
    let potential = false;
    let sawOther = false;
    for (let i = 0; i < count; i += 1) {
      const decision = add(gathered, child(i));
      if (decision === overriding) return finish(gathered, overriding);
      if (decision === other) sawOther = true;
      else if (isIndeterminate(decision)) {
        error = true;
        potential = potential || decision === could || decision === 'IndDP';
      }
    }
    if (alg.k === 'legacyRule') {
      if (potential) return finish(gathered, 'IndDP');
      if (sawOther) return finish(gathered, other);
      if (error) return finish(gathered, 'IndDP');
      return finish(gathered, 'NotApplicable');
    }
    if (error) return finish(gathered, overriding);
    if (sawOther) return finish(gathered, other);
    return finish(gathered, 'NotApplicable');
  }
  throw Indet.syntax('only-one-applicable combines policies, not rules');
}

export function evaluate(tree: Tree, request: Request, now: number, resolver: Resolver): Response {
  return new Context(tree, request, resolver, now).evaluate();
}

export type { AttributeValue, Designator };
