// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

/** A small XML DOM: local names, the way roxmltree exposes a document. */

export class XmlParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'XmlParseError';
  }
}

export interface XmlAttr {
  name: string;
  value: string;
}

export interface XmlElement {
  name: string;
  rawName: string;
  attrs: XmlAttr[];
  children: XmlChild[];
}

export type XmlChild = { kind: 'element'; element: XmlElement } | { kind: 'text'; text: string };

export function elements(node: XmlElement): XmlElement[] {
  const out: XmlElement[] = [];
  for (const child of node.children) {
    if (child.kind === 'element') out.push(child.element);
  }
  return out;
}

export function named(node: XmlElement, name: string): XmlElement[] {
  return elements(node).filter((child) => child.name === name);
}

export function first(node: XmlElement, name: string): XmlElement | undefined {
  return named(node, name)[0];
}

/** An attribute by local name. An empty one counts as absent. */
export function attribute(node: XmlElement, name: string): string | undefined {
  const value = rawAttribute(node, name);
  if (value === undefined || value === '') return undefined;
  return value;
}

export function rawAttribute(node: XmlElement, name: string): string | undefined {
  for (const attr of node.attrs) {
    if (attr.name === name) return attr.value;
  }
  return undefined;
}

export function textOf(node: XmlElement): string {
  let out = '';
  const walk = (el: XmlElement): void => {
    for (const child of el.children) {
      if (child.kind === 'text') out += child.text;
      else walk(child.element);
    }
  };
  walk(node);
  return out;
}

/** Descendants, the element itself included, in document order. */
export function descendants(node: XmlElement): XmlElement[] {
  const out: XmlElement[] = [];
  const walk = (el: XmlElement): void => {
    out.push(el);
    for (const child of el.children) {
      if (child.kind === 'element') walk(child.element);
    }
  };
  walk(node);
  return out;
}

export function parseDocument(xml: string): XmlElement {
  const p = new Parser(xml.charCodeAt(0) === 0xfeff ? xml.slice(1) : xml);
  p.skipMisc();
  if (p.eof()) throw new XmlParseError('the document is empty');
  const root = p.element();
  p.skipMisc();
  if (!p.eof()) throw new XmlParseError('the document has trailing content');
  return root;
}

class Parser {
  private i = 0;
  private readonly s: string;
  constructor(s: string) {
    this.s = s;
  }

  eof(): boolean {
    return this.i >= this.s.length;
  }

  private peek(n = 0): string {
    return this.s[this.i + n] ?? '';
  }

  private starts(text: string): boolean {
    return this.s.startsWith(text, this.i);
  }

  private bump(): string {
    const c = this.s[this.i] ?? '';
    this.i += 1;
    return c;
  }

  skipMisc(): void {
    for (;;) {
      this.skipSpace();
      if (this.starts('<!--')) this.skipComment();
      else if (this.starts('<?')) this.skipPi();
      else if (this.starts('<!DOCTYPE') || this.starts('<!doctype')) {
        throw new XmlParseError('the document has a doctype');
      } else return;
    }
  }

  private skipSpace(): void {
    while (!this.eof() && isSpace(this.peek())) this.i += 1;
  }

  private skipComment(): void {
    this.i += 4;
    const at = this.s.indexOf('-->', this.i);
    if (at < 0) throw new XmlParseError('an unclosed comment');
    this.i = at + 3;
  }

  private skipPi(): void {
    this.i += 2;
    const at = this.s.indexOf('?>', this.i);
    if (at < 0) throw new XmlParseError('an unclosed processing instruction');
    this.i = at + 2;
  }

  element(): XmlElement {
    if (!this.starts('<') || this.peek(1) === '/' || this.peek(1) === '!' || this.peek(1) === '?') {
      throw new XmlParseError('expected an element');
    }
    this.i += 1;
    const rawName = this.readName();
    const attrs: XmlAttr[] = [];
    for (;;) {
      this.skipSpace();
      if (this.starts('/>')) {
        this.i += 2;
        return { name: localName(rawName), rawName, attrs, children: [] };
      }
      if (this.starts('>')) {
        this.i += 1;
        break;
      }
      const attrRaw = this.readName();
      this.skipSpace();
      if (this.bump() !== '=') throw new XmlParseError('an attribute lacks =');
      this.skipSpace();
      attrs.push({ name: localName(attrRaw), value: this.readAttrValue() });
    }
    const children: XmlChild[] = [];
    let text = '';
    const flush = (): void => {
      if (text.length > 0) {
        children.push({ kind: 'text', text });
        text = '';
      }
    };
    for (;;) {
      if (this.eof()) throw new XmlParseError(`<${rawName}> is not closed`);
      if (this.starts('</')) {
        flush();
        this.i += 2;
        const end = this.readName();
        this.skipSpace();
        if (this.bump() !== '>') throw new XmlParseError('a bad end tag');
        if (end !== rawName) throw new XmlParseError(`</${end}> does not close <${rawName}>`);
        return { name: localName(rawName), rawName, attrs, children };
      }
      if (this.starts('<!--')) {
        flush();
        this.skipComment();
        continue;
      }
      if (this.starts('<![CDATA[')) {
        text += this.readCdata();
        continue;
      }
      if (this.starts('<?')) {
        flush();
        this.skipPi();
        continue;
      }
      if (this.starts('<!')) throw new XmlParseError('a declaration is not accepted');
      if (this.starts('<')) {
        flush();
        children.push({ kind: 'element', element: this.element() });
        continue;
      }
      text += this.readTextChar();
    }
  }

  private readName(): string {
    const start = this.i;
    const first = this.peek();
    if (!isNameStart(first)) throw new XmlParseError('expected a name');
    this.i += 1;
    while (isNameChar(this.peek())) this.i += 1;
    return this.s.slice(start, this.i);
  }

  private readAttrValue(): string {
    const quote = this.bump();
    if (quote !== '"' && quote !== "'") throw new XmlParseError('an attribute value is not quoted');
    let out = '';
    while (!this.eof() && this.peek() !== quote) {
      if (this.peek() === '<') throw new XmlParseError('an attribute value holds <');
      if (this.peek() === '&') {
        out += this.readRef();
        continue;
      }
      const c = this.readNormalized();
      out += c === '\t' || c === '\n' || c === '\r' ? ' ' : c;
    }
    if (this.bump() !== quote) throw new XmlParseError('an attribute value is not closed');
    return out;
  }

  private readTextChar(): string {
    if (this.peek() === '&') return this.readRef();
    return this.readNormalized();
  }

  private readCdata(): string {
    this.i += 9;
    const at = this.s.indexOf(']]>', this.i);
    if (at < 0) throw new XmlParseError('an unclosed CDATA section');
    let out = '';
    while (this.i < at) out += this.readNormalized();
    this.i = at + 3;
    return out;
  }

  /** Newline normalization of one literal character: CR LF and CR become LF. */
  private readNormalized(): string {
    const c = this.bump();
    if (c === '\r') {
      if (this.peek() === '\n') this.i += 1;
      return '\n';
    }
    return c;
  }

  private readRef(): string {
    this.i += 1;
    if (this.peek() === '#') {
      this.i += 1;
      let hex = false;
      if (this.peek() === 'x' || this.peek() === 'X') {
        hex = true;
        this.i += 1;
      }
      const start = this.i;
      while (hex ? isHex(this.peek()) : isDigit(this.peek())) this.i += 1;
      if (this.i === start || this.bump() !== ';') throw new XmlParseError('a bad character reference');
      const cp = Number.parseInt(this.s.slice(start, this.i - 1), hex ? 16 : 10);
      if (!Number.isFinite(cp) || cp <= 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
        throw new XmlParseError('a character reference is not a character');
      }
      return String.fromCodePoint(cp);
    }
    const start = this.i;
    while (isNameChar(this.peek())) this.i += 1;
    const name = this.s.slice(start, this.i);
    if (this.bump() !== ';') throw new XmlParseError('a bad entity reference');
    switch (name) {
      case 'lt':
        return '<';
      case 'gt':
        return '>';
      case 'amp':
        return '&';
      case 'quot':
        return '"';
      case 'apos':
        return "'";
      default:
        throw new XmlParseError(`unknown entity &${name};`);
    }
  }
}

function localName(qname: string): string {
  const at = qname.indexOf(':');
  return at < 0 ? qname : qname.slice(at + 1);
}

function isSpace(c: string): boolean {
  return c === ' ' || c === '\t' || c === '\n' || c === '\r';
}

function isDigit(c: string): boolean {
  return c >= '0' && c <= '9';
}

function isHex(c: string): boolean {
  return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

function isNameStart(c: string): boolean {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c === '_' || c === ':';
}

function isNameChar(c: string): boolean {
  return isNameStart(c) || isDigit(c) || c === '-' || c === '.' || c === '\u00b7';
}
