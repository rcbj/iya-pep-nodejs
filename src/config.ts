// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { PepError } from './error.ts';
import { asBool, asObject, asString, asUint, type Json } from './json.ts';

/** The client the PEP's self-assertion is presented through. */
export const DEFAULT_CLIENT_ID = 'sts-remote-pep';
/** `local` with no signal stream: how often the policy is pulled. */
export const DEFAULT_POLL_INTERVAL_MS = 15_000;
/** `local` with a signal stream: the pull that runs in case an event is lost. */
export const DEFAULT_FALLBACK_POLL_MS = 300_000;
export const DEFAULT_HEARTBEAT_INTERVAL_MS = 30_000;
export const DEFAULT_TIMEOUT_MS = 10_000;
/** The longest a cached Permit may live (`central`). */
export const MAX_PERMIT_CACHE_MS = 60_000;
/** The most Permits `central` mode keeps, by default. */
export const DEFAULT_PERMIT_CACHE_MAX_ENTRIES = 10_000;
/** The largest `permitCacheMaxEntries` accepted. */
export const MAX_PERMIT_CACHE_MAX_ENTRIES = 1_000_000;

/** Who decides. `local` is the default. */
export type Mode = 'central' | 'local';

const KNOWN = [
  'name',
  'mode',
  'assertionKey',
  'clientId',
  'pdpUrl',
  'application',
  'pollIntervalMs',
  'fallbackPollMs',
  'heartbeatIntervalMs',
  'decisionRecords',
  'permitCacheMs',
  'permitCacheMaxEntries',
  'signals',
  'supportedObligations',
  'tlsCa',
  'timeoutMs',
] as const;

/** The configuration: the `pep` section of a library's configuration file. */
export interface PepConfig {
  /** The PEP's name: its service account's username, and `iss` and `sub`. */
  name: string;
  mode: Mode;
  /** The path of the PEP's private key, in PEM. Read again when it changes. */
  assertionKey: string;
  clientId: string;
  /** The service, with `/realm/<id>` for a realm. */
  pdpUrl: string;
  /** The application the PEP is bound to. */
  application: string;
  pollIntervalMs: number;
  fallbackPollMs: number;
  heartbeatIntervalMs: number;
  /** Send each local decision's record to the service's audit log. */
  decisionRecords: boolean;
  /** `central` only: how long a Permit is reused. 0, the default, is off. */
  permitCacheMs: number;
  /**
   * `central` only: the most Permits kept, from 1 to 1000000. Past it, the
   * least recently used goes.
   */
  permitCacheMaxEntries: number;
  /** The host library hands over `pep-policies-changed` events. */
  signals: boolean;
  /** Obligation types the host discharges, sent as `context.supported_obligations`. */
  supportedObligations: string[];
  /** PEM trust anchors for the service's TLS, added to the system's. */
  tlsCa: string;
  timeoutMs: number;
}

/** The defaults around the four values nothing can default. */
export function pepConfig(
  name: string,
  mode: Mode,
  assertionKey: string,
  pdpUrl: string,
  application: string,
): PepConfig {
  return {
    name,
    mode,
    assertionKey,
    clientId: DEFAULT_CLIENT_ID,
    pdpUrl,
    application,
    pollIntervalMs: DEFAULT_POLL_INTERVAL_MS,
    fallbackPollMs: DEFAULT_FALLBACK_POLL_MS,
    heartbeatIntervalMs: DEFAULT_HEARTBEAT_INTERVAL_MS,
    decisionRecords: true,
    permitCacheMs: 0,
    permitCacheMaxEntries: DEFAULT_PERMIT_CACHE_MAX_ENTRIES,
    signals: false,
    supportedObligations: [],
    tlsCa: '',
    timeoutMs: DEFAULT_TIMEOUT_MS,
  };
}

function text(map: { [key: string]: Json }, key: string, fallback: string): string {
  if (!(key in map) || map[key] === null) return fallback;
  const value = asString(map[key]);
  if (value === undefined) throw new PepError('config', `pep.${key} must be a string`);
  return value;
}

function number(map: { [key: string]: Json }, key: string, fallback: number): number {
  if (!(key in map) || map[key] === null) return fallback;
  const value = asUint(map[key]);
  if (value === undefined) throw new PepError('config', `pep.${key} must be a non-negative integer`);
  return value;
}

function flag(map: { [key: string]: Json }, key: string, fallback: boolean): boolean {
  if (!(key in map) || map[key] === null) return fallback;
  const value = asBool(map[key]);
  if (value === undefined) throw new PepError('config', `pep.${key} must be true or false`);
  return value;
}

/**
 * Reads a `pep` JSON section (camelCase members). `pdpUrl` and `application`
 * may be absent when the library supplies them. An unknown member is refused.
 */
export function fromJson(section: Json, defaultPdpUrl: string, defaultApplication: string): PepConfig {
  const map = asObject(section);
  if (!map) throw new PepError('config', 'pep must be an object');
  for (const key of Object.keys(map)) {
    if (!KNOWN.includes(key as (typeof KNOWN)[number])) throw new PepError('config', `pep.${key} is not a setting`);
  }
  const modeText = text(map, 'mode', 'local');
  if (modeText !== 'central' && modeText !== 'local') {
    throw new PepError('config', `pep.mode is "${modeText}"; it must be central or local`);
  }
  let supportedObligations: string[] = [];
  const rawObligations = map['supportedObligations'];
  if (rawObligations !== undefined && rawObligations !== null) {
    if (!Array.isArray(rawObligations)) throw new PepError('config', 'pep.supportedObligations must be an array');
    supportedObligations = rawObligations.map((item) => {
      if (typeof item !== 'string') throw new PepError('config', 'pep.supportedObligations must be strings');
      return item;
    });
  }
  const config: PepConfig = {
    name: text(map, 'name', ''),
    mode: modeText,
    assertionKey: text(map, 'assertionKey', ''),
    clientId: text(map, 'clientId', DEFAULT_CLIENT_ID),
    pdpUrl: text(map, 'pdpUrl', defaultPdpUrl),
    application: text(map, 'application', defaultApplication),
    pollIntervalMs: number(map, 'pollIntervalMs', DEFAULT_POLL_INTERVAL_MS),
    fallbackPollMs: number(map, 'fallbackPollMs', DEFAULT_FALLBACK_POLL_MS),
    heartbeatIntervalMs: number(map, 'heartbeatIntervalMs', DEFAULT_HEARTBEAT_INTERVAL_MS),
    decisionRecords: flag(map, 'decisionRecords', true),
    permitCacheMs: number(map, 'permitCacheMs', 0),
    permitCacheMaxEntries: number(map, 'permitCacheMaxEntries', DEFAULT_PERMIT_CACHE_MAX_ENTRIES),
    signals: flag(map, 'signals', false),
    supportedObligations,
    tlsCa: text(map, 'tlsCa', ''),
    timeoutMs: number(map, 'timeoutMs', DEFAULT_TIMEOUT_MS),
  };
  validate(config);
  return config;
}

function badConfig(message: string): never {
  throw new PepError('config', message);
}

/** Refuses a configuration the PEP can't run with. */
export function validate(config: PepConfig): void {
  if (
    config.name.length === 0 ||
    config.name.length > 128 ||
    ![...config.name].every((c) => /[A-Za-z0-9._-]/.test(c))
  ) {
    badConfig('pep.name must be 1 to 128 characters of [A-Za-z0-9._-]');
  }
  if (config.assertionKey.length === 0) badConfig("pep.assertionKey must name the PEP's private key file");
  if (config.clientId.length === 0) badConfig('pep.clientId must not be empty');
  let url: URL;
  try {
    url = new URL(config.pdpUrl);
  } catch {
    badConfig(`pep.pdpUrl "${config.pdpUrl}" is not an http(s) URL without a query`);
  }
  if (
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    url.hostname.length === 0 ||
    // `search` and `hash` are empty for a bare `?` or `#`, which the
    // serialised URL keeps; Rust's `url` crate reports both as present.
    url.href.includes('?') ||
    url.href.includes('#')
  ) {
    badConfig(`pep.pdpUrl "${config.pdpUrl}" is not an http(s) URL without a query`);
  }
  if (config.application.length === 0) badConfig('pep.application must name the application the PEP is bound to');
  const ranges: [string, number, number][] = [
    ['pollIntervalMs', config.pollIntervalMs, 1000],
    ['fallbackPollMs', config.fallbackPollMs, 1000],
    ['heartbeatIntervalMs', config.heartbeatIntervalMs, 1000],
    ['timeoutMs', config.timeoutMs, 100],
  ];
  for (const [key, value, min] of ranges) {
    if (value < min || value > 86_400_000) badConfig(`pep.${key} must be from ${min} to 86400000`);
  }
  if (config.permitCacheMs > MAX_PERMIT_CACHE_MS) {
    badConfig(`pep.permitCacheMs must be at most ${MAX_PERMIT_CACHE_MS}`);
  }
  if (
    !Number.isInteger(config.permitCacheMaxEntries) ||
    config.permitCacheMaxEntries < 1 ||
    config.permitCacheMaxEntries > MAX_PERMIT_CACHE_MAX_ENTRIES
  ) {
    badConfig(`pep.permitCacheMaxEntries must be from 1 to ${MAX_PERMIT_CACHE_MAX_ENTRIES}`);
  }
  if (config.permitCacheMs > 0 && config.mode === 'local') {
    badConfig('pep.permitCacheMs is for central mode; a local PEP decides in process');
  }
}

/** The service's base URL, without a trailing slash. */
export function base(config: PepConfig): string {
  return config.pdpUrl.replace(/\/+$/, '');
}

/** The realm's id from `/realm/<id>`, or empty for the default realm. */
export function realm(config: PepConfig): string {
  let url: URL;
  try {
    url = new URL(config.pdpUrl);
  } catch {
    return '';
  }
  const segments = url.pathname.split('/').filter((part) => part.length > 0);
  const at = segments.indexOf('realm');
  if (at < 0) return '';
  return segments[at + 1] ?? '';
}
