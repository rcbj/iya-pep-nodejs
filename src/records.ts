// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import type { Credential } from './credential.ts';
import { PepError } from './error.ts';
import { asUint, isObject, type Json } from './json.ts';
import { civilFromDays } from './engine/value.ts';

/** The most records a push carries. */
export const BATCH = 500;
/** The most records held while the service can't be reached. */
export const BUFFER = 10_000;

/** The queue of local decision records. */
export class Records {
  private readonly instance: string;
  private readonly queue: { [key: string]: Json }[] = [];
  private seq = 0;
  private dropped = 0;
  private shipped = 0;

  constructor(instance: string) {
    this.instance = instance;
  }

  /** Queues one record; `seq` and `at` are added here. */
  push(record: { [key: string]: Json }): void {
    this.seq += 1;
    const copy: { [key: string]: Json } = {};
    for (const key of Object.keys(record)) copy[key] = record[key]!;
    copy['seq'] = this.seq;
    copy['at'] = nowRfc3339();
    if (this.queue.length >= BUFFER) {
      this.queue.shift();
      this.dropped += 1;
    }
    this.queue.push(copy);
  }

  queued(): number {
    return this.queue.length;
  }

  /** (shipped, dropped) */
  counts(): [number, number] {
    return [this.shipped, this.dropped];
  }

  /** Pushes one batch. Records up to the acknowledged `seq` leave the queue. */
  async ship(credential: Credential, url: string): Promise<number> {
    const batch = this.queue.slice(0, BATCH);
    if (batch.length === 0) return 0;
    const body: Json = { instance: this.instance, events: batch };
    const answer = await credential.call('audit', 'POST', url, 'application/json', [], { kind: 'json', value: body });
    if (answer.status !== 200) {
      throw new PepError('refused', `${url} answered ${answer.status}: ${answer.body.slice(0, 200)}`);
    }
    const json = answer.json();
    const acknowledged = isObject(json) ? (asUint(json['acknowledged']) ?? 0) : 0;
    const before = this.queue.length;
    while (this.queue.length > 0) {
      const seq = asUint(this.queue[0]?.['seq']);
      if (seq === undefined || seq > acknowledged) break;
      this.queue.shift();
    }
    const gone = before - this.queue.length;
    this.shipped += gone;
    return gone;
  }
}

/** Now, as RFC 3339 UTC with milliseconds. */
export function nowRfc3339(at: Date = new Date()): string {
  const ms = at.getTime();
  const secs = Math.floor(ms / 1000);
  const millis = ms - secs * 1000;
  const days = Math.floor(secs / 86_400);
  const rem = ((secs % 86_400) + 86_400) % 86_400;
  const [year, month, day] = civilFromDays(days);
  const pad = (n: number, width: number): string => String(n).padStart(width, '0');
  return `${pad(year, 4)}-${pad(month, 2)}-${pad(day, 2)}T${pad(Math.floor(rem / 3600), 2)}:${pad(Math.floor((rem % 3600) / 60), 2)}:${pad(rem % 60, 2)}.${pad(millis, 3)}Z`;
}
