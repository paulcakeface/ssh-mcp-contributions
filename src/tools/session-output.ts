import { randomUUID } from 'node:crypto';
import { redactText } from '../guard/redactor.js';
import { finalizeCapped } from '../ssh/output-buffer.js';
import type { BackgroundSession } from '../ssh/session.js';
import type { BackgroundOutputSnapshot } from '../ssh/background-output.js';

export type OutputStream = 'stdout' | 'stderr';
interface Snapshot extends Omit<BackgroundOutputSnapshot, 'output'> {
  snapshotId: string;
  sessionId: string;
  stream: OutputStream;
  capturedAt: string;
  status: string;
  exitCode: number | null;
  jobState?: string;
  signal?: string;
  stopOutcome?: string;
  terminalAt?: Date;
  redactedCharsOmitted: number;
  text: string;
}

const REDACTED_SNAPSHOT_CAP = 200_000;
const LEGACY_RESULT_CAP = 45_000;

/** A cursor reads a frozen, already-redacted snapshot, not a moving raw log.
 * At most one snapshot per stream/session. Starting a new one explicitly
 * invalidates its previous cursor; removing the session releases its snapshots.
 */
export class SessionOutputPager {
  private readonly snapshots = new WeakMap<BackgroundSession, Partial<Record<OutputStream, Snapshot>>>();

  page(session: BackgroundSession, stream: OutputStream, pageSize: number, cursor?: string): string {
    let byStream = this.snapshots.get(session);
    if (!byStream) {
      byStream = {};
      this.snapshots.set(session, byStream);
    }
    let snapshot = byStream[stream];
    let offset = 0;
    if (cursor !== undefined) {
      const match = /^([a-f0-9-]{36}):(\d{1,9})$/.exec(cursor);
      if (!snapshot || !match || match[1] !== snapshot.snapshotId) {
        throw new Error('Output cursor expired or belongs to a different snapshot; start a new page without cursor.');
      }
      offset = Number(match[2]);
      if (offset > snapshot.text.length || splitsSurrogate(snapshot.text, offset)) {
        throw new Error('Invalid output cursor offset.');
      }
      // Watching a running job is activity even when reading an older snapshot.
      session.lastActivity = new Date();
    } else {
      const { output, ...retention } = session.outputSnapshot(stream);
      // Redact the whole retained window before slicing. Redacting each page
      // separately can split a secret assignment or a multi-line private key.
      const redacted = redactText(output, { entropyScan: true });
      const retained = finalizeCapped(redacted, REDACTED_SNAPSHOT_CAP, 'tail');
      snapshot = {
        ...retention,
        snapshotId: randomUUID(),
        sessionId: session.id,
        stream,
        capturedAt: new Date().toISOString(),
        status: session.status,
        exitCode: session.getExitCode() ?? null,
        jobState: session.toInfo().jobState,
        signal: session.toInfo().signal,
        stopOutcome: session.toInfo().stopOutcome,
        terminalAt: session.toInfo().terminalAt,
        redactedCharsOmitted: redacted.length - retained.length,
        text: retained,
      };
      byStream[stream] = snapshot;
    }
    let end = Math.min(snapshot.text.length, offset + pageSize);
    if (splitsSurrogate(snapshot.text, end)) end--;
    const { text, ...metadata } = snapshot;
    return JSON.stringify({
      ...metadata,
      offset,
      totalChars: text.length,
      output: text.slice(offset, end),
      nextCursor: end < text.length ? snapshot.snapshotId + ':' + end : null,
    });
  }

  recent(session: BackgroundSession, stream: OutputStream, lines: number): string {
    const snapshot = session.outputSnapshot(stream);
    const redacted = redactText(snapshot.output, { entropyScan: true });
    const tail = redacted.split('\n').slice(-lines).join('\n');
    const retained = finalizeCapped(tail, LEGACY_RESULT_CAP, 'tail');
    const notices: string[] = [];
    if (snapshot.omittedChars) {
      notices.push(snapshot.omittedChars + ' source UTF-16 code units discarded by retention');
    }
    if (snapshot.partialDiscarded) notices.push('an oversized unfinished line is being discarded');
    if (retained.length < tail.length) notices.push((tail.length - retained.length) + ' redacted code units omitted from this response');
    if (tail.length < redacted.length && !notices.length) {
      return retained + '\n\n[older retained output available via pageSize]';
    }
    return notices.length
      ? retained + '\n\n[output truncated: ' + notices.join('; ') + '; use pageSize for retained output; use a remote log file for full history]'
      : retained;
  }
}

function splitsSurrogate(text: string, index: number): boolean {
  if (index <= 0 || index >= text.length) return false;
  const before = text.charCodeAt(index - 1);
  const after = text.charCodeAt(index);
  return before >= 0xd800 && before <= 0xdbff && after >= 0xdc00 && after <= 0xdfff;
}
