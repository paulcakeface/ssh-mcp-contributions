import type { ClientChannel } from 'ssh2';
import type { Profile, SessionOpts, SessionInfo } from '../types.js';
import { InteractiveSession, BackgroundSession, stripAnsi, type Session , type CloseOutcome } from './session.js';
import { shellSingleQuote } from '../guard/sanitizer.js';
import { openWithRetry, ExecDispatchError, execMayRetry } from './channel-retry.js';
import { terminateChannel } from './channel-signal.js';
import { randomUUID } from 'crypto';

/**
 * How the manager reaches the SSH connection.
 *
 * Deliberately narrow: the manager opens channels and reports channel
 * open/close, but knows nothing about connecting, reconnecting or exec. That
 * keeps session bookkeeping — which grows with every session feature — out of
 * the connection lifecycle it kept getting tangled with.
 */
export interface SessionManagerDeps {
  /**
   * Read on every call rather than snapshotted at construction: limits,
   * timeouts and workdir all come from the profile, and the profile object can
   * be replaced (a config reload, or a test adjusting a limit).
   */
  profile(): Profile;
  openShell(): Promise<ClientChannel>;
  openExec(command: string, canDispatch?: () => boolean): Promise<ClientChannel>;
  onChannelOpened(): void;
  onChannelClosed(): void;
}

export interface JobLookup {
  info: SessionInfo;
  session?: Session;
}

interface RetainedJob {
  session?: BackgroundSession;
  info: SessionInfo;
  expiresAt: number;
  released: boolean;
}

// Fixed receipt lifetime, independent of idle polling. A bounded process-local
// history protects ordinary MCP reconnects, not server restarts.
const JOB_RETENTION_MS = 15 * 60_000;
const MAX_RETAINED_JOBS = 16;

/** Owns the named sessions of a single SSH connection. */
export class SessionManager {
  private sessions = new Map<string, Session>();
  private pending = new Map<string, SessionInfo>();
  private retained = new Map<string, RetainedJob>();
  private generation = 0;

  constructor(private deps: SessionManagerDeps) {}

  get size(): number {
    return this.sessions.size + [...this.pending.keys()].filter(name => !this.sessions.has(name)).length;
  }

  get retainedJobCount(): number {
    this.pruneRetained();
    return this.retained.size;
  }

  private pruneRetained(): void {
    const now = Date.now();
    for (const [name, job] of this.retained) {
      if (job.expiresAt <= now) this.retained.delete(name);
    }
  }

  private retain(session: BackgroundSession, released = false): void {
    this.pruneRetained();
    const old = this.retained.get(session.name);
    if (old?.session === session && old.info.id === session.id) {
      old.released ||= released;
      return;
    }
    // Never overwrite a newer job that reused the name.
    if (old || (this.sessions.has(session.name) && this.sessions.get(session.name) !== session) ||
        (this.pending.has(session.name) && this.pending.get(session.name)!.id !== session.id)) return;
    this.retainReceipt(session.toInfo(), released, session);
  }

  private retainReceipt(info: SessionInfo, released = false, session?: BackgroundSession): void {
    this.pruneRetained();
    const current = this.pending.get(info.name) ?? this.sessions.get(info.name)?.toInfo();
    if ((current && current.id !== info.id) || this.retained.has(info.name)) return;
    this.retained.set(info.name, { session, info, expiresAt: Date.now() + JOB_RETENTION_MS, released });
    while (this.retained.size > MAX_RETAINED_JOBS) {
      const oldest = this.retained.keys().next().value;
      if (oldest === undefined) break;
      this.retained.delete(oldest);
    }
  }

  async open(opts: SessionOpts): Promise<Session> {
    const profile = this.deps.profile();
    this.pruneRetained();
    const existing = this.sessions.get(opts.name);
    const pending = this.pending.get(opts.name);
    const retained = this.retained.get(opts.name);
    if (existing || pending || (retained && !retained.released)) {
      const info = existing?.toInfo() ?? pending ?? (retained!.session?.toInfo() ?? retained!.info);
      throw new Error('Session "' + opts.name + '" already exists on ' + profile.name +
        ' (id=' + info.id + ', state=' + (info.jobState ?? info.status) +
        '). Inspect the existing session or acknowledge its terminal receipt before reusing this name.');
    }
    if (this.size >= profile.sessionMaxPerConnection) {
      throw new Error('Session limit reached for ' + profile.name + ' (max: ' + profile.sessionMaxPerConnection + ')');
    }
    if (opts.type === 'background' && !opts.command) throw new Error('Background sessions require a command');
    const ttlMs = opts.ttlMs === undefined
      ? profile.sessionIdleTimeoutMs
      : boundedTtl(opts.ttlMs, opts.type, profile);
    const id = randomUUID();
    const now = new Date();
    const generation = this.generation;
    // Reserve synchronously, before awaiting the channel. A second caller
    // must not dispatch the same named command or bypass the profile limit.
    this.retained.delete(opts.name);
    this.pending.set(opts.name, {
      id, name: opts.name, profile: profile.name, type: opts.type, status: 'starting',
      ...(opts.type === 'background' ? { jobState: 'starting', exitCode: null } : {}),
      createdAt: now, lastActivity: now, ttlMs,
    });
    try {
      return opts.type === 'interactive'
        ? await this.openInteractive(id, opts.name, ttlMs, generation)
        : await this.openBackground(id, opts.name, opts.command!, ttlMs, generation);
    } catch (error) {
      if (opts.type === 'background' && !execMayRetry(error)) {
        const info = this.pending.get(opts.name);
        if (info?.id === id) this.retainReceipt({
          ...info, status: 'disconnected', jobState: 'unknown', exitCode: null, terminalAt: new Date(),
        });
        throw new Error('Background job "' + opts.name + '" (id=' + id + ') outcome unknown; inspect remote state before retrying. ' +
          (error instanceof Error ? error.message : String(error)));
      }
      throw error;
    } finally {
      if (this.pending.get(opts.name)?.id === id) this.pending.delete(opts.name);
    }
  }

  /**
   * Register a session and tie its lifetime to its channel.
   *
   * The eviction is guarded: close() only ends the stream, so a channel's
   * 'close' can arrive long after the same name was reused, and an unguarded
   * delete would evict the *new* session — leaving its channel open but
   * unreachable through get/list/close/reap.
   */
  private register(name: string, session: Session, stream: ClientChannel): void {
    this.sessions.set(name, session);
    this.deps.onChannelOpened();

    stream.once('close', () => {
      this.deps.onChannelClosed();
      if (this.sessions.get(name) === session) {
        this.sessions.delete(name);
        if (session instanceof BackgroundSession) this.retain(session);
      }
    });
  }

  private async openInteractive(id: string, name: string, ttlMs: number, generation: number): Promise<Session> {
    let stream: ClientChannel;
    try {
      stream = await openWithRetry(() => this.deps.openShell());
    } catch (err) {
      throw new Error(`Failed to open interactive session: ${err instanceof Error ? err.message : String(err)}`);
    }

    const session = new InteractiveSession(id, name, this.deps.profile().name, stream, ttlMs);
    if (generation !== this.generation) {
      await session.close().catch(() => {});
      throw new Error('Session startup superseded by connection shutdown');
    }
    this.register(name, session, stream);
    try {
      await this.primeShell(stream, session);
      if (generation !== this.generation) throw new Error('Session startup superseded by connection shutdown');
    } catch (err) {
      await session.close().catch(() => { /* channel already going away */ });
      if (this.sessions.get(name) === session) this.sessions.delete(name);
      throw err;
    }
    return session;
  }


  /**
   * Quiet the shell down and confirm it can run the session protocol — in one
   * round trip.
   *
   * Priming suppresses the prompt, history and bracketed paste, all of which
   * would otherwise land in command output. The readiness marker at the end
   * doubles as the handshake: it comes back only from a shell that can run
   * `printf`, which is the same capability every later command depends on.
   *
   * This replaced two weaker mechanisms. Waiting for a prompt with /[#$>]\s*$/
   * was a guess that failed on busybox ash (its prompt is followed by a
   * cursor-position query) and would silently "succeed" on cmd.exe, which
   * presents a `>` prompt and then cannot run a single command — every call
   * afterwards sat until the 60s command timeout with nothing useful to say.
   */
  private primeShell(stream: ClientChannel, session: InteractiveSession): Promise<void> {
    const { workdir, name: profileName } = this.deps.profile();
    // Split literals: the echoed input never contains the assembled marker, so
    // only the shell's own output can satisfy the match.
    const parts = ['SSHMCP_RDY', `_${randomUUID()}`];
    const marker = parts.join('');

    return new Promise((resolve, reject) => {
      let buffer = '';
      let settled = false;

      const settle = (err?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        stream.removeListener('data', onData);
        err ? reject(err) : resolve();
      };

      const onData = (data: Buffer) => {
        buffer += data.toString();
        if (stripAnsi(buffer).includes(marker)) settle();
      };

      const timer = setTimeout(() => settle(new Error(
        `Interactive sessions are not supported on ${profileName}: its shell did not complete the ` +
        'session handshake. The protocol requires a POSIX shell (sh/bash/ash/zsh); cmd.exe and ' +
        'PowerShell do not provide it. Use read-command / run-command instead, which work on any shell.',
      )), 5000);

      stream.on('data', onData);
      stream.write('PS1=""\n');
      stream.write('set +o history 2>/dev/null\n');
      stream.write('bind "set enable-bracketed-paste off" 2>/dev/null\n');
      if (workdir) {
        stream.write(`cd ${shellSingleQuote(workdir)}\n`);
        session.setCwd(workdir);
      }
      stream.write(`printf '%s%s\\n' '${parts[0]}' '${parts[1]}'\n`);
    });
  }

  private async openBackground(id: string, name: string, command: string, ttlMs: number, generation: number): Promise<Session> {
    const profile = this.deps.profile();
    const stream = await new Promise<ClientChannel>((resolve, reject) => {
      let settled = false;
      const canDispatch = () => !settled && generation === this.generation;
      const timer = setTimeout(() => {
        settled = true;
        reject(new ExecDispatchError('Timed out waiting for background exec acknowledgement', true));
      }, profile.timeout);
      const open = () => {
        if (!canDispatch()) return Promise.reject(new ExecDispatchError('Background startup superseded', false));
        return this.deps.openExec(command, canDispatch);
      };
      openWithRetry(open, { shouldRetry: error => canDispatch() && execMayRetry(error) }).then(channel => {
        if (!canDispatch()) {
          // An acknowledgement may arrive after the caller got an unknown receipt.
          // Ask the host to stop; do not register a new session or claim success.
          terminateChannel(channel);
          try { channel.end(); } catch { /* disconnected */ }
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(new ExecDispatchError('Background acknowledgement arrived after connection shutdown', true));
          }
          return;
        }
        settled = true;
        clearTimeout(timer);
        resolve(channel);
      }, error => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(error);
      });
    });
    if (generation !== this.generation) {
      terminateChannel(stream);
      throw new ExecDispatchError('Background startup superseded after dispatch', true);
    }

    const session = new BackgroundSession(
      id, name, profile.name, stream, ttlMs, profile.sessionBackgroundMaxMs,
    );
    this.register(name, session, stream);
    return session;
  }

  get(name: string): Session | undefined {
    return this.sessions.get(name);
  }

  list(): Session[] {
    return Array.from(this.sessions.values());
  }

  getJob(name: string, expectedId?: string): JobLookup | undefined {
    this.pruneRetained();
    const session = this.sessions.get(name) ?? this.retained.get(name)?.session;
    const info = session?.toInfo() ?? this.retained.get(name)?.info ?? this.pending.get(name);
    if (!info) return undefined;
    if (expectedId !== undefined && info.id !== expectedId) {
      throw new Error(`Session identity mismatch for "${name}"; inspect the current ID before acting.`);
    }
    return { info, session };
  }

  listInfo(includeCompleted = false): SessionInfo[] {
    this.pruneRetained();
    const active = this.list().map(session => session.toInfo());
    const pending = [...this.pending.values()].filter(info => !this.sessions.has(info.name) && !this.retained.has(info.name));
    const completed = includeCompleted ? [...this.retained.values()].map(job => job.session?.toInfo() ?? job.info) : [];
    return [...active, ...pending, ...completed];
  }

  async close(name: string, expectedId?: string): Promise<CloseOutcome> {
    const job = this.getJob(name, expectedId);
    if (!job) throw new Error(`Session "${name}" not found on ${this.deps.profile().name}`);
    if (job.info.status === 'starting') throw new Error(`Session "${name}" is still starting; inspect its ID and do not repeat the command.`);
    const session = this.sessions.get(name);
    if (!session) {
      // This acknowledges a receipt, not an assertion that a remote process
      // stopped. Unknown jobs must be reconciled by the operator before reuse.
      if (job.info.jobState === 'unknown' && expectedId === undefined) {
        throw new Error('Job outcome unknown. Reconcile the remote process, then acknowledge the exact sessionId to release its name.');
      }
      this.retained.get(name)!.released = true;
      return 'acknowledged';
    }
    try {
      const outcome = await session.close();
      if (session instanceof BackgroundSession) {
        this.retain(session, outcome === 'closed' && session.toInfo().jobState !== 'unknown');
      }
      return outcome;
    } finally {
      // Guarded and in a `finally`, both because closing now awaits a kill ladder rather
      // than returning on the next microtask. Unguarded, a reaper closing this session
      // while the caller re-opened the same name would evict the *new* session — the
      // hazard `register` already documents. Without the `finally`, a rejection left the
      // entry behind forever, holding a `sessionMaxPerConnection` slot and blocking the
      // name.
      if (this.sessions.get(name) === session) this.sessions.delete(name);
    }
  }

  async closeAll(): Promise<void> {
    this.generation++;
    // Concurrently. The ladders are independent timers on independent channels, and
    // sequentially this was measured at 10.0s for five commands that ignore INT and TERM —
    // past Docker's 10s default stop grace, so the container was SIGKILLed mid-teardown and
    // the later sessions got no escalation at all. Before the ladder was awaited each
    // session at least received its INT immediately, so serialising made the tail worse
    // than the bug it fixed.
    await Promise.all([...this.sessions.keys()].map((name) => this.close(name).catch(() => {})));
  }

  /**
   * Close every expired session, awaiting the escalation.
   *
   * Awaited, and async for that reason. Fire-and-forget left exactly one hole in the
   * guarantee `waitForChannelClose` exists for: `close()` dispatched INT and returned, the
   * entry was deleted so `sessionCount` hit zero in the same tick, and the reaper's very
   * next call — `reapIdleConnections`, which gates on `sessionCount` — closed the
   * connection and ended the client microseconds later. TERM and KILL were then discarded,
   * so a background command that ignores INT survived its own reaping.
   */
  async reapExpired(): Promise<void> {
    this.pruneRetained();
    const expired = [...this.sessions.entries()].filter(([, s]) => s.isExpired());
    await Promise.all(expired.map(([name]) => this.close(name).catch(() => {})));
  }

  markAllDisconnected(): void {
    for (const session of this.sessions.values()) {
      session.markDisconnected();
    }
  }
}

/**
 * A per-call idle timeout, held to what the operator allows.
 *
 * The idle timeout is the operator's control and `ttlMs` comes from the agent, whose
 * arguments this server treats as possibly attacker-influenced — the same reason the
 * agent can narrow `readOnly`, approval or quota and never widen them. So a call may
 * shorten the timeout freely and lengthen it only up to a ceiling the operator already
 * set: a background session's absolute cap, or the profile's own idle timeout where
 * there is no cap — always for an interactive session, and for a background one whose
 * cap the operator turned off. Turning the cap off does not turn the idle timeout off,
 * and a huge `ttlMs` against "no cap" would have done exactly that. Only when the
 * ceiling it lands on is itself 0 has the operator said "no limit". "No idle limit"
 * (`0`) is never the agent's to ask for, because an interactive session with it would
 * never be reaped at all.
 *
 * Refused rather than clamped, so the caller learns what it can have.
 */
export function boundedTtl(requested: number, type: SessionOpts['type'], profile: Profile): number {
  if (!Number.isInteger(requested) || requested <= 0) {
    throw new Error(
      `ttlMs must be a positive number of milliseconds; "no idle limit" (0) can only be set in the profile.`,
    );
  }
  const [ceiling, what] = type === 'background' && profile.sessionBackgroundMaxMs > 0
    ? [profile.sessionBackgroundMaxMs, 'the absolute cap for a background session (sessionBackgroundMaxMs)']
    : [profile.sessionIdleTimeoutMs, type === 'background'
      ? 'the profile idle timeout (sessionIdleTimeoutMs), since sessionBackgroundMaxMs is 0'
      : 'the profile idle timeout (sessionIdleTimeoutMs), since an interactive session has no absolute cap'];
  if (ceiling > 0 && requested > ceiling) {
    throw new Error(`ttlMs ${requested} exceeds ${ceiling}, ${what} on ${profile.name}.`);
  }
  return requested;
}
