import { z } from 'zod';
import { sanitizeSessionName } from '../guard/sanitizer.js';
import { SessionOutputPager } from './session-output.js';
import { BackgroundSession, type CloseOutcome } from '../ssh/session.js';
import { COULD_NOT_SIGNAL } from '../ssh/channel-signal.js';
import { TOOL_DESCRIPTIONS as D } from './descriptions.js';
import { syntheticSuccess, textResult } from './results.js';
import type { ToolDeps, Pipeline } from './pipeline.js';
import { RELEASE, sessionKind, sessionReleaseCommand } from '../audit/session-release.js';

/** Background snapshots belong to the SSH session, not one MCP transport.
 * Weak keys release snapshots when the owning SSH session is discarded. */
const outputPager = new SessionOutputPager();

/** Connection and session discovery/lifecycle tools. */

/** What to append to the caller's confirmation for each outcome. */
const CLOSE_NOTES: Record<CloseOutcome, string> = {
  closed: '',
  acknowledged: '',
  unsignalled: COULD_NOT_SIGNAL,
  'stop-unconfirmed':
    ' The command was signalled but the channel had not closed in time, so it may still be running on the host.',
};

export function registerSessionTools(
  { server, registry }: ToolDeps,
  pipeline: Pipeline,
) {
  const { runAudited, resolveConn, auditResult, auditFailure, makeCtx, defaultProfileName } = pipeline;

  // ─── list-connections ──────────────────────────────────────────────────
  server.registerTool(
    'list-connections',
    { description: D["list-connections"], inputSchema: {}, annotations: { readOnlyHint: true } },
    async () => {
      // The one tool that reads only `listAllProfiles()` and so never touches
      // `getProfile`. Without this it answered an unconfigured server with a
      // zero-length success — on the tool whose own description sends an agent here
      // first ("discover available hosts before running commands"), and on the one
      // channel where the startup stderr warning is not visible. The agent saw "no
      // hosts" rather than "not configured". Refusing here is what makes the claim in
      // the README, the changeset and the startup warning true of every tool.
      registry.assertConfigured();
      const connections = registry.listConnections();
      const profiles = registry.listAllProfiles();
      const lines = profiles.map((p) => {
        const conn = connections.find((c) => c.profile === p.name);
        const status = conn?.status || 'disconnected';
        const sessions = conn?.sessionCount || 0;
        return `${p.name}: ${p.user}@${p.host}:${p.port} [${status}] sessions=${sessions} role=${p.role}`;
      });
      return textResult(lines.join('\n'));
    },
  );

  // ─── list-sessions ─────────────────────────────────────────────────────
  server.registerTool(
    'list-sessions',
    {
      description: D["list-sessions"],
      inputSchema: {
        profile: z.string().optional().describe('Profile name (uses default if omitted)'),
        includeCompleted: z.boolean().default(false).describe('Include bounded retained background job receipts'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ profile, includeCompleted }) => {
      const infos = registry.get(profile)?.listSessionInfo(includeCompleted) ?? [];
      if (infos.length === 0) return textResult(includeCompleted ? 'No active or retained sessions.' : 'No active sessions.');
      const sessions = infos.map(info => [info.name, '[' + info.type + ']', 'status=' + info.status,
        'idle=' + Math.round((Date.now() - info.lastActivity.getTime()) / 1000) + 's',
        'id=' + info.id, ...(info.jobState ? ['jobState=' + info.jobState, 'exitCode=' + (info.exitCode ?? 'unknown')] : []),
        ...(info.signal ? ['signal=' + info.signal] : []),
        ...(info.stopOutcome ? ['stopOutcome=' + info.stopOutcome] : [])].join(' '));
      return textResult(sessions.join('\n'));
    },
  );

  // ─── open-session ──────────────────────────────────────────────────────
  server.registerTool(
    'open-session',
    {
      description: D["open-session"],
      inputSchema: {
        name: z.string().describe('Session name (alphanumeric, dash, underscore, max 64 chars)'),
        type: z.enum(['interactive', 'background']).default('interactive').describe('Session type'),
        command: z.string().optional().describe('Command for background sessions'),
        ttlMs: z.number().int().positive().optional().describe(
          'Idle timeout for THIS session in ms (the profile default applies when omitted). May shorten the '
          + 'profile timeout; may lengthen it only up to sessionBackgroundMaxMs for a background session, '
          + 'or not at all for an interactive one',
        ),
        profile: z.string().optional().describe('Profile name (uses default if omitted)'),
      },
    },
    async ({ name, type, command, ttlMs, profile }, ctx) => {
      const cleanName = sanitizeSessionName(name);
      const isBackground = type === 'background' && Boolean(command);

      // A background session runs a caller-supplied command, so that command is
      // what policy must evaluate. An interactive session runs no command yet,
      // but opening a stateful shell is still a lifecycle event worth auditing
      // — that branch used to produce no record at all.
      return runAudited(
        isBackground ? command! : `session:open ${type} ${cleanName}`,
        {
          toolName: 'open-session',
          failureClass: isBackground ? 'destructive' : 'safe',
          profile,
          session: cleanName,
          extra: ctx,
          synthetic: !isBackground,
        },
        async (rt) => {
          const session = await rt.conn.openSession({
            name: cleanName,
            type,
            command: isBackground ? rt.command : command,
            // SessionManager.open already honoured opts.ttlMs; the tool was the only
            // layer not passing one. How far a call may move the operator's idle
            // timeout is decided there (boundedTtl), not here.
            ttlMs,
          });
          return {
            audited: syntheticSuccess(rt.profileName),
            output: textResult(`Session "${cleanName}" opened on ${rt.conn.profile.name} (${type}). id=${session.id}`),
          };
        },
      );
    },
  );

  // ─── close-session ─────────────────────────────────────────────────────
  server.registerTool(
    'close-session',
    {
      description: D["close-session"],
      inputSchema: {
        name: z.string().describe('Session name to close'),
        sessionId: z.string().max(64).optional().describe('Expected session ID; refuses a name reused by a different job'),
        profile: z.string().optional().describe('Profile name'),
      },
      annotations: { destructiveHint: true },
    },
    async ({ name, sessionId, profile }, ctx) => {
      const cleanName = sanitizeSessionName(name);
      // Both the profile name and the connection are resolved inside the try below. They
      // used to be resolved above it, so a refusal — an unconfigured server, an unknown
      // profile name — escaped before `auditFailure` could record that a release was
      // attempted. The placeholders are what the record is filed under if resolution is
      // itself what failed.
      let profileName = profile ?? '(default)';
      const toolCtx = makeCtx(ctx, profileName, cleanName);
      let command = sessionReleaseCommand('unknown', cleanName);
      const startedAt = Date.now();

      try {
        profileName = defaultProfileName(profile);
        toolCtx.profile = profileName;
        const conn = registry.get(profile) ?? await resolveConn(profile);
        const job = conn.getJob(cleanName, sessionId);
        const kind = job?.info.type ?? sessionKind(conn.getSession(cleanName));
        command = sessionReleaseCommand(kind, cleanName);
        const outcome = await conn.closeSession(cleanName, sessionId);
        await auditResult(toolCtx, profileName, command, RELEASE, {
          stdout: '',
          stderr: '',
          exitCode: outcome === 'closed' || outcome === 'acknowledged' ? 0 : 1,
          durationMs: Date.now() - startedAt,
          profile: profileName,
        });
        if (outcome === 'acknowledged') {
          return textResult('Retained job "' + cleanName + '" receipt acknowledged; no remote signal sent. Prior state: ' + (job?.info.jobState ?? 'unknown') + '.');
        }
        if (outcome === 'stop-unconfirmed' && kind === 'interactive') {
          return textResult('Session "' + cleanName + '" released locally; remote channel closure unconfirmed. The shell or its commands may still be running.');
        }
        const finalState = conn.getJob(cleanName)?.info.jobState;
        const note = outcome === 'closed' && finalState === 'unknown' ? ' Remote outcome unknown; inspect the job before retrying.' : '';
        return textResult('Session "' + cleanName + '" closed.' + CLOSE_NOTES[outcome] + note);
      } catch (err) {
        await auditFailure(toolCtx, profileName, { command }, 'safe', err);
        throw err;
      }
    },
  );

  // ─── read-session-output ───────────────────────────────────────────────
  server.registerTool(
    'read-session-output',
    {
      description: D["read-session-output"],
      inputSchema: {
        name: z.string().describe('Background session name'),
        sessionId: z.string().max(64).optional().describe('Expected session ID; refuses a name reused by a different job'),
        lines: z.number().int().min(1).max(10000).default(50).describe('Number of recent lines to read when not paging'),
        stream: z.enum(['stdout', 'stderr']).default('stdout').describe('Background output stream'),
        pageSize: z.number().int().min(2).max(8000).optional().describe('Start a frozen redacted output snapshot, or set the size of a continuation page (UTF-16 units)'),
        cursor: z.string().max(128).optional().describe('nextCursor from the previous page; omit to start a new snapshot'),
        profile: z.string().optional().describe('Profile name'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ name, sessionId, lines, stream, pageSize, cursor, profile }) => {
      const job = registry.get(profile)?.getJob(name, sessionId);
      if (!job || job.info.type !== 'background') {
        return textResult('Background session "' + name + '" not found; absence does not prove the command never started.');
      }
      const session = job.session;
      if (!session) return textResult(JSON.stringify(job.info));
      if (session instanceof BackgroundSession) {
        if (pageSize !== undefined || cursor !== undefined) return textResult(outputPager.page(session, stream, pageSize ?? 6000, cursor));
        const output = outputPager.recent(session, stream, lines);
        const info = session.toInfo();
        return textResult(info.jobState === 'running' ? output : output + '\n[job id=' + info.id + ' state=' + info.jobState + ' exitCode=' + (info.exitCode ?? 'unknown') + (info.signal ? ' signal=' + info.signal : '') + (info.stopOutcome ? ' stopOutcome=' + info.stopOutcome : '') + ']');
      }
      return textResult(`Session "${name}" is not a background session.`);
    },
  );
}
