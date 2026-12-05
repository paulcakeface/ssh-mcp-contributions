import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/client';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { spawn, type ChildProcess } from 'child_process';
import { mkdtemp, writeFile, chmod, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { request } from 'http';
import { SERVER_ENTRY, e2eAvailable } from './harness.js';
import { PORTS } from '../integration/fixtures.js';
import { SSH_HOST } from '../integration/helpers.js';

// The HTTP transport served exactly one MCP session and stayed dead after that
// client left. This exercises the multi-session behaviour against the real
// server with real clients, which is the only way that failure is visible.
const PORT = 18422;
const BEARER = 'e2e-bearer-token';

let child: ChildProcess;
let dir: string;
const available = await e2eAvailable();

function httpGet(path: string, headers: Record<string, string> = {}): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = request(
      { hostname: '127.0.0.1', port: PORT, path, method: 'GET', headers, agent: false },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data }));
      },
    );
    req.on('error', reject);
    req.end();
  });
}

function httpPost(path: string, body: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        hostname: '127.0.0.1', port: PORT, path, method: 'POST', agent: false,
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'content-length': Buffer.byteLength(body),
          ...headers,
        },
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data }));
      },
    );
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function connectTransportClient(): Promise<{ client: Client; transport: StreamableHTTPClientTransport }> {
  const client = new Client({ name: 'e2e-http', version: '0.0.0' }, { capabilities: {} });
  const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${PORT}/`), {
    requestInit: { headers: { authorization: `Bearer ${BEARER}` } },
  });
  await client.connect(transport);
  return { client, transport };
}

async function connectClient(): Promise<Client> {
  return (await connectTransportClient()).client;
}

beforeAll(async () => {
  if (!available) return;
  dir = await mkdtemp(join(tmpdir(), 'ssh-mcp-e2e-http-'));
  await chmod(dir, 0o700);
  const configPath = join(dir, 'config.toml');
  await writeFile(configPath, `[defaults]
defaultProfile = "admin"

[[profiles]]
name = "admin"
host = "${SSH_HOST}"
port = ${PORTS.admin}
user = "admin"
auth = "password"
role = "admin"
group = "dev"
`, 'utf8');
  await chmod(configPath, 0o600);
  await startHttpServer();
}, 30000);

async function startHttpServer(): Promise<void> {
  const { SSH_MCP_DISABLE_MAIN: _omit, ...env } = process.env;
  child = spawn('node', [
    SERVER_ENTRY, `--config=${join(dir, 'config.toml')}`, '--insecureHostKey',
    '--transport=http', `--httpPort=${PORT}`, `--bearerToken=${BEARER}`,
  ], { env: { ...env, XDG_DATA_HOME: join(dir, 'data'), SSH_MCP_ADMIN_PASSWORD: 'secret' } as Record<string, string>, stdio: 'pipe' });

  // Wait for the listener rather than sleeping a fixed amount.
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('HTTP server did not start')), 15000);
    child.stderr?.on('data', (d) => {
      if (d.toString().includes('listening on')) { clearTimeout(timer); resolve(); }
    });
    child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`server exited: ${code}`)); });
  });
}

async function stopHttpServer(): Promise<void> {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('HTTP fixture did not terminate within 8 seconds'));
    }, 8000);
    child.once('exit', () => { clearTimeout(timer); resolve(); });
    child.kill('SIGTERM');
  });
}

afterAll(async () => {
  try { await stopHttpServer(); } finally {
    if (dir) await rm(dir, { recursive: true, force: true });
  }
});

describe.skipIf(!available)('E2E — HTTP transport', () => {
  it('serves /health without a token but requires one elsewhere', async () => {
    const health = await httpGet('/health');
    expect(health.status).toBe(200);
    expect(JSON.parse(health.body).healthy).toBe(true);

    const unauthorised = await httpGet('/status');
    expect(unauthorised.status).toBe(401);

    const authorised = await httpGet('/status', { authorization: `Bearer ${BEARER}` });
    expect(authorised.status).toBe(200);
  });

  // A page the user visits can make their browser POST to a localhost server;
  // the bearer token does not help if the browser is tricked into attaching it.
  // Validating the Host header is what stops it (GHSA-w48q-cv73-mx4w).
  it('rejects a request whose Host header is not an allowed host', async () => {
    const init = JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'c', version: '1' } },
    });

    const attacker = await httpPost('/', init, {
      host: 'evil.example.com',
      authorization: `Bearer ${BEARER}`,
    });
    expect(attacker.status).toBeGreaterThanOrEqual(400);

    // The same request with a legitimate Host is accepted.
    const legitimate = await httpPost('/', init, {
      host: `127.0.0.1:${PORT}`,
      authorization: `Bearer ${BEARER}`,
    });
    expect(legitimate.status).toBe(200);
  });

  // Regression: one shared transport meant the SDK rejected the second client
  // with "Server already initialized", and closing the first left the endpoint
  // permanently unusable.
  it('serves two concurrent clients and survives one leaving', async () => {
    const first = await connectClient();
    const second = await connectClient();

    expect((await first.listTools()).tools.length).toBe(16);
    expect((await second.listTools()).tools.length).toBe(16);

    // First client goes away; the endpoint must stay usable.
    await first.close();

    const third = await connectClient();
    const res = await third.callTool({ name: 'read-command', arguments: { command: 'whoami' } }) as any;
    expect(res.isError).toBeFalsy();
    expect((res.content ?? []).map((c: any) => c.text).join('')).toContain('admin');

    await second.close();
    await third.close();
  }, 40000);

  it('settles after repeated concurrent exec and SFTP calls across independent MCP transports', async () => {
    const auth = { authorization: `Bearer ${BEARER}` };
    const readStats = async () => {
      const response = await httpGet('/status', auth);
      expect(response.status).toBe(200);
      return JSON.parse(response.body).mcpSessions;
    };
    const baseline = await readStats();
    const text = (result: any) => (result.content ?? []).map((part: any) => part.text ?? '').join('\n');

    for (let round = 0; round < 4; round++) {
      const clients = await Promise.allSettled(Array.from({ length: 6 }, async () => {
        const { client, transport } = await connectTransportClient();
        try {
          const command = await client.callTool({ name: 'read-command', arguments: { command: 'cat /etc/hostname' } });
          expect(command.isError, text(command)).toBeFalsy();
          const file = await client.callTool({ name: 'sftp-download', arguments: { remotePath: '/etc/hostname' } });
          expect(file.isError, text(file)).toBeFalsy();
          expect(text(file).trim()).toContain(text(command).trim());
          const listing = await client.callTool({ name: 'sftp-list', arguments: { remotePath: '/tmp', maxEntries: 5 } });
          expect(listing.isError, text(listing)).toBeFalsy();
        } finally {
          try { await transport.terminateSession(); } finally { await client.close(); }
        }
      }));
      const errors = clients.filter(x => x.status === 'rejected');
      expect(errors, `mixed-operation failures in round ${round}`).toEqual([]);
      await expect.poll(async () => {
        const stats = await readStats();
        return {
          settled: stats.total <= baseline.total,
          pending: stats.pending,
          requests: stats.finiteInFlightRequests,
        };
      }, { timeout: 5000, interval: 100 }).toEqual({ settled: true, pending: 0, requests: 0 });
    }

    const last = await connectTransportClient();
    try {
      const result = await last.client.callTool({ name: 'read-command', arguments: { command: 'whoami' } });
      expect(result.isError, text(result)).toBeFalsy();
      expect(text(result)).toContain('admin');
    } finally {
      try { await last.transport.terminateSession(); } finally { await last.client.close(); }
    }
  }, 90000);

  // Remote SSH jobs belong to the process-wide registry, not to the MCP
  // transport session. Chat clients can initialize a fresh transport per call.
  it('retains a named background SSH session after the creating MCP session is deleted', async () => {
    const name = 'native-http-reconnect';
    const first = await connectTransportClient();
    let second: Awaited<ReturnType<typeof connectTransportClient>> | undefined;
    const textOf = (result: any) => (result.content ?? []).map((part: any) => part.text ?? '').join('\n');
    try {
      const expected = await first.client.callTool({
        name: 'read-command', arguments: { command: 'cat /etc/hostname' },
      });
      expect(expected.isError).toBeFalsy();
      const hostname = textOf(expected).trim();
      expect(hostname.length).toBeGreaterThan(0);

      const opened = await first.client.callTool({
        name: 'open-session',
        arguments: { name, type: 'background', command: 'timeout 30 tail -f /etc/hostname', ttlMs: 45000 },
      });
      expect(opened.isError, textOf(opened)).toBeFalsy();
      expect(textOf(opened)).toContain('opened');
      const before = await first.client.callTool({ name: 'list-sessions', arguments: {} });
      expect(textOf(before)).toContain(name);

      const firstId = first.transport.sessionId;
      expect(firstId).toBeTruthy();
      await first.transport.terminateSession();
      await first.client.close();

      second = await connectTransportClient();
      expect(second.transport.sessionId).toBeTruthy();
      expect(second.transport.sessionId).not.toBe(firstId);
      const after = await second.client.callTool({ name: 'list-sessions', arguments: {} });
      expect(textOf(after)).toContain(name);
      await expect.poll(async () => {
        const result = await second!.client.callTool({
          name: 'read-session-output', arguments: { name, lines: 10 },
        });
        expect(result.isError).toBeFalsy();
        return textOf(result);
      }, { timeout: 5000, interval: 100 }).toContain(hostname);

      const closed = await second.client.callTool({ name: 'close-session', arguments: { name } });
      expect(closed.isError, textOf(closed)).toBeFalsy();
      expect(textOf(closed)).toBe(`Session "${name}" closed.`);
      const remaining = await second.client.callTool({ name: 'list-sessions', arguments: {} });
      expect(textOf(remaining)).not.toContain(name);
    } finally {
      // The remote command also has its own finite timeout if a client vanishes.
      if (second) {
        await second.client.callTool({ name: 'close-session', arguments: { name } }).catch(() => {});
        await second.client.close();
      }
      await first.client.close().catch(() => {});
    }
  }, 40000);


  it('continues a frozen background output page after MCP transport deletion', async () => {
    const name = 'native-http-output-pages';
    const first = await connectTransportClient();
    let second: Awaited<ReturnType<typeof connectTransportClient>> | undefined;
    const body = (r: any) => (r.content ?? []).map((p: any) => p.text ?? '').join('\n');
    try {
      const opened = await first.client.callTool({
        name: 'open-session', arguments: { name, type: 'background', command: "printf 'abcdefghijk\\n'; sleep 15", ttlMs: 30000 },
      });
      expect(opened.isError, body(opened)).toBeFalsy();
      let page: any;
      await expect.poll(async () => {
        const res = await first.client.callTool({
          name: 'read-session-output', arguments: { name, pageSize: 4 },
        });
        expect(res.isError, body(res)).toBeFalsy();
        page = JSON.parse(body(res));
        return page.output;
      }, { timeout: 5000, interval: 100 }).toBe('abcd');
      const firstPage = page;
      await first.transport.terminateSession();
      await first.client.close();
      second = await connectTransportClient();
      const pieces = [firstPage.output];
      for (let i = 0; page.nextCursor && i < 5; i++) {
        const res = await second.client.callTool({
          name: 'read-session-output', arguments: { name, cursor: page.nextCursor, pageSize: 4 },
        });
        expect(res.isError, body(res)).toBeFalsy();
        page = JSON.parse(body(res));
        expect(page.snapshotId).toBe(firstPage.snapshotId);
        pieces.push(page.output);
      }
      expect(page.nextCursor).toBeNull();
      expect(pieces.join('')).toBe('abcdefghijk');
    } finally {
      if (second) {
        await second.client.callTool({ name: 'close-session', arguments: { name } }).catch(() => {});
        await second.client.close();
      } else {
        await first.client.callTool({ name: 'close-session', arguments: { name } }).catch(() => {});
      }
      await first.client.close().catch(() => {});
    }
  }, 40000);

  it('recovers a completed background job and exit status after MCP reconnect', async () => {
    const name = 'native-http-job-receipt';
    const first = await connectTransportClient();
    let second: Awaited<ReturnType<typeof connectTransportClient>> | undefined;
    const body = (r: any) => (r.content ?? []).map((p: any) => p.text ?? '').join('\n');
    try {
      const opened = await first.client.callTool({
        name: 'open-session',
        arguments: { name, type: 'background', command: "printf 'finished\\n'; exit 7", ttlMs: 30000 },
      });
      expect(opened.isError, body(opened)).toBeFalsy();
      const sessionId = /id=([a-f0-9-]+)/.exec(body(opened))?.[1];
      expect(sessionId).toBeTruthy();
      await first.transport.terminateSession();
      await first.client.close();
      second = await connectTransportClient();
      await expect.poll(async () => {
        const r = await second!.client.callTool({
          name: 'list-sessions', arguments: { includeCompleted: true },
        });
        expect(r.isError, body(r)).toBeFalsy();
        return body(r);
      }, { timeout: 5000, interval: 100 }).toMatch(/native-http-job-receipt.*jobState=failed exitCode=7/);
      const read = await second.client.callTool({
        name: 'read-session-output', arguments: { name, sessionId, pageSize: 100 },
      });
      expect(read.isError, body(read)).toBeFalsy();
      expect(JSON.parse(body(read))).toMatchObject({ sessionId, output: 'finished', jobState: 'failed', exitCode: 7 });
      const duplicate = await second.client.callTool({
        name: 'open-session', arguments: { name, type: 'background', command: 'echo duplicate' },
      });
      expect(duplicate.isError).toBeTruthy();
      expect(body(duplicate)).toContain('already exists');
      const ack = await second.client.callTool({
        name: 'close-session', arguments: { name, sessionId },
      });
      expect(ack.isError, body(ack)).toBeFalsy();
      expect(body(ack)).toContain('receipt acknowledged');
    } finally {
      if (second) await second.client.close();
      await first.client.close().catch(() => {});
    }
  }, 40000);

  it('recovers after a server process restart without inventing a lost job receipt', async () => {
    const name = 'native-http-process-restart';
    const first = await connectTransportClient();
    const body = (r: any) => (r.content ?? []).map((p: any) => p.text ?? '').join('\n');
    let id: string | undefined;
    try {
      const opened = await first.client.callTool({
        name: 'open-session', arguments: { name, type: 'background', command: "printf 'before-restart\\n'; exit 7", ttlMs: 30000 },
      });
      expect(opened.isError, body(opened)).toBeFalsy();
      id = /id=([a-f0-9-]+)/.exec(body(opened))?.[1];
      expect(id).toBeTruthy();
      await expect.poll(async () => {
        const r = await first.client.callTool({ name: 'list-sessions', arguments: { includeCompleted: true } });
        return body(r);
      }, { timeout: 5000, interval: 100 }).toMatch(/native-http-process-restart.*jobState=failed exitCode=7/);
      await first.transport.terminateSession();
    } finally { await first.client.close(); }

    const previousPid = child.pid;
    await stopHttpServer();
    expect(child.exitCode).toBe(0);
    await startHttpServer();
    expect(child.pid).not.toBe(previousPid);
    const second = await connectTransportClient();
    try {
      const lost = await second.client.callTool({
        name: 'read-session-output', arguments: { name, sessionId: id, pageSize: 100 },
      });
      expect(body(lost)).toContain('absence does not prove the command never started');
      const listed = await second.client.callTool({ name: 'list-sessions', arguments: { includeCompleted: true } });
      expect(body(listed)).not.toContain(name);
      const fresh = await second.client.callTool({ name: 'read-command', arguments: { command: 'whoami' } });
      expect(fresh.isError, body(fresh)).toBeFalsy();
      expect(body(fresh)).toContain('admin');
    } finally {
      try { await second.transport.terminateSession(); } finally { await second.client.close(); }
    }
  }, 40000);

});
