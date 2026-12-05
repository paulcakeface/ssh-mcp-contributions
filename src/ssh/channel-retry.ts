/**
 * Retry opening an SSH channel a couple of times before giving up.
 *
 * Not every server allocates a channel reliably on the first ask. Dropbear in
 * particular fails intermittently right after a previous channel was released —
 * reproduced with raw ssh2, no code of ours involved:
 *
 *   cycle #1: ok
 *   cycle #2: FAIL - Unable to request a pseudo-terminal
 *   cycle #3: ok
 *
 * The same happens for the SFTP subsystem. Without a retry, opening a session
 * or transferring a file is a coin flip on a whole class of hosts (embedded
 * targets, routers, minimal images) — and the failure surfaces to the user as a
 * flat "failed to open interactive session".
 *
 * Retrying a proven channel refusal is safe. An exec request whose acknowledgement
 * is lost is different: the remote command may already have run. Exec callers must
 * use the conservative predicate below. The budget is
 * deliberately small, so a genuinely broken host still fails fast rather than
 * stalling behind retries.
 */
export interface RetryOptions {
  attempts?: number;
  delayMs?: number;
  shouldRetry?: (error: unknown) => boolean;
}

export async function openWithRetry<T>(
  open: () => Promise<T>,
  { attempts = 3, delayMs = 150, shouldRetry = () => true }: RetryOptions = {},
): Promise<T> {
  let lastError: unknown;

  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await open();
    } catch (err) {
      lastError = err;
      if (!shouldRetry(err)) throw err;
      if (attempt < attempts) {
        await new Promise((resolve) => setTimeout(resolve, delayMs * attempt));
      }
    }
  }

  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

/** Distinguish proven pre-dispatch failures from an uncertain remote outcome. */
export class ExecDispatchError extends Error {
  constructor(message: string, readonly outcomeUnknown: boolean) {
    super(message);
    this.name = 'ExecDispatchError';
  }
}

export function execMayRetry(error: unknown): boolean {
  return error instanceof ExecDispatchError && !error.outcomeUnknown;
}

/** ssh2 reports a protocol channel-open rejection with a numeric reason.
 * Its generic "Unable to exec" can also come from a lost channel/reply, so
 * do not treat that or arbitrary transport errors as proof of non-execution.
 */
export function execCallbackError(error: Error): ExecDispatchError {
  const reason = (error as Error & { reason?: unknown }).reason;
  const refused = typeof reason === 'number' &&
    error.message.startsWith('(SSH) Channel open failure:');
  return new ExecDispatchError(error.message + (refused ? '' : '; remote outcome unknown, do not automatically retry'), !refused);
}
