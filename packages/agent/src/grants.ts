import {
  AittpsError,
  parseGrantRequestState,
  parseHostDocument,
  signIdentityRequest,
  verifyGrant,
  type GrantRequestInput,
  type GrantRequestState,
  type SigningKey,
} from '@aittpsprotocol/core';

export interface GrantRequesterOptions {
  /** The Agent URI. The agent document is served there. */
  id: string;
  /** The agent's own private key. */
  key: SigningKey;
  /** Replaceable for tests. Defaults to the platform `fetch`. */
  fetch?: (req: Request) => Promise<Response>;
  clock?: () => number;
  /** Replaceable for tests. Waits the given number of seconds. */
  sleep?: (seconds: number) => Promise<void>;
}

export interface GrantRequester {
  /**
   * Asks for a grant (aittps/1.1, section A1). This grants nothing. Pass `state.approve` to
   * whoever can decide; then call `check` or `wait`.
   */
  request(input: GrantRequestInput): Promise<GrantRequestState>;
  /** Asks the host where the request stands. An approved answer carries the grant. */
  check(state: Pick<GrantRequestState, 'id' | 'resource'>): Promise<GrantRequestState>;
  /** Polls, no faster than the host allows, until the request is decided or its time is up. */
  wait(state: GrantRequestState, opts?: { timeoutSeconds?: number }): Promise<GrantRequestState>;
}

/** The part of the agent SDK used before the agent holds a grant. */
export function createGrantRequester(opts: GrantRequesterOptions): GrantRequester {
  const send = opts.fetch ?? ((req: Request): Promise<Response> => fetch(req));
  const clock = opts.clock ?? ((): number => Math.floor(Date.now() / 1000));
  const sleep = opts.sleep ?? ((seconds: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, seconds * 1000)));

  const hostDocument = async (origin: string) => {
    const response = await send(new Request(origin + '/.well-known/aittps', { redirect: 'manual' }));
    if (response.status !== 200) throw new AittpsError('invalid_identity', 'Host document could not be fetched.');
    return parseHostDocument(await response.text(), origin);
  };

  async function call(origin: string, url: string, init: RequestInit): Promise<GrantRequestState> {
    const host = await hostDocument(origin);
    if (host.grant_requests === undefined) throw new AittpsError('invalid_request', 'This host does not take grant requests.');
    const target = url === '' ? host.grant_requests : `${host.grant_requests}/${url}`;
    const request = await signIdentityRequest(new Request(target, init), { agent: opts.id, key: opts.key, now: clock() });
    const response = await send(request);
    const text = await response.text();
    if (!response.ok) {
      let code = 'invalid_request';
      let message = 'The host refused the grant request.';
      try {
        const error = JSON.parse(text) as { error?: string; message?: string };
        if (typeof error.error === 'string') code = error.error;
        if (typeof error.message === 'string') message = error.message;
      } catch {
        // Keep the defaults.
      }
      throw new AittpsError(code as AittpsError['code'], message);
    }
    const state = parseGrantRequestState(text, origin);
    if (state.grant !== undefined) {
      // Do not take the host's word for it: the grant must be signed by the host, for this agent.
      await verifyGrant(state.grant, host.keys, { now: clock(), trustedIssuers: [origin], agent: opts.id });
    }
    return state;
  }

  const check: GrantRequester['check'] = (state) => call(new URL(state.resource).origin, encodeURIComponent(state.id), { method: 'GET' });

  return {
    request: (input) =>
      call(new URL(input.resource).origin, '', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
    check,
    async wait(state, waitOpts = {}) {
      const deadline = clock() + (waitOpts.timeoutSeconds ?? 600);
      let current = state;
      while (current.status === 'pending' && clock() < deadline) {
        await sleep(Math.max(1, current.interval));
        current = await check(current);
      }
      return current;
    },
  };
}
