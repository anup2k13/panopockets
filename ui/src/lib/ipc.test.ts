import { describe, expect, it, vi } from 'vitest';
import {
  assertSafeRequestUrl,
  createDaemonClient,
  parseSSEFrame,
} from './ipc';

describe('Authenticated IPC & fetch-SSE client', () => {
  it('blocks bearer tokens and secrets from query strings', () => {
    expect(() =>
      assertSafeRequestUrl('http://127.0.0.1:8787/api/events?token=secret123'),
    ).toThrow(/forbidden query param/);
    expect(() =>
      assertSafeRequestUrl('http://127.0.0.1:8787/api/events?access_token=abc'),
    ).toThrow(/forbidden query param/);
    expect(() =>
      assertSafeRequestUrl('http://127.0.0.1:8787/api/v1/events/stream?ipc_token=abc'),
    ).toThrow(/forbidden query param/);
    expect(() =>
      assertSafeRequestUrl('http://127.0.0.1:8787/api/v1/events/stream?api_key=abc'),
    ).toThrow(/forbidden query param/);
    expect(() =>
      assertSafeRequestUrl('javascript:alert(1)'),
    ).toThrow(/unsupported protocol/);

    expect(assertSafeRequestUrl('http://127.0.0.1:8787/api/events')).toBe(
      'http://127.0.0.1:8787/api/events',
    );
  });

  it('sends Authorization: Bearer header over fetch and parses SSE frames while dropping stale generations', async () => {
    const received: unknown[] = [];
    const encoder = new TextEncoder();

    const sseBody = [
      'id: evt-1\nevent: freshness.updated\ndata: {"session_generation":1,"data":{"health":"stale"}}\n\n',
      'id: evt-2\nevent: freshness.updated\ndata: {"session_generation":2,"data":{"health":"fresh"}}\n\n',
    ].join('');

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      expect(url).not.toContain('token=');
      const headers = new Headers(init?.headers);
      expect(headers.get('Authorization')).toBe('Bearer test-ipc-token-xyz');
      expect(headers.get('Accept')).toBe('text/event-stream');

      return new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(encoder.encode(sseBody));
            controller.close();
          },
        }),
        { status: 200, headers: { 'Content-Type': 'text/event-stream' } },
      );
    });

    const client = createDaemonClient({
      baseUrl: 'http://127.0.0.1:8787/api/v1',
      getToken: () => 'test-ipc-token-xyz',
      fetchImpl: fetchMock as typeof fetch,
    });

    const sub = client.subscribeEvents({
      getCurrentGeneration: () => 2,
      onEvent: (ev) => received.push(ev),
    });

    await new Promise((r) => setTimeout(r, 30));
    sub.close();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(received).toHaveLength(1);
    expect(received[0]).toEqual({
      id: 'evt-2',
      type: 'freshness.updated',
      sessionGeneration: 2,
      data: { health: 'fresh' },
    });
  });

  it('parses SSE frames cleanly and ignores comments/malformed payloads', () => {
    expect(parseSSEFrame(': keepalive', 'e0')).toBeNull();
    expect(parseSSEFrame('data: {bad json', 'e0')).toBeNull();
    expect(
      parseSSEFrame('id: 42\nevent: alert.created\ndata: {"alertId":"a1"}', '0'),
    ).toEqual({
      id: '42',
      type: 'alert.created',
      sessionGeneration: 0,
      data: { alertId: 'a1' },
    });
  });

  it('sends canonical Phase 6 daemon wire payloads (persona_hint, csprng_nonce, approved) and unwraps { attachment }', async () => {
    const calls: Array<{ url: string; method: string; body: unknown }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body =
        typeof init?.body === 'string'
          ? JSON.parse(init.body)
          : init?.body instanceof FormData
            ? { thread_id: init.body.get('thread_id'), hasFile: init.body.has('file') }
            : null;
      calls.push({ url, method, body });

      if (url.endsWith('/attachments')) {
        return new Response(
          JSON.stringify({
            attachment: {
              attachment_id: 'att-99',
              name: 'brief.txt',
              size_bytes: 12,
              mime_type: 'text/plain',
              sha256: 'a'.repeat(64),
              source: 'LOCAL_FILE',
              trusted: false,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ ok: true, status: 'approved' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const client = createDaemonClient({
      baseUrl: 'http://127.0.0.1:8787/api/v1',
      getToken: () => 'tok-123',
      fetchImpl: fetchMock as typeof fetch,
    });

    await client.signIn('alex.rivera');
    await client.signIn();
    await client.submitActionDecision({
      intentId: 'int-1',
      nonce: 'n'.repeat(32),
      paramsSha256: 'a'.repeat(64),
      decision: 'approve',
    });
    await client.submitEscalationConsent({
      envelopeId: 'env-1',
      nonce: 'm'.repeat(32),
      payloadSha256: 'b'.repeat(64),
      decision: 'reject',
    });
    const att = await client.uploadAttachment(
      'thr-1',
      new File(['hello world!'], 'brief.txt', { type: 'text/plain' }),
    );

    expect(calls[0]).toEqual({
      url: 'http://127.0.0.1:8787/api/v1/auth/login',
      method: 'POST',
      body: { persona_hint: 'alex.rivera' },
    });
    expect(calls[1]?.body).toEqual({});
    expect(calls[2]).toEqual({
      url: 'http://127.0.0.1:8787/api/v1/actions/int-1/decide',
      method: 'POST',
      body: { csprng_nonce: 'n'.repeat(32), params_sha256: 'a'.repeat(64), approved: true },
    });
    expect(calls[3]).toEqual({
      url: 'http://127.0.0.1:8787/api/v1/escalations/env-1/decide',
      method: 'POST',
      body: { csprng_nonce: 'm'.repeat(32), payload_sha256: 'b'.repeat(64), approved: false },
    });
    expect(att).toEqual({
      attachmentId: 'att-99',
      name: 'brief.txt',
      sizeBytes: 12,
      mimeType: 'text/plain',
      sha256: 'a'.repeat(64),
      source: 'LOCAL_FILE',
      trusted: false,
    });
  });
});
