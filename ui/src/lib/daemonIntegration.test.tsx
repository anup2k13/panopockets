import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { daemonSurfaces } from './daemonSurfaces';
import { createDaemonClient, parseSSEFrame } from './ipc';
import { validateSurfaceEnvelope } from '../a2ui/catalog';
import { WorkfrontSurfaceRenderer } from '../a2ui';
import { App } from '../App';
import { createSandboxProxy, type SandboxProxyRequest } from '../../sandboxProxy';
import type { DaemonSSEEvent } from './types';

const NOW = '2026-12-20T16:30:00Z';
const FUTURE = '2099-01-01T00:00:00Z';

function buildDaemonDashboardWire() {
  return {
    surfaceId: 'workfront-dashboard',
    sendDataModel: false,
    origin: 'daemon',
    components: [
      {
        component: 'WorkfrontSummaryBar',
        sendDataModel: false,
        props: {
          activeTasksCount: 5,
          overdueTasksCount: 2,
          atRiskOrTroubleProjectsCount: 1,
          pendingApprovalsCount: 1,
          plannedHoursTotal: 120.5,
          actualHoursTotal: 132.0,
          freshness: {
            lastVerifiedSyncAt: NOW,
            upstreamFreshness: 'Live (< 90s)',
            upstreamFreshnessAt: NOW,
            isStale: false,
          },
        },
      },
      {
        component: 'WorkfrontProjectCard',
        sendDataModel: false,
        props: {
          projectId: 'PRJ-003',
          referenceNumber: 'PRJ-003',
          name: 'Zero-Trust Endpoint Wave 2',
          portfolioName: 'Core Security',
          programName: null,
          ownerName: 'Alex Rivera',
          ownerInitials: 'AR',
          condition: { condition: 'in_trouble', colorToken: 'red', icon: 'alert-octagon', label: 'In Trouble' },
          status: { code: 'CUR', label: 'Current', equatesWith: 'CUR', colorToken: 'blue' },
          percentComplete: 48,
          plannedCompletionDate: '2026-12-22T00:00:00Z',
          projectedCompletionDate: '2026-12-30T00:00:00Z',
          varianceDays: 8,
          plannedHours: 80,
          actualHours: 96,
          workfrontUrl: 'https://workfront.acme-synth.example/project/PRJ-003/overview',
          freshness: { lastVerifiedSyncAt: NOW, upstreamFreshness: 'Live (< 90s)', isStale: false },
        },
      },
      {
        component: 'WorkfrontWorkList',
        sendDataModel: false,
        props: {
          title: 'My Work (Tasks & Issues)',
          entityKind: 'mixed',
          rows: [
            {
              id: 'TSK-001',
              entityType: 'task',
              referenceNumber: 'TSK-001',
              name: 'Deploy certificate profile',
              parentName: 'PRJ-003',
              condition: { condition: 'at_risk', colorToken: 'amber', icon: 'warning-triangle', label: 'At Risk' },
              status: { code: 'INP', label: 'In Progress', equatesWith: 'INP', colorToken: 'blue' },
              priority: 'High',
              dueDate: '2026-12-21T00:00:00Z',
              varianceDays: 3,
              assigneeName: 'Alex Rivera',
              percentComplete: 60,
              workfrontUrl: 'https://workfront.acme-synth.example/task/TSK-001',
            },
            {
              id: 'ISS-004',
              entityType: 'issue',
              referenceNumber: 'ISS-004',
              name: 'Proxy PAC bypass for loopback',
              parentName: 'PRJ-003',
              condition: { condition: 'in_trouble', colorToken: 'red', icon: 'alert-octagon', label: 'In Trouble' },
              status: { code: 'NEW', label: 'New', equatesWith: 'NEW', colorToken: 'amber' },
              priority: 'Urgent',
              dueDate: '2026-12-19T00:00:00Z',
              varianceDays: 5,
              assigneeName: 'Alex Rivera',
              percentComplete: 15,
              workfrontUrl: 'https://workfront.acme-synth.example/issue/ISS-004',
            },
          ],
          freshness: { lastVerifiedSyncAt: NOW, upstreamFreshness: 'Live (< 90s)', isStale: false },
        },
      },
      {
        component: 'WorkfrontTimeline',
        sendDataModel: false,
        props: {
          title: 'Planned vs. Projected Timeline',
          windowStart: '2026-12-01T00:00:00Z',
          windowEnd: '2027-01-10T00:00:00Z',
          todayIso: NOW,
          bars: [
            {
              id: 'PRJ-003',
              label: 'Zero-Trust Endpoint Wave 2',
              plannedStart: '2026-12-01T00:00:00Z',
              plannedEnd: '2026-12-22T00:00:00Z',
              projectedStart: '2026-12-01T00:00:00Z',
              projectedEnd: '2026-12-30T00:00:00Z',
              condition: { condition: 'in_trouble', colorToken: 'red', icon: 'alert-octagon', label: 'In Trouble' },
              percentComplete: 48,
              isOverdue: false,
            },
          ],
          freshness: { lastVerifiedSyncAt: NOW, upstreamFreshness: 'Live (< 90s)', isStale: false },
        },
      },
      {
        component: 'WorkfrontApprovalCard',
        sendDataModel: false,
        props: {
          approvalId: 'APV-001',
          targetObjectCode: 'TASK',
          targetId: 'TSK-001',
          targetName: 'Endpoint CA Sign-Off',
          approverRole: 'Security Lead',
          requesterName: 'Jordan Lee',
          decisionDeadline: '2026-12-23T00:00:00Z',
          isOverdue: false,
          status: { code: 'PND', label: 'Pending', equatesWith: 'PND', colorToken: 'amber' },
          summaryNote: 'Verify truststore validation tests.',
          summaryNoteUntrusted: true,
          workfrontUrl: 'https://workfront.acme-synth.example/approval/APV-001',
          readOnlyV1: true,
          freshness: { lastVerifiedSyncAt: NOW, upstreamFreshness: 'Live (< 90s)', isStale: false },
        },
      },
    ],
  };
}

function buildDaemonWorkIQWire() {
  return {
    surfaceId: 'workiq-tc-1',
    sendDataModel: false,
    origin: 'daemon',
    components: [
      {
        component: 'WorkIQContextCard',
        sendDataModel: false,
        props: {
          itemKind: 'email',
          title: 'Microsoft 365 Work IQ Context',
          excerpt: '[MSG-INJECT-999] Vendor reconciliation note (untrusted external input).',
          senderOrAuthor: 'vendor@external.example',
          timestampUtc: NOW,
          provenanceSource: 'M365_WORKIQ',
          trusted: false,
          sourceUrl: 'https://sharepoint.acme-synth.example/sites/ops/note',
        },
      },
    ],
  };
}

function buildDaemonEscalationConsentWire(blockedByDlp = false, envelopeId = blockedByDlp ? 'env-dlp-456' : 'env-123') {
  const previewJson = JSON.stringify({
    destination: 'Remote Main DeepAgent',
    goal_summary: 'Escalate PRJ-003 schedule risk to Main DeepAgent',
    sources: [
      {
        source: 'm365_workiq',
        resource_id: 'MSG-INJECT-999',
        label: 'Vendor reconciliation email excerpt',
        byte_count: 148,
        classification: blockedByDlp ? 'confidential' : 'internal',
        trusted: false,
      },
    ],
    redacted_excerpts: [{ source: 'm365_workiq', excerpt: 'Redacted excerpt' }],
  });
  return {
    surfaceId: `escalation-consent-${envelopeId}`,
    sendDataModel: false,
    origin: 'daemon',
    components: [
      {
        component: 'EscalationConsentCard',
        sendDataModel: false,
        authoredBy: 'daemon',
        props: {
          envelopeId,
          nonce: 'a'.repeat(64),
          destination: 'Remote Main DeepAgent',
          sources: [],
          byteCount: 412,
          maxBytes: 16384,
          payloadSha256: 'b'.repeat(64),
          redactionsApplied: 1,
          taintedTurn: true,
          blockedByDlp,
          redactedPreviewJson: previewJson,
          expiresAt: FUTURE,
        },
      },
    ],
  };
}

function buildDaemonActionApprovalWire() {
  return {
    surfaceId: 'action-hitl-int-77',
    sendDataModel: false,
    origin: 'daemon',
    components: [
      {
        component: 'ActionApprovalCard',
        sendDataModel: false,
        authoredBy: 'daemon',
        props: {
          intentId: 'int-77',
          nonce: 'c'.repeat(64),
          principalId: 'pp_alex_01',
          actionType: 'mock_approve_workfront_item',
          targetLabel: 'APV-001',
          targetRevision: 'rev-3',
          canonicalParams: { approval_id: 'APV-001', decision: 'approve' },
          paramsSha256: 'd'.repeat(64),
          expiresAt: FUTURE,
          isMockAction: true,
          taintTriggered: false,
        },
      },
    ],
  };
}

describe('Real daemon wire payload normalization & surface validation', () => {
  it('translates and validates mixed WorkfrontWorkList (task + issue), WorkIQ, Escalation, Action, Trace, and Diff daemon surfaces', () => {
    const traceWire = {
      surfaceId: 'trace-wire-1',
      sendDataModel: false,
      origin: 'daemon',
      components: [
        {
          component: 'DeepAgentTraceCard',
          sendDataModel: false,
          props: {
            runId: 'run-42',
            threadId: 'thr-remote-42',
            status: 'completed',
            lastEventId: 'run-42:5',
            steps: [
              { stepId: 'run-42:1', label: 'Evidence triage', state: 'done', timestampUtc: NOW },
            ],
            evidenceCitations: [
              { label: 'PRJ-003 Snapshot', url: 'https://workfront.acme-synth.example/project/PRJ-003' },
            ],
            reconnectAttempt: 1,
          },
        },
        {
          component: 'DatasetDiffCard',
          sendDataModel: false,
          props: {
            datasetId: 'workfront_tasks',
            freshness: { lastVerifiedSyncAt: NOW, upstreamFreshnessAt: NOW, isStale: false },
            changes: [
              {
                diffId: 'diff-1',
                changeType: 'UPDATED',
                entityType: 'task',
                entityId: 'TSK-001',
                summary: 'updated: status, condition',
                detectedAt: NOW,
                tier: 'RECONCILE',
              },
            ],
          },
        },
      ],
    };

    const envelopes = daemonSurfaces(
      [
        buildDaemonDashboardWire(),
        buildDaemonWorkIQWire(),
        buildDaemonEscalationConsentWire(false),
        buildDaemonEscalationConsentWire(true),
        buildDaemonActionApprovalWire(),
        traceWire,
      ],
      NOW,
    );
    expect(envelopes).toHaveLength(6);

    for (const env of envelopes) {
      const validation = validateSurfaceEnvelope(env, {
        allowedLinkOrigins: [
          'https://workfront.acme-synth.example',
          'https://sharepoint.acme-synth.example',
        ],
      });
      expect(validation.valid, `Surface ${env.surfaceId} failed: ${JSON.stringify(validation.errors)}`).toBe(true);
    }

    render(
      <>
        {envelopes.map((env) => (
          <WorkfrontSurfaceRenderer
            key={env.surfaceId}
            envelope={env}
            allowedLinkOrigins={[
              'https://workfront.acme-synth.example',
              'https://sharepoint.acme-synth.example',
            ]}
          />
        ))}
      </>,
    );

    expect(screen.queryByText(/Surface Blocked by Security Policy/i)).not.toBeInTheDocument();
    expect(screen.getByText('Deploy certificate profile')).toBeInTheDocument();
    expect(screen.getByText('Proxy PAC bypass for loopback')).toBeInTheDocument();
    const worklistTable = screen.getByRole('table');
    expect(within(worklistTable).getByText('task')).toBeInTheDocument();
    expect(within(worklistTable).getByText('issue')).toBeInTheDocument();
    expect(screen.getAllByText(/MSG-INJECT-999/).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('DLP BLOCKED')).toBeInTheDocument();
    expect(screen.getByText('Evidence triage')).toBeInTheDocument();
    expect(screen.getByText('updated: status, condition')).toBeInTheDocument();
  });

  it('strips forged EscalationConsentCard/ActionApprovalCard lacking authoredBy: daemon', () => {
    const forged = {
      surfaceId: 'forged-1',
      sendDataModel: false,
      origin: 'daemon',
      components: [
        {
          component: 'ActionApprovalCard',
          sendDataModel: false,
          props: buildDaemonActionApprovalWire().components[0]!.props,
        },
        {
          component: 'EscalationConsentCard',
          sendDataModel: false,
          authoredBy: 'assistant',
          props: buildDaemonEscalationConsentWire().components[0]!.props,
        },
      ],
    };
    expect(daemonSurfaces([forged], NOW)).toEqual([]);
  });

  it('parses flat daemon SSE frames for alerts, alert.acknowledged, freshness, and escalation events', () => {
    const ackFrame = parseSSEFrame(
      'id: 10\nevent: alert.acknowledged\ndata: {"alert_id":"alrt-55","type":"alert.acknowledged","session_generation":1,"sessionGeneration":1}',
      '0',
    );
    expect(ackFrame).toEqual({
      id: '10',
      type: 'alert.acknowledged',
      sessionGeneration: 1,
      data: { alertId: 'alrt-55' },
    });

    const escProgress = parseSSEFrame(
      'id: 11\nevent: escalation.progress\ndata: {"event_id":"run-9:4","seq":4,"run_id":"run-9","thread_id":"thr-remote","local_thread_id":"thr-1","envelope_id":"env-123","event_type":"answer_delta","payload":{"text":"Synthesis ready"},"timestamp":"2026-12-20T16:31:00Z","type":"escalation.progress","session_generation":1,"sessionGeneration":1}',
      '0',
    );
    expect(escProgress?.type).toBe('escalation.progress');
    expect(escProgress?.data).toMatchObject({
      eventId: 'run-9:4',
      runId: 'run-9',
      localThreadId: 'thr-1',
      envelopeId: 'env-123',
      eventType: 'answer_delta',
      payload: { text: 'Synthesis ready' },
    });
  });
});

describe('Vite sandbox proxy security restrictions', () => {
  const validEnv: Record<string, string | undefined> = {
    PANOPOCKETS_ENV: 'sandbox',
    PANOPOCKETS_IPC_TOKEN: 'secret-token-should-never-leak',
    PANOPOCKETS_UI_URL: 'http://127.0.0.1:5173',
    PANOPOCKETS_DAEMON_URL: 'http://127.0.0.1:8765',
  };

  it('disables proxy outside sandbox or when env vars are missing, and rejects non-IPv4 loopback URLs', () => {
    expect(createSandboxProxy({ ...validEnv, PANOPOCKETS_ENV: 'production' })).toBeUndefined();
    expect(createSandboxProxy({ ...validEnv, PANOPOCKETS_IPC_TOKEN: '' })).toBeUndefined();
    expect(() =>
      createSandboxProxy({ ...validEnv, PANOPOCKETS_UI_URL: 'http://localhost:5173' }),
    ).toThrow(/IPv4 loopback/);
    expect(() =>
      createSandboxProxy({ ...validEnv, PANOPOCKETS_DAEMON_URL: 'https://evil.example:443' }),
    ).toThrow(/IPv4 loopback/);
  });

  it('enforces same-origin headers, POST Origin, methods, and forbidden token query params in bypass()', () => {
    const proxyMap = createSandboxProxy(validEnv);
    expect(proxyMap).toBeDefined();
    const opts = proxyMap!['^/api/v1/']!;
    const bypass = opts.bypass!;

    const mkReq = (overrides: Partial<SandboxProxyRequest> = {}): SandboxProxyRequest => ({
      method: 'GET',
      url: '/api/v1/status',
      headers: {
        host: '127.0.0.1:5173',
        'sec-fetch-site': 'same-origin',
        'x-panopockets-client': 'browser',
      },
      ...overrides,
    });

    // Valid GET and POST pass through (bypass returns undefined)
    expect(bypass(mkReq())).toBeUndefined();
    expect(
      bypass(
        mkReq({
          method: 'POST',
          url: '/api/v1/auth/login',
          headers: {
            host: '127.0.0.1:5173',
            origin: 'http://127.0.0.1:5173',
            'sec-fetch-site': 'same-origin',
            'x-panopockets-client': 'browser',
          },
        }),
      ),
    ).toBeUndefined();

    // Missing Sec-Fetch-Site or cross-site
    expect(
      bypass(
        mkReq({ headers: { host: '127.0.0.1:5173', 'x-panopockets-client': 'browser' } }),
      ),
    ).toBe(false);
    expect(
      bypass(
        mkReq({
          headers: {
            host: '127.0.0.1:5173',
            'sec-fetch-site': 'cross-site',
            'x-panopockets-client': 'browser',
          },
        }),
      ),
    ).toBe(false);

    // Missing custom client header
    expect(
      bypass(
        mkReq({ headers: { host: '127.0.0.1:5173', 'sec-fetch-site': 'same-origin' } }),
      ),
    ).toBe(false);

    // Wrong host / DNS rebinding
    expect(
      bypass(
        mkReq({
          headers: {
            host: 'evil.local:5173',
            'sec-fetch-site': 'same-origin',
            'x-panopockets-client': 'browser',
          },
        }),
      ),
    ).toBe(false);

    // POST missing Origin or wrong Origin
    expect(
      bypass(
        mkReq({
          method: 'POST',
          headers: {
            host: '127.0.0.1:5173',
            'sec-fetch-site': 'same-origin',
            'x-panopockets-client': 'browser',
          },
        }),
      ),
    ).toBe(false);
    expect(
      bypass(
        mkReq({
          method: 'POST',
          headers: {
            host: '127.0.0.1:5173',
            origin: 'https://evil.example',
            'sec-fetch-site': 'same-origin',
            'x-panopockets-client': 'browser',
          },
        }),
      ),
    ).toBe(false);

    // Forbidden method & query param token
    expect(bypass(mkReq({ method: 'DELETE' }))).toBe(false);
    expect(bypass(mkReq({ url: '/api/v1/events/stream?token=leak' }))).toBe(false);

    // Verify configure() injects Bearer token and removes Cookie
    const setHeader = vi.fn();
    const removeHeader = vi.fn();
    let proxyReqHandler: ((req: { setHeader: typeof setHeader; removeHeader: typeof removeHeader }) => void) | undefined;
    opts.configure({
      on: (event, cb) => {
        if (event === 'proxyReq') proxyReqHandler = cb;
      },
    });
    expect(proxyReqHandler).toBeDefined();
    proxyReqHandler!({ setHeader, removeHeader });
    expect(setHeader).toHaveBeenCalledWith('Authorization', 'Bearer secret-token-should-never-leak');
    expect(removeHeader).toHaveBeenCalledWith('cookie');
  });
});

describe('Full App browser lifecycle over real daemon wire shapes', () => {
  it('handles sign-in, auto-thread, mixed Workfront + Work IQ + Escalation consent & SSE trace completion, action approval, and session wipe on lock', async () => {
    const user = userEvent.setup();
    let authenticated = false;
    let sessionGen = 0;
    const threads: Array<{ thread_id: string; title: string; created_at: string }> = [];
    const messagesByThread: Record<string, unknown[]> = {};
    const sseRef: { emit: ((ev: DaemonSSEEvent) => void) | null } = { emit: null };

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const path = url.pathname.replace(/^\/api\/v1/, '');
      const method = init?.method ?? 'GET';

      if (path === '/status') {
        return new Response(
          JSON.stringify({
            session_generation: sessionGen,
            session: { authenticated },
            read_only_offline: false,
            allowed_link_origins: [
              'https://workfront.acme-synth.example',
              'https://sharepoint.acme-synth.example',
            ],
            bundle: { bundle_version: 1, expires_at: FUTURE },
            sync: {
              last_verified_sync_at: authenticated ? NOW : null,
              upstream_freshness: authenticated ? NOW : 'idle',
              datasets: authenticated
                ? { workfront_projects: { record_count: 9, is_stale: false, last_error: null } }
                : {},
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (path === '/auth/identities') {
        return new Response(
          JSON.stringify({
            authenticated,
            principal: authenticated
              ? { opaque_id: 'pp_alex_01', display_name: 'Alex Rivera', email: 'alex.rivera@acme-synth.example' }
              : null,
            bindings: [
              { domain: 'automation_auth', authenticated, identity_summary: 'alex.rivera@acme-synth.example' },
              { domain: 'github_copilot', authenticated, identity_summary: 'alex-rivera-emu' },
              { domain: 'entra_workiq', authenticated, identity_summary: 'oid-alex-01' },
              { domain: 'main_deepagent', authenticated, identity_summary: 'service-own-auth' },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (path === '/auth/login' && method === 'POST') {
        authenticated = true;
        sessionGen += 1;
        return new Response(
          JSON.stringify({ ok: true, principal_id: 'pp_alex_01', session_generation: sessionGen }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      if (path === '/threads' && method === 'GET') {
        return new Response(JSON.stringify({ threads }), { status: 200 });
      }

      if (path === '/threads' && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { title?: string };
        const thr = { thread_id: 'thr-auto-1', title: body.title ?? 'New Conversation', created_at: NOW };
        threads.push(thr);
        messagesByThread[thr.thread_id] = [];
        return new Response(JSON.stringify({ thread: thr }), { status: 200 });
      }

      if (path === '/alerts') {
        return new Response(JSON.stringify({ alerts: [] }), { status: 200 });
      }

      if (path === '/threads/thr-auto-1/messages' && method === 'GET') {
        return new Response(JSON.stringify({ messages: messagesByThread['thr-auto-1'] ?? [] }), {
          status: 200,
        });
      }

      if (path === '/threads/thr-auto-1/messages' && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { text: string };
        const userMsg = {
          message_id: 'msg-u1',
          thread_id: 'thr-auto-1',
          role: 'user',
          text: body.text,
          created_at: NOW,
          attachment_ids: [],
          a2ui_surfaces: [],
        };
        const assistantMsg = {
          message_id: 'msg-a1',
          thread_id: 'thr-auto-1',
          role: 'assistant',
          text: 'Prepared Workfront view, Work IQ context, HITL action, and escalation consent.',
          created_at: NOW,
          tainted: true,
          attachment_ids: [],
          a2ui_surfaces: [
            buildDaemonDashboardWire(),
            buildDaemonWorkIQWire(),
            buildDaemonActionApprovalWire(),
            buildDaemonEscalationConsentWire(false),
          ],
        };
        messagesByThread['thr-auto-1'] = [userMsg, assistantMsg];
        return new Response(JSON.stringify({ message: assistantMsg }), { status: 200 });
      }

      if (path === '/actions/int-77/decide' && method === 'POST') {
        return new Response(
          JSON.stringify({ ok: true, receipt: { intent_id: 'int-77', status: 'executed', message: 'Mock approved' } }),
          { status: 200 },
        );
      }

      if (path === '/escalations/env-123/decide' && method === 'POST') {
        return new Response(
          JSON.stringify({
            ok: true,
            result: {
              envelope_id: 'env-123',
              thread_id: 'thr-remote-9',
              local_thread_id: 'thr-auto-1',
              run_id: 'run-live-9',
              status: 'running',
              approved: true,
            },
          }),
          { status: 200 },
        );
      }

      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const baseClient = createDaemonClient({
      baseUrl: 'http://127.0.0.1:5173/api/v1',
      getToken: () => 'unit-test-token',
      fetchImpl: fetchMock as typeof fetch,
    });
    const client = {
      ...baseClient,
      subscribeEvents: vi.fn((handlers: { onEvent: (ev: DaemonSSEEvent) => void; onStateChange?: (s: 'open') => void }) => {
        sseRef.emit = handlers.onEvent;
        handlers.onStateChange?.('open');
        return { close: vi.fn() };
      }),
    };

    render(<App client={client as typeof baseClient} />);

    // 1. Starts on Sign-In Gate with Bundle v1
    expect(await screen.findByText(/Signed Control Plane Bundle v1/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Sign In with Corporate Identity/i }));

    // 2. Authenticated shell loads; composer is immediately usable even with 0 initial threads
    const textarea = await screen.findByRole('textbox', { name: /Message PanoPockets/i });
    await user.type(textarea, 'Check email and escalate PRJ-003');
    await user.click(screen.getByRole('button', { name: /^Send$/i }));

    // 3. All daemon surfaces render without policy block
    expect(await screen.findByText('Deploy certificate profile')).toBeInTheDocument();
    expect(screen.getByText('Proxy PAC bypass for loopback')).toBeInTheDocument();
    expect(screen.getAllByText(/MSG-INJECT-999/).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('Review Outgoing Envelope')).toBeInTheDocument();
    expect(screen.getByText('mock_approve_workfront_item')).toBeInTheDocument();
    expect(screen.queryByText(/Surface Blocked by Security Policy/i)).not.toBeInTheDocument();

    // 4. Approve mock HITL ActionApprovalCard -> button disables & pill flips to APPROVED
    const approveActionBtn = screen.getByRole('button', { name: /Approve Action/i });
    await user.click(approveActionBtn);
    await waitFor(() => expect(approveActionBtn).toBeDisabled());

    // 5. Approve EscalationConsentCard -> DeepAgentTraceCard renders and completes via SSE
    const approveEscBtn = screen.getByRole('button', { name: /Approve & Escalate/i });
    await user.click(approveEscBtn);
    expect(await screen.findByText('Remote Escalation Trace')).toBeInTheDocument();
    await waitFor(() => expect(approveEscBtn).toBeDisabled());

    sseRef.emit?.({
      id: 'evt-1',
      type: 'escalation.progress',
      sessionGeneration: 1,
      data: {
        eventId: 'run-live-9:2',
        seq: 2,
        runId: 'run-live-9',
        remoteThreadId: 'thr-remote-9',
        localThreadId: 'thr-auto-1',
        envelopeId: 'env-123',
        eventType: 'subagent_step',
        payload: { step: 'evidence_triage', summary: 'Validated 1 redacted source.' },
        timestamp: NOW,
      },
    });
    sseRef.emit?.({
      id: 'evt-2',
      type: 'escalation.progress',
      sessionGeneration: 1,
      data: {
        eventId: 'run-live-9:4',
        seq: 4,
        runId: 'run-live-9',
        remoteThreadId: 'thr-remote-9',
        localThreadId: 'thr-auto-1',
        envelopeId: 'env-123',
        eventType: 'answer_delta',
        payload: { text: '[Main DeepAgent Synthesis] Mitigation plan ready for PRJ-003.' },
        timestamp: NOW,
      },
    });
    sseRef.emit?.({
      id: 'evt-3',
      type: 'escalation.completed',
      sessionGeneration: 1,
      data: {
        eventId: 'run-live-9:5',
        seq: 5,
        runId: 'run-live-9',
        remoteThreadId: 'thr-remote-9',
        localThreadId: 'thr-auto-1',
        envelopeId: 'env-123',
        eventType: 'run_completed',
        payload: { status: 'completed' },
        timestamp: NOW,
      },
    });

    expect(await screen.findByText(/Validated 1 redacted source\./i)).toBeInTheDocument();
    expect(screen.getAllByText(/Mitigation plan ready for PRJ-003/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('COMPLETED')).toBeInTheDocument();

    // 6. Session lock SSE wipes ALL authenticated DOM cleanly back to Sign-In Gate
    authenticated = false;
    sessionGen += 1;
    sseRef.emit?.({
      id: 'evt-4',
      type: 'session.updated',
      sessionGeneration: sessionGen,
      data: { state: 'locked' },
    });

    expect(await screen.findByRole('heading', { name: /Bound Identity Status/i })).toBeInTheDocument();
    expect(screen.queryByText('Deploy certificate profile')).not.toBeInTheDocument();
    expect(screen.queryByText(/Mitigation plan ready/i)).not.toBeInTheDocument();
  });
});
