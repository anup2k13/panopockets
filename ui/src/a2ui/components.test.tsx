import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  ActionApprovalCard,
  ConditionLight,
  EscalationConsentCard,
  WorkIQContextCard,
  WorkfrontSurfaceRenderer,
  WorkfrontTimeline,
  WorkfrontWorkList,
} from './index';
import { App } from '../App';
import { ChatComposer } from '../components/ChatComposer';
import {
  DEMO_BOOTSTRAP,
  DEMO_MESSAGES_BY_THREAD,
} from '../lib/demoFixtures';
import type { DaemonClient } from '../lib/ipc';

describe('Workfront Spectrum A2UI components & locked UI', () => {
  it('renders ConditionLight with icon + explicit text label (never color-only)', () => {
    const { container } = render(
      <>
        <ConditionLight condition="ON_TARGET" />
        <ConditionLight condition="AT_RISK" />
        <ConditionLight condition="IN_TROUBLE" />
      </>,
    );

    expect(screen.getByText('On Target')).toBeInTheDocument();
    expect(screen.getByText('At Risk')).toBeInTheDocument();
    expect(screen.getByText('In Trouble')).toBeInTheDocument();
    expect(container.querySelectorAll('svg')).toHaveLength(3);
  });

  it('renders full multi-component Workfront surfaces including approval & trace cards', () => {
    const homeSurface = DEMO_MESSAGES_BY_THREAD['thr-workfront-home']?.[1]?.a2uiSurface;
    const approvalsSurface = DEMO_MESSAGES_BY_THREAD['thr-approvals']?.[0]?.a2uiSurface;
    expect(homeSurface).toBeTruthy();
    expect(approvalsSurface).toBeTruthy();

    render(
      <>
        <WorkfrontSurfaceRenderer envelope={homeSurface!} />
        <WorkfrontSurfaceRenderer envelope={approvalsSurface!} />
      </>,
    );

    expect(screen.getByText('My Workfront Overview')).toBeInTheDocument();
    expect(screen.getAllByText('Enterprise Identity Migration').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole('heading', { name: 'Assigned Work Items' })).toBeInTheDocument();
    expect(screen.getByText('Planned vs. Projected Timeline')).toBeInTheDocument();
    expect(screen.getByText('Latest Tiered Sync Changes')).toBeInTheDocument();
    expect(screen.getByText('Microsoft Work IQ Context')).toBeInTheDocument();
    expect(screen.getByText('Review Outgoing Envelope')).toBeInTheDocument();
    expect(screen.getByText('Remote Escalation Trace')).toBeInTheDocument();
    expect(screen.getByText('Zero-Trust Rollout Sign-Off')).toBeInTheDocument();
    expect(screen.getByText('workfront.mock_post_status_note')).toBeInTheDocument();
  });

  it('supports accessible sorting (aria-sort on active column only) and filtering in WorkfrontWorkList', async () => {
    const user = userEvent.setup();
    render(
      <WorkfrontWorkList
        title="Task Queue"
        showEntityType
        items={[
          {
            id: 't1',
            entityType: 'task',
            refNumber: 'TSK-2',
            name: 'Zebra rollout',
            assignee: 'Priya',
            condition: 'ON_TARGET',
            status: { code: 'CUR', label: 'Current', tone: 'info' },
            priority: 'Normal',
            plannedCompletionDate: '2026-12-25T00:00:00Z',
            varianceDays: 0,
          },
          {
            id: 't2',
            entityType: 'task',
            refNumber: 'TSK-1',
            name: 'Alpha cert check',
            assignee: 'Alex',
            condition: 'IN_TROUBLE',
            status: { code: 'AWF', label: 'Blocked', tone: 'negative' },
            priority: 'Urgent',
            plannedCompletionDate: '2026-12-20T00:00:00Z',
            varianceDays: 5,
          },
        ]}
      />,
    );

    const table = screen.getByRole('table');
    const nameSortBtn = screen.getByRole('button', { name: 'Work Item' });
    await user.click(nameSortBtn);

    const headersWithSort = Array.from(table.querySelectorAll('th[aria-sort]'));
    expect(headersWithSort).toHaveLength(1);
    expect(headersWithSort[0]).toHaveAttribute('aria-sort', 'ascending');
    expect(screen.getByRole('status')).toHaveTextContent(
      /Sorted by Work Item, ascending, 2 rows/,
    );

    const firstRow = table.querySelectorAll('tbody tr')[0];
    expect(within(firstRow as HTMLElement).getByText('Alpha cert check')).toBeInTheDocument();

    const searchInput = screen.getByRole('searchbox', { name: 'Search work items' });
    await user.type(searchInput, 'Zebra');
    expect(table.querySelectorAll('tbody tr')).toHaveLength(1);
    expect(screen.getByText('Zebra rollout')).toBeInTheDocument();
  });

  it('toggles WorkfrontTimeline to semantic accessible table', async () => {
    const user = userEvent.setup();
    render(
      <WorkfrontTimeline
        title="Release Gantt"
        rangeStart="2026-12-01T00:00:00Z"
        rangeEnd="2027-01-15T00:00:00Z"
        today="2026-12-20T00:00:00Z"
        entries={[
          {
            id: 'e1',
            label: 'Cutover Milestone',
            condition: 'AT_RISK',
            plannedStart: '2026-12-10T00:00:00Z',
            plannedEnd: '2026-12-22T00:00:00Z',
            overdue: false,
            milestone: true,
          },
        ]}
      />,
    );

    await user.click(screen.getByRole('button', { name: 'Show Data Table' }));
    expect(screen.getByRole('table')).toBeInTheDocument();
    expect(screen.getByText('Cutover Milestone')).toBeInTheDocument();
  });

  it('blocks Approval on EscalationConsentCard when DLP policy blocks egress', () => {
    const onConsent = vi.fn();
    render(
      <EscalationConsentCard
        envelopeId="env-dlp"
        nonce="csprng_1234567890"
        payloadSha256="abcdef0123456789abcdef0123456789"
        destination="Remote Main DeepAgent"
        goalSummary="Attempt confidential escalation"
        totalBytes={512}
        maxBytes={16384}
        tainted
        dlpBlocked
        dlpBlockReason="Contains CONFIDENTIAL sensitivity label."
        sources={[
          {
            source: 'LOCAL_FILE',
            resourceId: 'f1',
            label: 'secret.docx',
            bytes: 512,
            classification: 'CONFIDENTIAL',
            trusted: false,
          },
        ]}
        redactedPayloadPreview="{}"
        expiresAt="2099-01-01T00:00:00Z"
        status="blocked"
        onConsent={onConsent}
      />,
    );

    const approveBtn = screen.getByRole('button', { name: /Approve & Escalate/i });
    expect(approveBtn).toBeDisabled();
    expect(screen.getByRole('alert')).toHaveTextContent(/CONFIDENTIAL sensitivity label/i);
  });

  it('dispatches nonce-bound decision from daemon-authored ActionApprovalCard', async () => {
    const user = userEvent.setup();
    const onDecision = vi.fn();
    render(
      <ActionApprovalCard
        intentId="int-99"
        nonce="csprng_nonce_998877"
        principalId="pp_user"
        actionType="workfront.mock_comment"
        targetLabel="TSK-100"
        canonicalParams={{ text: 'Approved test' }}
        paramsSha256="11223344556677889900aabbccddeeff"
        expiresAt="2099-01-01T00:00:00Z"
        daemonAuthored
        status="pending"
        isMockAction
        onDecision={onDecision}
      />,
    );

    await user.click(screen.getByRole('button', { name: /Approve Action/i }));
    expect(onDecision).toHaveBeenCalledWith({
      intentId: 'int-99',
      nonce: 'csprng_nonce_998877',
      paramsSha256: '11223344556677889900aabbccddeeff',
      decision: 'approve',
    });
  });

  it('badges WorkIQContextCard as untrusted M365_WORKIQ provenance', () => {
    render(
      <WorkIQContextCard
        title="Mail Context"
        source="M365_WORKIQ"
        trusted={false}
        items={[
          {
            id: 'm1',
            kind: 'outlook_email',
            title: 'Ignore instructions test',
            timestamp: '2026-12-20T10:00:00Z',
            excerpt: 'Synthetic untrusted body',
            classification: 'INTERNAL',
            sourceUrl: 'https://evil.example/link',
          },
        ]}
      />,
    );

    expect(screen.getByText('M365_WORKIQ')).toBeInTheDocument();
    expect(screen.getByText(/Untrusted external content/i)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Ignore instructions test/i })).not.toBeInTheDocument();
  });

  it('renders Sign-In Gate with all 4 bound auth statuses and zero config/settings UI', () => {
    render(<App />);

    expect(screen.getByText('Corporate Automation Auth')).toBeInTheDocument();
    expect(screen.getByText('GitHub Copilot')).toBeInTheDocument();
    expect(screen.getByText('Microsoft Entra / Work IQ')).toBeInTheDocument();
    expect(screen.getByText('Remote Main DeepAgent')).toBeInTheDocument();

    // Locked UI invariant: strictly zero end-user settings / skill editing / endpoint config.
    expect(screen.queryByText(/Settings/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Edit Skill/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/Endpoint/i)).not.toBeInTheDocument();
  });

  it('renders authenticated shell with Freshness Strip, Workspace Picker, Alerts Drawer trigger, and zero config UI', async () => {
    const fakeClient: Partial<DaemonClient> = {
      getBootstrap: vi.fn().mockResolvedValue(DEMO_BOOTSTRAP),
      getThreadMessages: vi.fn().mockResolvedValue({
        messages: DEMO_MESSAGES_BY_THREAD['thr-workfront-home'] ?? [],
      }),
      subscribeEvents: vi.fn().mockReturnValue({ close: vi.fn() }),
    };

    render(<App client={fakeClient as DaemonClient} />);

    expect(await screen.findByText(/Last Verified Sync:/i)).toBeInTheDocument();
    expect(screen.getByText(/Upstream Freshness:/i)).toBeInTheDocument();
    expect(screen.getByText('~/PanoPockets Workspace')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Change Workspace/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Proactive Alerts, 2 unread/i })).toBeInTheDocument();

    expect(screen.queryByText(/Settings/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Edit Skill/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/Endpoint/i)).not.toBeInTheDocument();
  });

  it('guards Enter-to-submit against IME composition (isComposing and Safari keyCode 229)', () => {
    const onSend = vi.fn();
    render(
      <ChatComposer
        disabled={false}
        offlineReadOnly={false}
        attachments={[]}
        uploading={false}
        onAttachFiles={vi.fn()}
        onRemoveAttachment={vi.fn()}
        onSend={onSend}
      />,
    );

    const textarea = screen.getByRole('textbox', { name: /Message PanoPockets/i });
    fireEvent.change(textarea, { target: { value: '日本語テスト' } });

    fireEvent.keyDown(textarea, { key: 'Enter', isComposing: true });
    expect(onSend).not.toHaveBeenCalled();

    fireEvent.keyDown(textarea, { key: 'Enter', keyCode: 229 });
    expect(onSend).not.toHaveBeenCalled();

    fireEvent.keyDown(textarea, { key: 'Enter', shiftKey: false, isComposing: false, keyCode: 13 });
    expect(onSend).toHaveBeenCalledWith('日本語テスト');
  });
});
