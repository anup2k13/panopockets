import { describe, expect, it } from 'vitest';
import {
  A2UI_PINNED_VERSIONS,
  WORKFRONT_A2UI_CATALOG,
  WORKFRONT_CATALOG_COMPONENT_NAMES,
  WORKFRONT_CATALOG_ID,
  buildSafeActionDispatch,
  createWorkfrontSurfaceModel,
  validateSurfaceEnvelope,
} from './catalog';
import { sanitizeAllowedLinkUrl } from './security';
import type { A2UISurfaceEnvelope, A2UISurfaceNode } from '../lib/types';

function wrapEnvelope(
  root: A2UISurfaceNode,
  catalogId = WORKFRONT_CATALOG_ID,
  generatedBy: A2UISurfaceEnvelope['generatedBy'] = 'daemon',
): A2UISurfaceEnvelope {
  return {
    surfaceId: 'surf-test-1',
    protocolVersion: '1.0',
    catalogId,
    generatedBy,
    generatedAt: '2026-12-20T12:00:00Z',
    root,
  };
}

describe('A2UI Workfront Catalog security & version adapter', () => {
  it('registers all 12 Workfront Spectrum components on the real @a2ui/web_core Catalog and omits media/HTML primitives', () => {
    expect(A2UI_PINNED_VERSIONS.react).toBe('0.17.1');
    expect(A2UI_PINNED_VERSIONS.webCore).toBe('0.18.0');
    expect(WORKFRONT_CATALOG_COMPONENT_NAMES).toHaveLength(12);

    for (const name of WORKFRONT_CATALOG_COMPONENT_NAMES) {
      expect(WORKFRONT_A2UI_CATALOG.components.has(name)).toBe(true);
    }

    expect(WORKFRONT_A2UI_CATALOG.components.has('Image')).toBe(false);
    expect(WORKFRONT_A2UI_CATALOG.components.has('Iframe')).toBe(false);
    expect(WORKFRONT_A2UI_CATALOG.components.has('Script')).toBe(false);
    expect(WORKFRONT_A2UI_CATALOG.components.has('RawHtml')).toBe(false);

    const surface = createWorkfrontSurfaceModel('surf-model-check');
    expect(surface.id).toBe('surf-model-check');
  });

  it('enforces sendDataModel: false by default even if caller requests true', () => {
    const defaultDispatch = buildSafeActionDispatch({
      surfaceId: 's1',
      componentId: 'c1',
      actionName: 'filter_worklist',
      context: { filterKey: 'overdue' },
    });
    expect(defaultDispatch.sendDataModel).toBe(false);

    const forcedDispatch = buildSafeActionDispatch({
      surfaceId: 's1',
      componentId: 'c1',
      actionName: 'filter_worklist',
      requestedSendDataModel: true,
    });
    expect(forcedDispatch.sendDataModel).toBe(false);
  });

  it('blocks arbitrary Image components and remote/data image URLs in props', () => {
    const imageComponentResult = validateSurfaceEnvelope(
      wrapEnvelope({
        id: 'img-1',
        component: 'Image',
        props: { src: 'https://attacker.example/exfil.png?data=secret' },
      }),
    );
    expect(imageComponentResult.valid).toBe(false);
    expect(imageComponentResult.errors[0]?.code).toBe('BLOCKED_COMPONENT');

    const remoteAvatarResult = validateSurfaceEnvelope(
      wrapEnvelope({
        id: 'prj-1',
        component: 'WorkfrontProjectCard',
        props: {
          projectId: 'p1',
          refNumber: 'PRJ-1',
          name: 'Pixel Test',
          ownerName: 'Alex',
          condition: 'ON_TARGET',
          status: { code: 'CUR', label: 'Current', tone: 'info' },
          percentComplete: 50,
          plannedCompletionDate: '2026-12-30T00:00:00Z',
          projectedCompletionDate: '2026-12-30T00:00:00Z',
          avatarUrl: 'https://evil.example/track.png',
        },
      }),
    );
    expect(remoteAvatarResult.valid).toBe(false);
    expect(remoteAvatarResult.errors[0]?.code).toBe('BLOCKED_REMOTE_IMAGE');

    const dataUriResult = validateSurfaceEnvelope(
      wrapEnvelope({
        id: 'prj-2',
        component: 'WorkfrontProjectCard',
        props: {
          projectId: 'p1',
          refNumber: 'PRJ-1',
          name: 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=',
          ownerName: 'Alex',
          condition: 'ON_TARGET',
          status: { code: 'CUR', label: 'Current', tone: 'info' },
          percentComplete: 50,
          plannedCompletionDate: '2026-12-30T00:00:00Z',
          projectedCompletionDate: '2026-12-30T00:00:00Z',
        },
      }),
    );
    expect(dataUriResult.valid).toBe(false);
    expect(dataUriResult.errors[0]?.code).toBe('BLOCKED_REMOTE_IMAGE');
  });

  it('strictly allowlists HTTPS link origins and strips foreign or dangerous links', () => {
    expect(sanitizeAllowedLinkUrl('https://workfront.acme-synth.example/project/1')).toBe(
      'https://workfront.acme-synth.example/project/1',
    );
    expect(sanitizeAllowedLinkUrl('https://evil.example/phish')).toBeNull();
    expect(sanitizeAllowedLinkUrl('http://workfront.acme-synth.example/project/1')).toBeNull();
    expect(sanitizeAllowedLinkUrl('javascript:alert(1)')).toBeNull();
    expect(sanitizeAllowedLinkUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(sanitizeAllowedLinkUrl('https://user:pass@workfront.acme-synth.example/p')).toBeNull();

    const result = validateSurfaceEnvelope(
      wrapEnvelope({
        id: 'prj-link-check',
        component: 'WorkfrontProjectCard',
        props: {
          projectId: 'p1',
          refNumber: 'PRJ-2',
          name: 'Foreign Link Check',
          ownerName: 'Alex',
          condition: 'AT_RISK',
          status: { code: 'CUR', label: 'Current', tone: 'notice' },
          percentComplete: 40,
          plannedCompletionDate: '2026-12-30T00:00:00Z',
          projectedCompletionDate: '2027-01-02T00:00:00Z',
          workfrontUrl: 'https://evil.example/steal',
        },
      }),
    );
    expect(result.valid).toBe(true);
    expect(result.root?.props.workfrontUrl).toBeUndefined();
    expect(result.warnings).toHaveLength(1);
    expect(result.warnings[0]?.code).toBe('BLOCKED_FOREIGN_LINK');
  });

  it('rejects unknown catalogs, unknown components, and extra injected props', () => {
    expect(
      validateSurfaceEnvelope(
        wrapEnvelope(
          { id: 'c1', component: 'ConditionLight', props: { condition: 'ON_TARGET' } },
          'https://attacker.example/evil-catalog',
        ),
      ).errors[0]?.code,
    ).toBe('UNKNOWN_CATALOG');

    expect(
      validateSurfaceEnvelope(
        wrapEnvelope({ id: 'c1', component: 'CustomScriptBox', props: {} }),
      ).errors[0]?.code,
    ).toBe('UNKNOWN_COMPONENT');

    expect(
      validateSurfaceEnvelope(
        wrapEnvelope({
          id: 'c1',
          component: 'ConditionLight',
          props: { condition: 'ON_TARGET', unexpectedInjectedKey: 'boom' },
        }),
      ).errors[0]?.code,
    ).toBe('SCHEMA_VALIDATION_FAILED');
  });

  it('enforces component tree depth and node count caps', () => {
    let deepNode: A2UISurfaceNode = {
      id: 'leaf',
      component: 'ConditionLight',
      props: { condition: 'ON_TARGET' },
    };
    for (let i = 0; i < 12; i += 1) {
      deepNode = {
        id: `stack-${i}`,
        component: 'Stack',
        props: { gap: 'sm', direction: 'column' },
        children: [deepNode],
      };
    }
    const deepRes = validateSurfaceEnvelope(wrapEnvelope(deepNode), { maxDepth: 10 });
    expect(deepRes.valid).toBe(false);
    expect(deepRes.errors.some((e) => e.code === 'DEPTH_LIMIT_EXCEEDED')).toBe(true);

    const manyChildren: A2UISurfaceNode[] = Array.from({ length: 260 }, (_, idx) => ({
      id: `leaf-${idx}`,
      component: 'ConditionLight',
      props: { condition: 'ON_TARGET' },
    }));
    const wideRes = validateSurfaceEnvelope(
      wrapEnvelope({
        id: 'wide-root',
        component: 'Stack',
        props: { gap: 'sm', direction: 'column' },
        children: manyChildren,
      }),
      { maxNodeCount: 250 },
    );
    expect(wideRes.valid).toBe(false);
    expect(wideRes.errors.some((e) => e.code === 'NODE_COUNT_EXCEEDED')).toBe(true);
  });

  it('restricts ActionApprovalCard and EscalationConsentCard strictly to generatedBy: "daemon"', () => {
    const actionCardNode: A2UISurfaceNode = {
      id: 'act-1',
      component: 'ActionApprovalCard',
      props: {
        intentId: 'int-1',
        nonce: 'csprng_nonce_12345',
        principalId: 'pp_user_1',
        actionType: 'workfront.mock_note',
        targetLabel: 'TSK-1',
        canonicalParams: { text: 'ok' },
        paramsSha256: '0123456789abcdef0123456789abcdef',
        expiresAt: '2099-01-01T00:00:00Z',
        daemonAuthored: true,
        status: 'pending',
        isMockAction: true,
      },
    };
    const consentCardNode: A2UISurfaceNode = {
      id: 'esc-1',
      component: 'EscalationConsentCard',
      props: {
        envelopeId: 'env-1',
        nonce: 'csprng_nonce_67890',
        payloadSha256: 'abcdef0123456789abcdef0123456789',
        destination: 'Remote Main DeepAgent',
        goalSummary: 'Summary',
        totalBytes: 120,
        maxBytes: 16384,
        tainted: false,
        dlpBlocked: false,
        sources: [
          {
            source: 'WORKFRONT',
            resourceId: 'PRJ-1',
            label: 'Project 1',
            bytes: 120,
            classification: 'INTERNAL',
            trusted: true,
          },
        ],
        redactedPayloadPreview: '{}',
        expiresAt: '2099-01-01T00:00:00Z',
        status: 'pending',
      },
    };

    for (const origin of ['main_deepagent', 'assistant'] as const) {
      const actionRes = validateSurfaceEnvelope(wrapEnvelope(actionCardNode, WORKFRONT_CATALOG_ID, origin));
      expect(actionRes.valid).toBe(false);
      expect(actionRes.errors[0]?.code).toBe('UNAUTHORIZED_GOVERNANCE_CARD');

      const consentRes = validateSurfaceEnvelope(wrapEnvelope(consentCardNode, WORKFRONT_CATALOG_ID, origin));
      expect(consentRes.valid).toBe(false);
      expect(consentRes.errors[0]?.code).toBe('UNAUTHORIZED_GOVERNANCE_CARD');
    }

    expect(
      validateSurfaceEnvelope(wrapEnvelope(actionCardNode, WORKFRONT_CATALOG_ID, 'daemon')).valid,
    ).toBe(true);
    expect(
      validateSurfaceEnvelope(wrapEnvelope(consentCardNode, WORKFRONT_CATALOG_ID, 'daemon')).valid,
    ).toBe(true);
  });
});
