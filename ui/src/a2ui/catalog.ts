import React from 'react';
import {
  Catalog,
  SurfaceModel,
  type ComponentApi,
  type ComponentContext,
} from '@a2ui/web_core';
import {
  createBinderlessComponentImplementation,
  type ReactCatalogComponent,
} from '@a2ui/react';
import type { A2UIActionDispatch, A2UISurfaceEnvelope, A2UISurfaceNode } from '../lib/types';
import {
  CATALOG_SCHEMAS,
  WORKFRONT_CATALOG_COMPONENT_NAMES,
  type CatalogComponentName,
} from './schemas';
import {
  BLOCKED_COMPONENT_TYPES,
  DEFAULT_ALLOWED_LINK_ORIGINS,
  MAX_SURFACE_DEPTH,
  MAX_SURFACE_NODE_COUNT,
  findBlockedImageProps,
  resolveSendDataModel,
  sanitizeAllowedLinkUrl,
} from './security';
import { ConditionLight } from './ConditionLight';
import { StatusBadge } from './StatusBadge';
import { WorkfrontSummaryBar } from './WorkfrontSummaryBar';
import { WorkfrontProjectCard } from './WorkfrontProjectCard';
import { WorkfrontWorkList } from './WorkfrontWorkList';
import { WorkfrontTimeline } from './WorkfrontTimeline';
import { WorkfrontApprovalCard } from './WorkfrontApprovalCard';
import { ActionApprovalCard } from './ActionApprovalCard';
import { EscalationConsentCard } from './EscalationConsentCard';
import { DeepAgentTraceCard } from './DeepAgentTraceCard';
import { DatasetDiffCard } from './DatasetDiffCard';
import { WorkIQContextCard } from './WorkIQContextCard';

/**
 * Single version-pinned A2UI catalog adapter (PLAN.md §9.1).
 * All @a2ui/react and @a2ui/web_core imports are confined behind this module.
 */
export const A2UI_PINNED_VERSIONS = {
  react: '0.17.1',
  webCore: '0.18.0',
  zod: '3.25.76',
  protocol: '1.0',
} as const;

export const WORKFRONT_CATALOG_ID =
  'https://panopockets.internal/catalogs/workfront-spectrum/1.0';

export const ALLOWED_CATALOG_IDS: ReadonlySet<string> = new Set([
  WORKFRONT_CATALOG_ID,
  'workfront-spectrum-v1',
]);

export interface ValidationIssue {
  code:
    | 'INVALID_ENVELOPE'
    | 'UNKNOWN_CATALOG'
    | 'BLOCKED_COMPONENT'
    | 'UNAUTHORIZED_GOVERNANCE_CARD'
    | 'UNKNOWN_COMPONENT'
    | 'DEPTH_LIMIT_EXCEEDED'
    | 'NODE_COUNT_EXCEEDED'
    | 'SCHEMA_VALIDATION_FAILED'
    | 'BLOCKED_REMOTE_IMAGE'
    | 'BLOCKED_FOREIGN_LINK';
  path: string;
  message: string;
}

/**
 * Governance/HITL cards may ONLY be authored by the local daemon (PLAN.md §3.5, §9.1).
 * Surfaces from 'main_deepagent', 'assistant', or any other origin can never render them.
 */
export const DAEMON_ONLY_COMPONENTS: ReadonlySet<string> = new Set([
  'ActionApprovalCard',
  'EscalationConsentCard',
]);

export interface ValidatedSurfaceNode {
  id: string;
  component: CatalogComponentName;
  props: Record<string, unknown>;
  children: ValidatedSurfaceNode[];
}

export interface SurfaceValidationResult {
  valid: boolean;
  surfaceId: string;
  root: ValidatedSurfaceNode | null;
  nodeCount: number;
  maxDepthSeen: number;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
}

const LINK_PROP_KEYS = new Set(['workfrontUrl', 'sourceUrl', 'url']);

function sanitizeLinksInValue(
  value: unknown,
  allowedOrigins: readonly string[],
  path: string,
  warnings: ValidationIssue[],
): unknown {
  if (Array.isArray(value)) {
    return value.map((item, idx) =>
      sanitizeLinksInValue(item, allowedOrigins, `${path}[${idx}]`, warnings),
    );
  }
  if (typeof value === 'object' && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (LINK_PROP_KEYS.has(k) && typeof v === 'string' && v.trim().length > 0) {
        const safe = sanitizeAllowedLinkUrl(v, allowedOrigins);
        if (!safe) {
          warnings.push({
            code: 'BLOCKED_FOREIGN_LINK',
            path: `${path}.${k}`,
            message: `Blocked non-allowlisted link URL in ${k}.`,
          });
          // Omit blocked URL so it never renders an active href.
          continue;
        }
        out[k] = safe;
      } else {
        out[k] = sanitizeLinksInValue(v, allowedOrigins, `${path}.${k}`, warnings);
      }
    }
    return out;
  }
  return value;
}

export interface ValidateSurfaceOptions {
  allowedLinkOrigins?: readonly string[];
  maxDepth?: number;
  maxNodeCount?: number;
}

/**
 * Strictly validates an untrusted or daemon-authored A2UI surface envelope
 * before ANY component is rendered (PLAN.md §9.1).
 */
export function validateSurfaceEnvelope(
  envelope: A2UISurfaceEnvelope,
  options: ValidateSurfaceOptions = {},
): SurfaceValidationResult {
  const allowedOrigins = options.allowedLinkOrigins ?? DEFAULT_ALLOWED_LINK_ORIGINS;
  const maxDepth = options.maxDepth ?? MAX_SURFACE_DEPTH;
  const maxNodeCount = options.maxNodeCount ?? MAX_SURFACE_NODE_COUNT;

  const errors: ValidationIssue[] = [];
  const warnings: ValidationIssue[] = [];

  if (!envelope || typeof envelope !== 'object' || !envelope.surfaceId || !envelope.root) {
    return {
      valid: false,
      surfaceId: envelope?.surfaceId ?? 'unknown',
      root: null,
      nodeCount: 0,
      maxDepthSeen: 0,
      errors: [
        {
          code: 'INVALID_ENVELOPE',
          path: 'envelope',
          message: 'Surface envelope is missing required fields (surfaceId, root).',
        },
      ],
      warnings: [],
    };
  }

  if (!ALLOWED_CATALOG_IDS.has(envelope.catalogId)) {
    errors.push({
      code: 'UNKNOWN_CATALOG',
      path: 'envelope.catalogId',
      message: `Catalog "${envelope.catalogId}" is not permitted by PanoPockets policy.`,
    });
    return {
      valid: false,
      surfaceId: envelope.surfaceId,
      root: null,
      nodeCount: 0,
      maxDepthSeen: 0,
      errors,
      warnings,
    };
  }

  let nodeCount = 0;
  let maxDepthSeen = 0;

  const visit = (
    node: A2UISurfaceNode,
    depth: number,
    path: string,
  ): ValidatedSurfaceNode | null => {
    nodeCount += 1;
    if (depth > maxDepthSeen) maxDepthSeen = depth;

    if (depth > maxDepth) {
      errors.push({
        code: 'DEPTH_LIMIT_EXCEEDED',
        path,
        message: `Component depth ${depth} exceeds max allowed depth ${maxDepth}.`,
      });
      return null;
    }

    if (nodeCount > maxNodeCount) {
      errors.push({
        code: 'NODE_COUNT_EXCEEDED',
        path,
        message: `Component count exceeded max allowed limit ${maxNodeCount}.`,
      });
      return null;
    }

    if (!node || typeof node.id !== 'string' || typeof node.component !== 'string') {
      errors.push({
        code: 'INVALID_ENVELOPE',
        path,
        message: 'Node is missing valid string id or component name.',
      });
      return null;
    }

    if (BLOCKED_COMPONENT_TYPES.has(node.component)) {
      errors.push({
        code: 'BLOCKED_COMPONENT',
        path,
        message: `Component "${node.component}" is blocked by surface security policy (no arbitrary remote media/HTML).`,
      });
      return null;
    }

    if (DAEMON_ONLY_COMPONENTS.has(node.component) && envelope.generatedBy !== 'daemon') {
      errors.push({
        code: 'UNAUTHORIZED_GOVERNANCE_CARD',
        path,
        message: `Component "${node.component}" is restricted to daemon-authored surfaces (got generatedBy="${String(envelope.generatedBy)}").`,
      });
      return null;
    }

    if (!(node.component in CATALOG_SCHEMAS)) {
      errors.push({
        code: 'UNKNOWN_COMPONENT',
        path,
        message: `Component "${node.component}" is not registered in the locked Workfront Spectrum catalog.`,
      });
      return null;
    }

    const componentName = node.component as CatalogComponentName;
    const rawProps = node.props ?? {};

    // Check for remote image URL injection anywhere in props before parsing.
    const imageViolations = findBlockedImageProps(rawProps, `${path}.props`);
    if (imageViolations.length > 0) {
      for (const violationPath of imageViolations) {
        errors.push({
          code: 'BLOCKED_REMOTE_IMAGE',
          path: violationPath,
          message: `Blocked arbitrary remote/data image URL at ${violationPath}.`,
        });
      }
      return null;
    }

    const sanitizedRawProps = sanitizeLinksInValue(
      rawProps,
      allowedOrigins,
      `${path}.props`,
      warnings,
    );

    const schema = CATALOG_SCHEMAS[componentName];
    const parsed = schema.safeParse(sanitizedRawProps);
    if (!parsed.success) {
      errors.push({
        code: 'SCHEMA_VALIDATION_FAILED',
        path: `${path}.props`,
        message: parsed.error.issues
          .map((i) => `${i.path.join('.') || 'props'}: ${i.message}`)
          .join('; '),
      });
      return null;
    }

    const children: ValidatedSurfaceNode[] = [];
    if (Array.isArray(node.children)) {
      for (let i = 0; i < node.children.length; i += 1) {
        const child = node.children[i];
        if (!child) continue;
        const validatedChild = visit(child, depth + 1, `${path}.children[${i}]`);
        if (validatedChild) {
          children.push(validatedChild);
        }
      }
    }

    return {
      id: node.id,
      component: componentName,
      props: parsed.data as Record<string, unknown>,
      children,
    };
  };

  const root = visit(envelope.root, 1, 'root');
  return {
    valid: errors.length === 0 && root !== null,
    surfaceId: envelope.surfaceId,
    root: errors.length === 0 ? root : null,
    nodeCount,
    maxDepthSeen,
    errors,
    warnings,
  };
}

/**
 * Normalizes any outbound A2UI action dispatch so `sendDataModel` is strictly
 * FALSE by default (preventing surface data exfiltration back to the LLM).
 */
export function buildSafeActionDispatch(input: {
  surfaceId: string;
  componentId: string;
  actionName: string;
  context?: Record<string, unknown>;
  requestedSendDataModel?: boolean;
  nonce?: string;
  paramsSha256?: string;
}): A2UIActionDispatch {
  return {
    surfaceId: input.surfaceId,
    componentId: input.componentId,
    actionName: input.actionName,
    context: input.context ?? {},
    sendDataModel: resolveSendDataModel(input.actionName, input.requestedSendDataModel),
    nonce: input.nonce,
    paramsSha256: input.paramsSha256,
  };
}

function makeCatalogEntry(
  name: CatalogComponentName,
  renderer: React.FC<Record<string, unknown>>,
): ReactCatalogComponent {
  const api: ComponentApi = {
    name,
    schema: CATALOG_SCHEMAS[name],
  };
  const Wrapper: React.FC<{ context: ComponentContext }> = ({ context }) => {
    const rawProps =
      (context.componentModel?.properties as Record<string, unknown> | undefined) ?? {};
    const parsed = CATALOG_SCHEMAS[name].safeParse(rawProps);
    if (!parsed.success) {
      return null;
    }
    return React.createElement(renderer, parsed.data as Record<string, unknown>);
  };
  return createBinderlessComponentImplementation(api, Wrapper);
}

const StackComponent: React.FC<{ gap?: string; direction?: string; children?: React.ReactNode }> = ({
  gap = 'md',
  direction = 'column',
  children,
}) =>
  React.createElement(
    'div',
    { className: `wf-stack wf-stack--${direction} wf-gap--${gap}` },
    children,
  );

const GridComponent: React.FC<{ columns?: number; gap?: string; children?: React.ReactNode }> = ({
  columns = 2,
  gap = 'md',
  children,
}) =>
  React.createElement(
    'div',
    {
      className: `wf-grid wf-gap--${gap}`,
      style: { '--wf-grid-cols': String(columns) } as React.CSSProperties,
    },
    children,
  );

/**
 * Genuine @a2ui/web_core Catalog instance registering all 12 locked Adobe Workfront /
 * Spectrum components + safe layout primitives. Zero remote Image/HTML primitives exist.
 */
export const WORKFRONT_A2UI_CATALOG = new Catalog<ReactCatalogComponent>(
  WORKFRONT_CATALOG_ID,
  A2UI_PINNED_VERSIONS.protocol,
  [
    makeCatalogEntry('WorkfrontSummaryBar', WorkfrontSummaryBar as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('WorkfrontProjectCard', WorkfrontProjectCard as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('WorkfrontWorkList', WorkfrontWorkList as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('WorkfrontTimeline', WorkfrontTimeline as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('WorkfrontApprovalCard', WorkfrontApprovalCard as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('StatusBadge', StatusBadge as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('ConditionLight', ConditionLight as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('ActionApprovalCard', ActionApprovalCard as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('EscalationConsentCard', EscalationConsentCard as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('DeepAgentTraceCard', DeepAgentTraceCard as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('DatasetDiffCard', DatasetDiffCard as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('WorkIQContextCard', WorkIQContextCard as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('Stack', StackComponent as unknown as React.FC<Record<string, unknown>>),
    makeCatalogEntry('Grid', GridComponent as unknown as React.FC<Record<string, unknown>>),
  ],
);

/**
 * Creates a @a2ui/web_core SurfaceModel bound strictly to the locked Workfront catalog.
 * Default action security policy sets `sendDataModel: false`.
 */
export function createWorkfrontSurfaceModel(
  surfaceId: string,
): SurfaceModel<ReactCatalogComponent> {
  return new SurfaceModel<ReactCatalogComponent>(surfaceId, WORKFRONT_A2UI_CATALOG, {});
}

export { WORKFRONT_CATALOG_COMPONENT_NAMES };
export {
  ConditionLight,
  StatusBadge,
  WorkfrontSummaryBar,
  WorkfrontProjectCard,
  WorkfrontWorkList,
  WorkfrontTimeline,
  WorkfrontApprovalCard,
  ActionApprovalCard,
  EscalationConsentCard,
  DeepAgentTraceCard,
  DatasetDiffCard,
  WorkIQContextCard,
  StackComponent,
  GridComponent,
};
