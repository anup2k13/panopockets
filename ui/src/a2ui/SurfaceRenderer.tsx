import React, { useMemo } from 'react';
import type {
  A2UIActionDispatch,
  A2UISurfaceEnvelope,
  ActionApprovalDecision,
  EscalationConsentDecision,
} from '../lib/types';
import {
  ActionApprovalCard,
  ConditionLight,
  DatasetDiffCard,
  DeepAgentTraceCard,
  EscalationConsentCard,
  GridComponent,
  StackComponent,
  StatusBadge,
  WorkIQContextCard,
  WorkfrontApprovalCard,
  WorkfrontProjectCard,
  WorkfrontSummaryBar,
  WorkfrontTimeline,
  WorkfrontWorkList,
  buildSafeActionDispatch,
  validateSurfaceEnvelope,
  type ValidatedSurfaceNode,
} from './catalog';
import type {
  ActionApprovalCardProps,
  ConditionLightProps,
  DatasetDiffCardProps,
  DeepAgentTraceCardProps,
  EscalationConsentCardProps,
  StatusBadgeProps,
  WorkIQContextCardProps,
  WorkfrontApprovalCardProps,
  WorkfrontProjectCardProps,
  WorkfrontSummaryBarProps,
  WorkfrontTimelineProps,
  WorkfrontWorkListProps,
} from './schemas';
import { WarningIcon } from './icons';

export interface SurfaceRendererProps {
  envelope: A2UISurfaceEnvelope;
  allowedLinkOrigins?: readonly string[];
  onAction?: (dispatch: A2UIActionDispatch) => void | Promise<void>;
  onActionDecision?: (decision: ActionApprovalDecision) => void | Promise<void>;
  onEscalationConsent?: (decision: EscalationConsentDecision) => void | Promise<void>;
  onCancelEscalation?: (runId: string) => void | Promise<void>;
}

/**
 * Validating A2UI Surface renderer.
 * Every envelope (local daemon OR remote Main DeepAgent) passes strict Zod,
 * depth/count, remote-image, and link-origin checks before rendering.
 */
export const WorkfrontSurfaceRenderer: React.FC<SurfaceRendererProps> = ({
  envelope,
  allowedLinkOrigins,
  onAction,
  onActionDecision,
  onEscalationConsent,
  onCancelEscalation,
}) => {
  const validation = useMemo(
    () => validateSurfaceEnvelope(envelope, { allowedLinkOrigins }),
    [envelope, allowedLinkOrigins],
  );

  if (!validation.valid || !validation.root) {
    return (
      <div className="wf-card wf-surface-blocked" role="alert">
        <div className="wf-surface-blocked__head">
          <WarningIcon size={16} />
          <strong>Surface Blocked by Security Policy</strong>
        </div>
        <p className="wf-meta-caption">
          Surface <code>{validation.surfaceId}</code> failed catalog validation and was not rendered.
        </p>
        <ul className="wf-error-list">
          {validation.errors.map((err, idx) => (
            <li key={idx}>
              <span className="wf-mono">[{err.code}]</span> {err.path}: {err.message}
            </li>
          ))}
        </ul>
      </div>
    );
  }

  const renderNode = (node: ValidatedSurfaceNode): React.ReactNode => {
    const emitAction = (actionName: string, context: Record<string, unknown>) => {
      if (!onAction) return;
      void onAction(
        buildSafeActionDispatch({
          surfaceId: validation.surfaceId,
          componentId: node.id,
          actionName,
          context,
          requestedSendDataModel: false,
        }),
      );
    };

    switch (node.component) {
      case 'Stack':
        return (
          <StackComponent
            key={node.id}
            gap={node.props.gap as string | undefined}
            direction={node.props.direction as string | undefined}
          >
            {node.children.map(renderNode)}
          </StackComponent>
        );
      case 'Grid':
        return (
          <GridComponent
            key={node.id}
            columns={node.props.columns as number | undefined}
            gap={node.props.gap as string | undefined}
          >
            {node.children.map(renderNode)}
          </GridComponent>
        );
      case 'WorkfrontSummaryBar':
        return (
          <WorkfrontSummaryBar
            key={node.id}
            {...(node.props as unknown as WorkfrontSummaryBarProps)}
            onAction={emitAction}
          />
        );
      case 'WorkfrontProjectCard':
        return (
          <WorkfrontProjectCard
            key={node.id}
            {...(node.props as unknown as WorkfrontProjectCardProps)}
            allowedLinkOrigins={allowedLinkOrigins}
            onAction={emitAction}
          />
        );
      case 'WorkfrontWorkList':
        return (
          <WorkfrontWorkList
            key={node.id}
            {...(node.props as unknown as WorkfrontWorkListProps)}
            allowedLinkOrigins={allowedLinkOrigins}
            onAction={emitAction}
          />
        );
      case 'WorkfrontTimeline':
        return (
          <WorkfrontTimeline
            key={node.id}
            {...(node.props as unknown as WorkfrontTimelineProps)}
          />
        );
      case 'WorkfrontApprovalCard':
        return (
          <WorkfrontApprovalCard
            key={node.id}
            {...(node.props as unknown as WorkfrontApprovalCardProps)}
            allowedLinkOrigins={allowedLinkOrigins}
          />
        );
      case 'StatusBadge':
        return (
          <StatusBadge
            key={node.id}
            {...(node.props as unknown as StatusBadgeProps)}
          />
        );
      case 'ConditionLight':
        return (
          <ConditionLight
            key={node.id}
            {...(node.props as unknown as ConditionLightProps)}
          />
        );
      case 'ActionApprovalCard':
        return (
          <ActionApprovalCard
            key={node.id}
            {...(node.props as unknown as ActionApprovalCardProps)}
            onDecision={onActionDecision}
          />
        );
      case 'EscalationConsentCard':
        return (
          <EscalationConsentCard
            key={node.id}
            {...(node.props as unknown as EscalationConsentCardProps)}
            onConsent={onEscalationConsent}
          />
        );
      case 'DeepAgentTraceCard':
        return (
          <DeepAgentTraceCard
            key={node.id}
            {...(node.props as unknown as DeepAgentTraceCardProps)}
            allowedLinkOrigins={allowedLinkOrigins}
            onCancel={onCancelEscalation}
          />
        );
      case 'DatasetDiffCard':
        return (
          <DatasetDiffCard
            key={node.id}
            {...(node.props as unknown as DatasetDiffCardProps)}
          />
        );
      case 'WorkIQContextCard':
        return (
          <WorkIQContextCard
            key={node.id}
            {...(node.props as unknown as WorkIQContextCardProps)}
            allowedLinkOrigins={allowedLinkOrigins}
          />
        );
      default:
        return null;
    }
  };

  return (
    <div
      className="wf-surface"
      data-surface-id={validation.surfaceId}
      data-generated-by={envelope.generatedBy}
    >
      {validation.warnings.length > 0 && (
        <p className="wf-alert-inline wf-alert-inline--warning wf-surface-warning">
          <WarningIcon size={13} />
          <span>
            {validation.warnings.length} non-allowlisted link
            {validation.warnings.length === 1 ? ' was' : 's were'} stripped by security policy.
          </span>
        </p>
      )}
      {renderNode(validation.root)}
    </div>
  );
};
