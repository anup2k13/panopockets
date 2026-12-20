import React from 'react';
import type { ConditionCode, ConditionLightProps } from './schemas';
import { AtRiskIcon, InTroubleIcon, OnTargetIcon, WarningIcon } from './icons';

const CONDITION_META: Record<
  ConditionCode,
  { defaultLabel: string; className: string; Icon: React.FC<{ size?: number; className?: string }> }
> = {
  UNKNOWN: { defaultLabel: 'Unknown', className: 'wf-condition--unknown', Icon: WarningIcon },
  ON_TARGET: {
    defaultLabel: 'On Target',
    className: 'wf-condition--on-target',
    Icon: OnTargetIcon,
  },
  AT_RISK: {
    defaultLabel: 'At Risk',
    className: 'wf-condition--at-risk',
    Icon: AtRiskIcon,
  },
  IN_TROUBLE: {
    defaultLabel: 'In Trouble',
    className: 'wf-condition--in-trouble',
    Icon: InTroubleIcon,
  },
};

/**
 * Spectrum ConditionLight primitive: ALWAYS conveys state using
 * color + distinct shape icon + explicit visible text label (never color-only).
 */
export const ConditionLight: React.FC<ConditionLightProps> = ({
  condition,
  label,
  compact = false,
}) => {
  const meta = CONDITION_META[condition];
  const Icon = meta.Icon;
  const visibleLabel = label ?? meta.defaultLabel;

  return (
    <span
      className={`wf-condition ${meta.className} ${compact ? 'wf-condition--compact' : ''}`}
      data-condition={condition}
    >
      <Icon size={compact ? 13 : 14} className="wf-condition__icon" />
      <span className="wf-condition__label">{visibleLabel}</span>
    </span>
  );
};
