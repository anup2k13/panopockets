import React from 'react';

interface IconProps {
  className?: string;
  size?: number;
}

/**
 * Local inline SVG icons (zero remote icon/image fetches).
 * All decorative icons set aria-hidden="true" so surrounding visible text
 * or accessible button labels carry the semantic meaning without duplication.
 */
export const OnTargetIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg
    className={className}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    fill="none"
    aria-hidden="true"
  >
    <circle cx="8" cy="8" r="6.5" fill="currentColor" fillOpacity="0.18" stroke="currentColor" strokeWidth="1.5" />
    <path d="M5.2 8.2L7.1 10.1L10.9 6.1" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export const AtRiskIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg
    className={className}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    fill="none"
    aria-hidden="true"
  >
    <path
      d="M8 1.8L14.6 13.5H1.4L8 1.8Z"
      fill="currentColor"
      fillOpacity="0.18"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinejoin="round"
    />
    <path d="M8 6.1V9.5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
    <circle cx="8" cy="11.6" r="0.9" fill="currentColor" />
  </svg>
);

export const InTroubleIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg
    className={className}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    fill="none"
    aria-hidden="true"
  >
    <polygon
      points="5.2,1.5 10.8,1.5 14.5,5.2 14.5,10.8 10.8,14.5 5.2,14.5 1.5,10.8 1.5,5.2"
      fill="currentColor"
      fillOpacity="0.18"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinejoin="round"
    />
    <path d="M5.8 5.8L10.2 10.2M10.2 5.8L5.8 10.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
  </svg>
);

export const ShieldIcon: React.FC<IconProps> = ({ className, size = 16 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path
      d="M8 1.5L13.5 3.6V7.7C13.5 11.1 11.2 13.5 8 14.6C4.8 13.5 2.5 11.1 2.5 7.7V3.6L8 1.5Z"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinejoin="round"
    />
    <path d="M5.6 8.1L7.2 9.7L10.5 6.4" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export const BellIcon: React.FC<IconProps> = ({ className, size = 16 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path
      d="M8 2C5.8 2 4 3.8 4 6V9.2L2.7 11.2C2.4 11.6 2.7 12.2 3.2 12.2H12.8C13.3 12.2 13.6 11.6 13.3 11.2L12 9.2V6C12 3.8 10.2 2 8 2Z"
      stroke="currentColor"
      strokeWidth="1.35"
      strokeLinejoin="round"
    />
    <path d="M6.4 12.4C6.6 13.3 7.2 13.9 8 13.9C8.8 13.9 9.4 13.3 9.6 12.4" stroke="currentColor" strokeWidth="1.35" strokeLinecap="round" />
  </svg>
);

export const FolderIcon: React.FC<IconProps> = ({ className, size = 15 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path
      d="M2 4.2C2 3.5 2.5 3 3.2 3H6.1L7.5 4.5H12.8C13.5 4.5 14 5 14 5.7V11.8C14 12.5 13.5 13 12.8 13H3.2C2.5 13 2 12.5 2 11.8V4.2Z"
      stroke="currentColor"
      strokeWidth="1.35"
      strokeLinejoin="round"
    />
  </svg>
);

export const PaperclipIcon: React.FC<IconProps> = ({ className, size = 15 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path
      d="M11.6 5.2L6.6 10.2C5.8 11 4.5 11 3.7 10.2C2.9 9.4 2.9 8.1 3.7 7.3L9.3 1.7C10.5 0.5 12.4 0.5 13.6 1.7C14.8 2.9 14.8 4.8 13.6 6L7.6 12C5.9 13.7 3.2 13.7 1.5 12"
      stroke="currentColor"
      strokeWidth="1.35"
      strokeLinecap="round"
    />
  </svg>
);

export const RefreshIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path d="M13.2 8A5.2 5.2 0 1 1 11.7 4.3" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
    <path d="M11.9 1.8V4.6H9.1" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export const LockIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <rect x="3.2" y="7" width="9.6" height="7" rx="1.6" stroke="currentColor" strokeWidth="1.4" />
    <path d="M5.4 7V5C5.4 3.6 6.6 2.4 8 2.4C9.4 2.4 10.6 3.6 10.6 5V7" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
  </svg>
);

export const WarningIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path d="M8 2L14.2 13H1.8L8 2Z" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
    <path d="M8 6.2V9.3M8 11.2V11.4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
  </svg>
);

export const SortIcon: React.FC<IconProps> = ({ className, size = 12 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 12 12" fill="none" aria-hidden="true">
    <path className="wf-sort-asc" d="M3.5 4.8L6 2.3L8.5 4.8" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
    <path className="wf-sort-desc" d="M3.5 7.2L6 9.7L8.5 7.2" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export const CheckIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path d="M3.2 8.4L6.5 11.7L12.8 4.8" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export const CloseIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path d="M4 4L12 12M12 4L4 12" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
  </svg>
);

export const PlusIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path d="M8 3V13M3 8H13" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
  </svg>
);

export const SendIcon: React.FC<IconProps> = ({ className, size = 15 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path d="M2 8L14 2L11 14L8 9.2L2 8Z" stroke="currentColor" strokeWidth="1.35" strokeLinejoin="round" />
  </svg>
);

export const ChevronIcon: React.FC<IconProps> = ({ className, size = 14 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path d="M6 3.5L10.5 8L6 12.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export const ExternalLinkIcon: React.FC<IconProps> = ({ className, size = 12 }) => (
  <svg className={className} width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path d="M9.5 2.5H13.5V6.5M13.5 2.5L7.5 8.5M12.5 9.5V12.5C12.5 13.1 12.1 13.5 11.5 13.5H3.5C2.9 13.5 2.5 13.1 2.5 12.5V4.5C2.5 3.9 2.9 3.5 3.5 3.5H6.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);
