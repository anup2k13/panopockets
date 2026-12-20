/**
 * A2UI surface security guards (PLAN.md §9.1):
 * - sendDataModel is FALSE by default (explicit allowlist only)
 * - Zero arbitrary remote Image URLs (blocks GET-based exfiltration pixels)
 * - Strict link origin allowlist (only approved Workfront / SharePoint origins)
 * - Component tree depth and total node count caps
 */

export const MAX_SURFACE_DEPTH = 10;
export const MAX_SURFACE_NODE_COUNT = 250;

export const DEFAULT_ALLOWED_LINK_ORIGINS: readonly string[] = [
  'https://experience.adobe.com',
  'https://workfront.acme-synth.example',
  'https://acme-synth.sharepoint.com',
];

/**
 * Explicitly disabled by default: NO A2UI action can send the full surface
 * dataModel back to the LLM unless an admin-approved allowlist explicitly opts in.
 */
export const ALLOWED_SEND_DATA_MODEL_ACTIONS: ReadonlySet<string> = new Set();

export const BLOCKED_COMPONENT_TYPES: ReadonlySet<string> = new Set([
  'Image',
  'img',
  'Video',
  'Audio',
  'Iframe',
  'Script',
  'WebView',
  'RawHtml',
  'Html',
]);

/**
 * Returns a normalized URL string ONLY if it uses HTTPS and its exact origin
 * matches the active allowlist. Returns null for any blocked/invalid/foreign URL.
 */
export function sanitizeAllowedLinkUrl(
  rawUrl: unknown,
  allowedOrigins: readonly string[] = DEFAULT_ALLOWED_LINK_ORIGINS,
): string | null {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    return null;
  }
  const trimmed = rawUrl.trim();
  // Explicitly reject dangerous schemes immediately.
  if (/^(javascript|data|vbscript|file|blob|ftp):/i.test(trimmed)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:') {
    return null;
  }
  if (parsed.username || parsed.password) {
    return null;
  }
  const normalizedAllowed = new Set(
    allowedOrigins
      .map((origin) => {
        try {
          const u = new URL(origin);
          return u.protocol === 'https:' ? u.origin.toLowerCase() : null;
        } catch {
          return null;
        }
      })
      .filter((v): v is string => v !== null),
  );

  if (!normalizedAllowed.has(parsed.origin.toLowerCase())) {
    return null;
  }
  return parsed.toString();
}

/**
 * Blocks ALL arbitrary remote image/URL values (http, https, data:, svg data URI, etc.).
 * Only allows safe local avatar initials (1-3 uppercase letters) or empty.
 */
export function isRemoteImageReference(value: unknown): boolean {
  if (typeof value !== 'string') {
    return false;
  }
  const v = value.trim();
  if (!v) return false;
  return /^(https?:|data:|blob:|file:|\/\/|\/)/i.test(v) || /\.(png|jpe?g|gif|webp|svg|bmp|ico)(\?|#|$)/i.test(v);
}

/**
 * Recursively scans validated/raw props for any remote image URL injected under
 * image-like property names.
 */
const IMAGE_PROP_KEYS = new Set([
  'src',
  'image',
  'imageUrl',
  'image_url',
  'avatarUrl',
  'avatar_url',
  'iconUrl',
  'icon_url',
  'backgroundImage',
  'background_image',
  'poster',
]);

export function findBlockedImageProps(
  value: unknown,
  path = 'props',
): string[] {
  const violations: string[] = [];
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      violations.push(...findBlockedImageProps(item, `${path}[${idx}]`));
    });
    return violations;
  }
  if (typeof value === 'object' && value !== null) {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (IMAGE_PROP_KEYS.has(k) && typeof v === 'string' && v.trim().length > 0) {
        if (isRemoteImageReference(v)) {
          violations.push(`${path}.${k}`);
          continue;
        }
      }
      if (typeof v === 'string' && /^data:image\//i.test(v.trim())) {
        violations.push(`${path}.${k}`);
        continue;
      }
      violations.push(...findBlockedImageProps(v, `${path}.${k}`));
    }
  }
  return violations;
}

/**
 * Enforces sendDataModel: false by default.
 */
export function resolveSendDataModel(
  actionName: string,
  requested?: boolean,
): boolean {
  if (!requested) {
    return false;
  }
  return ALLOWED_SEND_DATA_MODEL_ACTIONS.has(actionName);
}

/**
 * Extracts safe initials (max 2 characters) for local avatar rendering.
 */
export function safeInitials(name: string): string {
  const cleaned = name.replace(/[^a-zA-Z0-9\s]/g, '').trim();
  if (!cleaned) return '??';
  const parts = cleaned.split(/\s+/).filter(Boolean);
  if (parts.length === 1) {
    return (parts[0] ?? '?').slice(0, 2).toUpperCase();
  }
  return `${(parts[0]?.[0] ?? '')}${(parts[parts.length - 1]?.[0] ?? '')}`.toUpperCase();
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }).format(date);
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(date);
}
