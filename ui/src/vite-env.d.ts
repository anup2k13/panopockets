/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly PANO_SANDBOX_BRIDGE?: boolean;
  readonly VITE_SANDBOX_PREVIEW?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
