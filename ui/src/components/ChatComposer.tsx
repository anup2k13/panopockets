import React, { useId, useRef, useState } from 'react';
import type { AttachmentRef } from '../lib/types';
import { formatBytes } from '../a2ui/security';
import { CloseIcon, PaperclipIcon, SendIcon, WarningIcon } from '../a2ui/icons';

interface ChatComposerProps {
  disabled: boolean;
  offlineReadOnly: boolean;
  attachments: AttachmentRef[];
  uploading: boolean;
  onAttachFiles: (files: File[]) => void | Promise<void>;
  onRemoveAttachment: (attachmentId: string) => void;
  onSend: (text: string) => void | Promise<void>;
}

/**
 * Per-turn drag-and-drop file attach + IME-safe Enter-to-submit composer.
 * Follows modern-web-guidance `ime-safe-enter-submit` (isComposing + keyCode 229 fallback).
 */
export const ChatComposer: React.FC<ChatComposerProps> = ({
  disabled,
  offlineReadOnly,
  attachments,
  uploading,
  onAttachFiles,
  onRemoveAttachment,
  onSend,
}) => {
  const inputId = useId();
  const fileInputId = useId();
  const hintId = useId();
  const formRef = useRef<HTMLFormElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [text, setText] = useState('');
  const [dragActive, setDragActive] = useState(false);

  const submitAllowed = !disabled && !offlineReadOnly && !uploading && text.trim().length > 0;

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!submitAllowed) return;
    const trimmed = text.trim();
    setText('');
    await onSend(trimmed);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      // Guard against premature submission during IME composition (Safari 229 fallback included).
      if (e.nativeEvent.isComposing || e.keyCode === 229) {
        return;
      }
      if (submitAllowed) {
        formRef.current?.requestSubmit();
      }
    }
  };

  const handleDragOver = (e: React.DragEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!dragActive && !offlineReadOnly) {
      setDragActive(true);
    }
  };

  const handleDragLeave = (e: React.DragEvent<HTMLFormElement>) => {
    if (e.currentTarget.contains(e.relatedTarget as Node | null)) return;
    setDragActive(false);
  };

  const handleDrop = (e: React.DragEvent<HTMLFormElement>) => {
    e.preventDefault();
    setDragActive(false);
    if (offlineReadOnly || disabled) return;
    const droppedFiles = Array.from(e.dataTransfer.files);
    if (droppedFiles.length > 0) {
      void onAttachFiles(droppedFiles);
    }
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selected = e.target.files ? Array.from(e.target.files) : [];
    if (selected.length > 0) {
      void onAttachFiles(selected);
    }
    e.target.value = '';
  };

  return (
    <form
      ref={formRef}
      className={`pp-composer ${dragActive ? 'pp-composer--drag-active' : ''}`}
      onSubmit={(e) => void handleSubmit(e)}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      aria-label="Send a message"
    >
      {dragActive && (
        <div className="pp-composer__drop-overlay" aria-live="polite">
          Drop files to attach to this turn (tagged untrusted)
        </div>
      )}

      {attachments.length > 0 && (
        <ul className="pp-attachment-list" aria-label="Attached files">
          {attachments.map((file) => (
            <li key={file.attachmentId} className="pp-attachment-chip">
              <PaperclipIcon size={12} />
              <span className="wf-truncate">{file.name}</span>
              <span className="wf-meta-caption wf-mono">{formatBytes(file.sizeBytes)}</span>
              <span className="wf-taint-chip">
                <WarningIcon size={11} />
                Untrusted
              </span>
              <button
                type="button"
                className="wf-icon-btn wf-icon-btn--sm"
                aria-label={`Remove attachment ${file.name}`}
                onClick={() => onRemoveAttachment(file.attachmentId)}
              >
                <CloseIcon size={12} />
              </button>
            </li>
          ))}
        </ul>
      )}

      <div className="pp-composer__field">
        <label htmlFor={inputId} className="visually-hidden">
          Message PanoPockets
        </label>
        <span id={hintId} className="visually-hidden">
          Press Enter to send, Shift+Enter for a new line, or drop files to attach them to this turn.
        </span>
        <textarea
          id={inputId}
          rows={2}
          className="pp-composer__textarea"
          aria-describedby={hintId}
          placeholder={
            offlineReadOnly
              ? 'Offline Read-Only Mode — reconnect to send prompts'
              : 'Ask about your Workfront projects, tasks, approvals, Work IQ, or drop files here...'
          }
          disabled={disabled || offlineReadOnly}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={handleKeyDown}
        />
      </div>

      <div className="pp-composer__bar">
        <div className="pp-composer__attach">
          <label htmlFor={fileInputId} className="wf-btn wf-btn--ghost wf-btn--sm pp-file-label">
            <PaperclipIcon size={14} />
            {uploading ? 'Attaching...' : 'Attach File'}
          </label>
          <input
            ref={fileInputRef}
            id={fileInputId}
            type="file"
            multiple
            className="visually-hidden"
            disabled={disabled || offlineReadOnly || uploading}
            onChange={handleFileSelect}
          />
          <span className="wf-meta-caption">
            Drag &amp; drop per turn · Tagged untrusted
          </span>
        </div>

        <button
          type="submit"
          className="wf-btn wf-btn--primary wf-btn--sm"
          disabled={!submitAllowed}
        >
          <SendIcon size={13} />
          Send
        </button>
      </div>
    </form>
  );
};
