import { useEffect, useState } from 'react';
import { AlertTriangle, X } from 'lucide-react';

export interface ConfirmDialogProps {
  readonly open: boolean;
  readonly title: string;
  readonly description: string;
  readonly confirmLabel: string;
  readonly tone?: 'danger' | 'primary';
  readonly inputLabel?: string;
  readonly inputPlaceholder?: string;
  readonly expectedValue?: string;
  readonly busy?: boolean;
  readonly onCancel: () => void;
  readonly onConfirm: (inputValue: string) => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  tone = 'primary',
  inputLabel,
  inputPlaceholder,
  expectedValue,
  busy = false,
  onCancel,
  onConfirm,
}: ConfirmDialogProps) {
  const [value, setValue] = useState('');

  useEffect(() => {
    if (open) {
      setValue('');
    }
  }, [open]);

  if (!open) {
    return null;
  }

  const requiresInput = Boolean(inputLabel);
  const inputValid = !requiresInput
    ? true
    : expectedValue
      ? value.trim() === expectedValue
      : value.trim().length > 0;

  return (
    <div
      className="bs-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
    >
      <div className="glass-panel bs-modal bs-modal--sm">
        <div className="bs-modal-head">
          <h2 id="confirm-dialog-title" className="bs-card-title">
            <AlertTriangle size={17} aria-hidden="true" />
            {title}
          </h2>
          <button
            type="button"
            className="bs-icon-btn"
            onClick={onCancel}
            disabled={busy}
            aria-label="Close dialog"
          >
            <X size={16} />
          </button>
        </div>

        <p className="bs-lead">{description}</p>

        {requiresInput && (
          <div className="bs-field">
            <label htmlFor="confirm-dialog-input" className="bs-label">
              {inputLabel}
            </label>
            <input
              id="confirm-dialog-input"
              type="text"
              className="bs-input"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={inputPlaceholder}
              autoFocus
            />
          </div>
        )}

        <div className="bs-modal-actions">
          <button type="button" className="bs-btn" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
          <button
            type="button"
            className={`bs-btn ${tone === 'danger' ? 'bs-btn--danger' : 'bs-btn--primary'}`}
            onClick={() => onConfirm(value.trim())}
            disabled={busy || !inputValid}
          >
            {busy ? 'Processing…' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
