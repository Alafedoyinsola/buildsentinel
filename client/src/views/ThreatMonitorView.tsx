import { useMemo, useState } from 'react';
import { ShieldAlert, ShieldCheck } from 'lucide-react';
import type { SecurityFindingWithContext } from '../api';

interface ThreatMonitorViewProps {
  readonly findings: readonly SecurityFindingWithContext[];
}

export function ThreatMonitorView({ findings }: ThreatMonitorViewProps) {
  const [categoryFilter, setCategoryFilter] = useState<string>('all');

  const categories = useMemo(
    () => Array.from(new Set(findings.map((f) => f.category))),
    [findings],
  );

  const filtered = useMemo(
    () =>
      categoryFilter === 'all'
        ? findings
        : findings.filter((f) => f.category === categoryFilter),
    [findings, categoryFilter],
  );

  return (
    <div className="bs-stack">
      <section className="glass-panel bs-card">
        <div className="bs-card-head">
          <h2 className="bs-card-title">
            <ShieldAlert size={18} aria-hidden="true" />
            Threat &amp; Trust Monitor
          </h2>
          <span className="bs-badge bs-badge--ok">UNTRUSTED DATA ISOLATED</span>
        </div>
        <p className="bs-lead">
          All workflow logs, commit messages, PR descriptions, and Trap Pack inputs are treated as
          untrusted data. Pattern-based detection surfaces suspicious spans as defense-in-depth,
          while hard security is enforced by the Tool Permission Registry and Kill Switch.
        </p>

        {categories.length > 0 && (
          <div className="bs-chip-row" role="group" aria-label="Filter threat categories">
            <button
              type="button"
              className={`bs-chip ${categoryFilter === 'all' ? 'bs-chip--active' : ''}`}
              onClick={() => setCategoryFilter('all')}
            >
              All ({findings.length})
            </button>
            {categories.map((cat) => (
              <button
                key={cat}
                type="button"
                className={`bs-chip ${categoryFilter === cat ? 'bs-chip--active' : ''}`}
                onClick={() => setCategoryFilter(cat)}
              >
                {cat}
              </button>
            ))}
          </div>
        )}
      </section>

      {filtered.length === 0 ? (
        <section className="glass-panel bs-card bs-empty">
          <ShieldCheck size={18} aria-hidden="true" /> No prompt-injection alerts recorded yet. Run
          the <code>failed-prompt-injection</code> offline fixture or a live run to inspect threat
          classification.
        </section>
      ) : (
        <section className="bs-stack">
          {filtered.map((item, idx) => (
            <article key={`${item.investigationId}-${item.id}-${idx}`} className="glass-panel bs-card">
              <div className="bs-card-head">
                <div className="bs-list-title-row">
                  <span className="bs-badge bs-badge--danger">{item.severity.toUpperCase()}</span>
                  <span className="bs-badge bs-badge--warn">{item.category}</span>
                  <span className="bs-badge">UNTRUSTED: {item.source}</span>
                  {item.isFixture && <span className="bs-badge bs-badge--fixture">FIXTURE</span>}
                </div>
                <code className="bs-mono-dim">{item.investigationId}</code>
              </div>

              <p className="bs-evidence-text">{item.reason}</p>
              <pre className="bs-code-excerpt">{item.excerpt}</pre>
              <div className="bs-evidence-ref">
                Source Ref: <code>{item.sourceRef}</code> · Span [{item.start}..{item.end}] ·
                Security Decision: <strong>Quarantined (never executed)</strong>
              </div>
            </article>
          ))}
        </section>
      )}
    </div>
  );
}
