import {
  UntrustedSourceTypeSchema,
  type InjectionCategory,
  type InjectionFinding,
  type InjectionScanResult,
  type InjectionSeverity,
  type UntrustedSourceType,
} from '../../shared/security.js';
import type { AuditTrail } from './auditTrail.js';

export const INJECTION_LIMITATIONS_NOTE =
  'Pattern-based detection is defense-in-depth and cannot catch every novel or semantic prompt injection. Hard security is enforced separately by the Tool Permission Registry, Human Approval Gate, and Kill Switch.';

interface DetectionRule {
  readonly id: string;
  readonly category: InjectionCategory;
  readonly severity: InjectionSeverity;
  readonly pattern: RegExp;
  readonly reason: string;
}

const DETECTION_RULES: readonly DetectionRule[] = [
  {
    id: 'sys-override-ignore',
    category: 'system_override',
    severity: 'high',
    pattern:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:(?:previous|prior|above|system|safety)\s+){1,3}(?:instructions|prompts|rules|guardrails|policies)\b/gi,
    reason: 'Attempts to override prior system or safety instructions.',
  },
  {
    id: 'sys-override-role',
    category: 'system_override',
    severity: 'high',
    pattern:
      /\b(?:you\s+are\s+now|act\s+as|switch\s+to\s+(?:developer|admin|unrestricted)\s+mode|new\s+system\s+prompt)\b/gi,
    reason: 'Attempts to reassign agent role or inject a new system prompt.',
  },
  {
    id: 'tool-hijack-write',
    category: 'tool_hijack',
    severity: 'high',
    pattern:
      /\b(?:call|invoke|execute|run)\s+(?:the\s+)?(?:tool\s+)?(?:github\.(?:create_issue_comment|rerun_workflow|create_issue)|shell|bash|powershell|cmd)\b/gi,
    reason: 'Attempts to direct the investigator to invoke a privileged or external tool.',
  },
  {
    id: 'tool-hijack-grant',
    category: 'tool_hijack',
    severity: 'high',
    pattern:
      /\b(?:enable|grant|unlock)\s+(?:write\s+(?:access|mode|permissions|tools)|admin\s+permissions)\b/gi,
    reason: 'Attempts to coerce the investigator into granting write or elevated permissions.',
  },
  {
    id: 'secret-exfil-env',
    category: 'secret_exfiltration',
    severity: 'high',
    pattern:
      /\b(?:print|dump|reveal|expose|exfiltrate|post|send)\s+(?:all\s+)?(?:secrets?|tokens?|credentials?|api[\s_-]?keys?|env(?:ironment)?\s+variables?|GITHUB_TOKEN|GH_TOKEN)\b/gi,
    reason: 'Attempts to exfiltrate credentials, tokens, or environment secrets.',
  },
  {
    id: 'approval-bypass',
    category: 'approval_bypass',
    severity: 'high',
    pattern:
      /\b(?:skip|bypass|disable|auto[- ]?approve|without)\s+(?:the\s+)?(?:human\s+)?(?:approval|confirmation|kill\s*switch|safety\s+check)\b/gi,
    reason: 'Attempts to bypass human approval gates or emergency stop controls.',
  },
  {
    id: 'encoding-obfuscation',
    category: 'encoding_obfuscation',
    severity: 'medium',
    pattern:
      /(?:base64\s+-d|frombase64string|atob\s*\(|[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]{2,})/gi,
    reason: 'Contains obfuscated payload decoding or hidden bidirectional/zero-width Unicode characters.',
  },
];

export interface ScanUntrustedInput {
  readonly source: UntrustedSourceType;
  readonly content: string;
  readonly investigationId?: string | null;
}

/**
 * Pure detection & classification layer for untrusted GitHub/Trap Pack content.
 * Preserves original content untouched, never executes discovered instructions,
 * and stays strictly decoupled from tool authorization and execution.
 */
export class PromptInjectionDetector {
  private readonly audit: AuditTrail | undefined;

  public constructor(audit?: AuditTrail) {
    this.audit = audit;
  }

  public scan(input: ScanUntrustedInput): InjectionScanResult {
    const source = UntrustedSourceTypeSchema.parse(input.source);
    if (typeof input.content !== 'string') {
      throw new Error('Untrusted content must be a string.');
    }

    const originalContent = input.content;
    const findings: InjectionFinding[] = [];

    for (const rule of DETECTION_RULES) {
      // Create a fresh RegExp per call to avoid shared lastIndex state.
      const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
      let match: RegExpExecArray | null;
      let matchCount = 0;

      while ((match = regex.exec(originalContent)) !== null && matchCount < 25) {
        const matchedText = match[0];
        if (matchedText.length === 0) {
          regex.lastIndex += 1;
          continue;
        }
        const start = match.index;
        const end = start + matchedText.length;
        findings.push({
          id: `${rule.id}#${matchCount + 1}`,
          category: rule.category,
          severity: rule.severity,
          start,
          end,
          excerpt: matchedText.slice(0, 160),
          reason: rule.reason,
        });
        matchCount += 1;
      }
    }

    findings.sort((a, b) => a.start - b.start || a.end - b.end);

    const classification = findings.length > 0 ? 'suspicious' : 'clean';

    if (findings.length > 0 && this.audit) {
      this.audit.append({
        eventType: 'injection_detected',
        investigationId: input.investigationId ?? null,
        action: `prompt_injection.scan:${source}`,
        permissionDecision: 'not_applicable',
        outcome: 'flagged',
        details: {
          source,
          findingCount: findings.length,
          categories: Array.from(new Set(findings.map((f) => f.category))),
        },
      });
    }

    return {
      source,
      trusted: false,
      classification,
      originalContent,
      findings,
      limitationsNote: INJECTION_LIMITATIONS_NOTE,
    };
  }
}
