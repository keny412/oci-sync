// SPDX-License-Identifier: Apache-2.0

import type { S } from './api'

export type Level = S['RiskLevel']

export function level(score: number, p: Pick<S['Policy'], 'mediumFrom' | 'highFrom' | 'criticalFrom'>): Level {
  return score >= p.criticalFrom ? 'critical' : score >= p.highFrom ? 'high' : score >= p.mediumFrom ? 'medium' : 'low'
}

/** The longest an acceptance of this level may last; 0 means it cannot be accepted. */
export function maxMonths(l: Level, p: S['Policy']): number {
  return { low: p.maxMonthsLow, medium: p.maxMonthsMedium, high: p.maxMonthsHigh, critical: 0 }[l]
}

export const words: Record<string, string> = {
  pending: 'Pending validation', pending_second: 'Needs a second risk manager', validated: 'Validated', rejected: 'Rejected', expired: 'Expired',
  superseded: 'Replaced', withdrawn: 'Withdrawn', internet: 'Internet-facing', internal: 'Internal', isolated: 'Isolated',
  accept: 'Accept', mitigate: 'Mitigate and accept', until_fix: 'Accept until fix', owner: 'Project owner', developer: 'Developer', read_only: 'Read-only',
  platform_admin: 'Platform admin', auditor: 'Auditor', staged: 'Staged', active: 'Active', verify_only: 'Verify only',
  vault: 'Vault transit', pkcs11: 'HSM (PKCS#11)', awskms: 'AWS KMS', azurekv: 'Azure Key Vault',
  cosign_key: 'Cosign public key', cosign_keyless: 'Cosign keyless', notation: 'Notation CA certificate', required: 'Required', audit: 'Audit',
  anonymous: 'Anonymous', basic: 'Username and password', token: 'Token', ecr: 'AWS ECR IAM role', gcp: 'GCP service account',
  oci: 'OCI registry', helm: 'Helm repository', schedule: 'Schedule', manual: 'Manual', risk: 'Risk validated',
  new: 'New', worse: 'More severe now', needs_second: 'Needs a second validation', pushed: 'Pushed', not_pushed: 'Not pushed', blocked: 'Blocked',
  incomplete: 'Incomplete', untrusted: 'Untrusted', failed: 'Failed', passed: 'Passed', unsupported: 'Unsupported', queued: 'Queued', running: 'Running',
  resolved: 'Resolved', processing: 'Processing', done: 'Done', submitted: 'Submitted',
}

export function word(s: string): string { return words[s] ?? s }
