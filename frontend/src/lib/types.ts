export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export interface User {
  id: string;
  email: string;
  name: string;
  role: 'admin' | 'analyst' | 'operator' | 'viewer';
  mustChangePassword?: boolean;
  lastLoginAt?: string;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
  pages?: number;
}

export interface IntegrationStatus {
  state: string;
  message?: string;
  lastCheckedAt?: string;
  lastSuccessAt?: string;
  lastErrorAt?: string;
  lastError?: string;
  latencyMs?: number;
}

export interface Integration {
  key: string;
  name: string;
  category: string;
  description: string;
  capabilities: string[];
  enabled: boolean;
  configured: boolean;
  missing: string[];
  settings: Record<string, unknown>;
  secretSet: Record<string, boolean>;
  fields: Array<{
    key: string;
    label: string;
    type: 'text' | 'password' | 'number' | 'boolean' | 'select' | 'textarea';
    required?: boolean;
    secret?: boolean;
    options?: Array<{ value: string; label: string }>;
    placeholder?: string;
    help?: string;
  }>;
  source: string;
  status: IntegrationStatus;
}

export interface IntegrationHealthRow {
  key: string;
  name: string;
  category: string;
  enabled: boolean;
  configured: boolean;
  state: string;
  message?: string;
  lastCheckedAt?: string;
  lastSuccessAt?: string;
  missing: string[];
}

export interface AlertRow {
  _id: string;
  eventId: string;
  source: string;
  eventType: string;
  severity: Severity;
  level?: number;
  timestamp: string;
  rule?: { id?: string; description?: string; groups?: string[]; mitre?: { ids?: string[]; tactics?: string[]; techniques?: string[] } };
  asset?: { assetId?: string; agentId?: string; hostname?: string; ip?: string };
  observables?: Array<{ type: string; value: string; field?: string }>;
  evidence?: Record<string, unknown>;
  raw?: unknown;
  status: string;
  enrichment?: {
    matches?: Array<{ indicatorId?: string; type?: string; value?: string; source?: string; confidence?: number; tags?: string[] }>;
    externalChecks?: Array<{ provider?: string; indicator?: string; status?: string; summary?: string; checkedAt?: string }>;
    errors?: string[];
    checkedAt?: string;
  };
  workflow?: { provider?: string; executionId?: string; status?: string; error?: string; triggeredAt?: string };
  incidentId?: string;
  ingestion?: { receivedAt?: string; sourceIp?: string; signatureVerified?: boolean; userAgent?: string };
  isTest?: boolean;
  tags?: string[];
  processing?: { attempts?: number; lastError?: string };
  incident?: { _id: string; title: string; status: string; severity: string; responseActions: ResponseAction[] } | null;
}

export interface AlertDetail extends AlertRow {
  incident: { _id: string; title: string; status: string; severity: string; responseActions: ResponseAction[] } | null;
}

export interface ResponseAction {
  _id?: string;
  actionId: string;
  type: string;
  target?: string;
  parameters?: Record<string, unknown>;
  status: string;
  policy?: string;
  requestedBy?: string;
  requestedAt?: string;
  executedAt?: string;
  execution?: { adapter?: string; result?: unknown; error?: string; durationMs?: number };
  verification?: { status?: string; method?: string; checkedAt?: string; details?: unknown };
  approval?: { approvedBy?: string; approvedAt?: string; comment?: string };
}

export interface IncidentRow {
  _id: string;
  title: string;
  description?: string;
  status: string;
  severity: Severity;
  eventTypes?: string[];
  alertCount?: number;
  assets?: string[];
  thehive?: { caseId?: string; caseNumber?: number; url?: string; syncedAt?: string };
  responseActions?: ResponseAction[];
  pendingActions?: number;
  timeline?: Array<{ at?: string; actor?: string; type?: string; message?: string }>;
  decisions?: Array<{ at?: string; actor?: string; decision?: string; rationale?: string }>;
  assignedTo?: string;
  isTest?: boolean;
  tags?: string[];
  createdAt?: string;
  closedAt?: string;
}

export interface IncidentDetail extends IncidentRow {
  alerts: AlertRow[];
  assetDetails: Array<Record<string, unknown>>;
}

export interface AssetRow {
  _id: string;
  assetId: string;
  hostname: string;
  displayName?: string;
  ip?: string;
  criticality: string;
  environment: string;
  scanEnabled?: boolean;
  agent?: { id?: string; status?: string; version?: string; lastKeepAlive?: string };
  os?: { name?: string; version?: string; platform?: string; kernel?: string };
  tags?: string[];
  notes?: string;
  inventory?: Record<string, unknown>;
  lastSeenAt?: string;
  openFindings?: number;
  findings?: FindingRow[];
}

export interface FindingRow {
  _id: string;
  fingerprint: string;
  assetId: string;
  assetHostname?: string;
  source: string;
  category: string;
  title: string;
  description: string;
  severity: Severity;
  cve?: string;
  controlRef?: string;
  benchmark?: string;
  expected?: string;
  observed?: string;
  remediation?: string;
  confidence?: number;
  status: string;
  statusReason?: string;
  firstDetectedAt?: string;
  lastDetectedAt?: string;
  resolvedAt?: string;
  tags?: string[];
  evidence?: Array<{ source?: string; description?: string; observed?: unknown; expected?: unknown; reference?: string; collectedAt?: string }>;
  verification?: { method?: string; lastVerifiedAt?: string; result?: string; details?: unknown };
  aiAnalysisId?: string;
  isTest?: boolean;
  aiAnalysis?: AiAnalysisRow | null;
  remediationProposals?: RemediationProposal[];
}

export interface AssessmentRow {
  _id: string;
  runId: string;
  trigger: string;
  sources: string[];
  status: string;
  startedAt?: string;
  finishedAt?: string;
  durationMs?: number;
  stats?: Record<string, number>;
  assets?: Array<Record<string, unknown>>;
  errors?: string[];
  findings?: FindingRow[];
}

export interface HuntCampaign {
  _id: string;
  runId: string;
  name: string;
  description?: string;
  scenarios: string[];
  status: string;
  startedAt?: string;
  finishedAt?: string;
  stats?: Record<string, number>;
  results?: HuntResult[];
}

export interface HuntResult {
  _id: string;
  campaignId: string;
  scenarioId: string;
  scenarioName?: string;
  title: string;
  description?: string;
  severity: Severity;
  classification?: string;
  status: string;
  eventCount?: number;
  matchedEvents?: unknown[];
  assetHostname?: string;
  sourceIp?: string;
  aiAnalysisId?: string;
  aiAnalysis?: AiAnalysisRow | null;
  createdAt?: string;
}

export interface AiAnalysisRow {
  _id: string;
  scope: string;
  refId: string;
  task: string;
  status: string;
  model?: string;
  provider?: string;
  promptVersion?: string;
  durationMs?: number;
  output?: Record<string, unknown> | null;
  rawOutput?: string;
  safety?: { injectionSignals?: string[]; injectionSuspected?: boolean; truncated?: boolean };
  error?: string;
  createdAt?: string;
}

export interface RemediationProposal {
  _id: string;
  proposalId: string;
  findingId: string;
  assetId: string;
  assetHostname?: string;
  targetHost: string;
  title: string;
  summary?: string;
  script: {
    language: string;
    content: string;
    hash: string;
    purpose?: string;
    targetOs?: string;
    requiredPrivileges?: string;
    preconditions?: string[];
    expectedChanges?: string[];
    risks?: string[];
    validationSteps?: string[];
    rollbackSteps?: string[];
    explanation?: string;
  };
  riskLevel: string;
  validation: {
    status: string;
    passed: boolean;
    checkedAt?: string;
    checks?: Array<{ id?: string; name?: string; severity?: string; passed?: boolean; detail?: string }>;
    blockingIssues?: string[];
    validatorVersion?: string;
  };
  status: string;
  decisions?: Array<{ decision: string; byEmail?: string; at?: string; comment?: string; scriptHash?: string }>;
  approvedAt?: string;
  approvedBy?: string;
  approvedScriptHash?: string;
  verification?: { status?: string; method?: string; checkedAt?: string; details?: unknown };
  createdAt?: string;
  finding?: FindingRow | null;
  executions?: RemediationExecution[];
}

export interface RemediationExecution {
  _id: string;
  executionId: string;
  proposalId: string;
  assetId: string;
  targetHost?: string;
  adapter: string;
  status: string;
  scriptHash: string;
  exitCode?: number;
  stdout?: string;
  stderr?: string;
  error?: string;
  startedAt?: string;
  finishedAt?: string;
  durationMs?: number;
  verification?: { status?: string; checkedAt?: string; details?: unknown; findingResolved?: boolean };
  createdAt?: string;
}

export interface IntelIndicator {
  _id: string;
  indicatorId: string;
  type: string;
  value: string;
  confidence: number;
  confidenceBasis?: string;
  active: boolean;
  firstSeen?: string;
  lastSeen?: string;
  expiresAt?: string;
  tags?: string[];
  sources?: Array<{ source?: string; sourceId?: string; confidence?: number; lastSeen?: string }>;
  reference?: string;
  malwareFamilies?: string[];
  campaigns?: string[];
}

export interface AuditRow {
  _id: string;
  seq: number;
  at: string;
  action: string;
  actor?: { type?: string; userId?: string; email?: string; role?: string; label?: string };
  resource?: { type?: string; id?: string; name?: string };
  outcome: string;
  ip?: string;
  requestId?: string;
  details?: Record<string, unknown>;
  hash?: string;
}

export interface WorkflowExecutionRow {
  _id: string;
  workflowKey: string;
  provider: string;
  executionId?: string;
  status: string;
  trigger?: string;
  relatedType?: string;
  relatedId?: string;
  startedAt?: string;
  finishedAt?: string;
  durationMs?: number;
  error?: string;
  createdAt?: string;
}

export interface DashboardData {
  reactive: {
    alerts24h: number;
    alertsBySeverity: Array<{ severity: string; count: number }>;
    openIncidents: number;
    workflows24h: number;
    recentAlerts: AlertRow[];
  };
  proactive: {
    assets: number;
    agentStatus: Array<{ status: string; count: number }>;
    findingsOpen: number;
    findingsBySeverity: Array<{ severity: string; count: number }>;
    assessments7d: number;
    hunts7d: number;
    openHuntResults: number;
    intelActive: number;
    lastAssessment: { runId: string; status: string; finishedAt?: string; stats?: Record<string, number> } | null;
    lastHunt: { runId: string; status: string; finishedAt?: string; stats?: Record<string, number> } | null;
  };
  remediation: { pendingProposals: number; failedExecutions7d: number; executionEnabled: boolean };
  ai: { analyses7d: number };
  integrations: IntegrationHealthRow[];
  integrationSummary: { total: number; configured: number; connected: number };
  scheduler: { enabled: boolean; running: boolean; jobs?: Array<Record<string, unknown>> };
  worker: { running?: number; processed?: number; failed?: number };
  health: { status: string; uptimeSeconds: number };
  generatedAt: string;
}

// ------------------------------------------------------------------ Decision Desk

export interface DecisionCheck {
  key: string;
  label: string;
  passed: boolean;
  detail?: string;
}

export interface DecisionTimelineEntry {
  at?: string;
  actor?: string;
  type?: string;
  message?: string;
  data?: unknown;
}

export interface InvestigationStep {
  at?: string;
  step: string;
  status: 'ok' | 'partial' | 'failed' | 'skipped' | 'running';
  detail?: string;
}

export interface DecisionIntelResult {
  checkedAt?: string;
  localMatches?: Array<Record<string, unknown>>;
  externalChecks?: Array<{ provider?: string; indicator?: string; status?: string; summary?: string; checkedAt?: string }>;
  errors?: string[];
}

export interface DecisionTheHiveResult {
  status?: string;
  caseId?: string;
  caseNumber?: number;
  url?: string;
  detail?: string;
  error?: string;
  checkedAt?: string;
}

export interface DecisionCortexAnalyzer {
  analyzerId?: string;
  name?: string;
  jobId?: string;
  status?: string;
  summary?: string;
  reportKeys?: string[];
}

export interface DecisionCortexResult {
  status?: string;
  analyzers?: DecisionCortexAnalyzer[];
  detail?: string;
  error?: string;
  checkedAt?: string;
}

export interface DecisionDfirCollection {
  id?: string;
  artifact?: string;
  flowId?: string;
  state?: string;
  rowCount?: number;
  sample?: unknown;
  error?: string;
}

export interface DecisionDfirResult {
  status?: string;
  clientId?: string;
  hostname?: string;
  collections?: DecisionDfirCollection[];
  detail?: string;
  error?: string;
  checkedAt?: string;
}

export interface DecisionInvestigation {
  status?: 'idle' | 'running' | 'completed' | 'failed';
  startedAt?: string;
  completedAt?: string;
  error?: string;
  intel?: DecisionIntelResult;
  thehive?: DecisionTheHiveResult;
  cortex?: DecisionCortexResult;
  dfir?: DecisionDfirResult;
  steps?: InvestigationStep[];
}

export interface DecisionReportMeta {
  title?: string;
  version?: number;
  generatedAt?: string;
  generatedBy?: string;
  length?: number;
  markdown?: string;
}

export interface DecisionReportResponse {
  decisionId: string;
  title?: string;
  markdown: string;
  version?: number;
  generatedAt?: string;
  generatedBy?: string;
}

export interface DecisionResponseAction {
  actionId: string;
  type?: string;
  target?: string;
  parameters?: Record<string, unknown>;
  requestedBy?: string;
  policy?: string;
  status?: string;
  requestedAt?: string;
  executedAt?: string;
  approval?: { approvedBy?: string; approvedAt?: string; comment?: string };
  execution?: { adapter?: string; result?: unknown; error?: string; durationMs?: number };
  verification?: { status?: string; method?: string; checkedAt?: string; details?: unknown };
}

export interface DecisionRow {
  _id: string;
  decisionId: string;
  title: string;
  summary?: string;
  severity: Severity;
  status: string;
  source?: string;
  alertId?: string;
  incidentId?: string;
  eventId?: string;
  eventType?: string;
  rule?: { id?: string; description?: string };
  srcIp?: string;
  targetIp?: string;
  targetAgentId?: string;
  targetHostname?: string;
  observables?: Array<{ type: string; value: string; field?: string }>;
  isTest?: boolean;
  checks?: DecisionCheck[];
  recommendedActions?: string[];
  workflowExecutionId?: string;
  workflowProvider?: string;
  workflowStatus?: string;
  chosenAction?: string | null;
  decidedBy?: string;
  decidedAt?: string;
  responseActionId?: string;
  investigation?: DecisionInvestigation;
  report?: DecisionReportMeta;
  dismissed?: { reason?: string; at?: string; by?: string };
  timeline?: DecisionTimelineEntry[];
  createdAt?: string;
  updatedAt?: string;
}

export interface DecisionDetail extends DecisionRow {
  alert?: AlertRow | null;
  incident?:
    | (IncidentRow & { responseActions?: ResponseAction[]; thehive?: { caseId?: string; caseNumber?: number; url?: string; syncedAt?: string } })
    | null;
  responseAction?: DecisionResponseAction | null;
  execution?:
    | (WorkflowExecutionRow & { input?: unknown; output?: unknown; idempotencyKey?: string; relatedType?: string; relatedId?: string })
    | null;
}

export interface DecisionSummary {
  total: number;
  open: number;
  reports: number;
  byStatus: Array<{ status: string; count: number }>;
  bySeverity: Array<{ severity: string; count: number }>;
}

// ------------------------------------------------------------------ EDR & DFIR

export interface DfirIntegrationInfo {
  enabled: boolean;
  configured: boolean;
  state: string;
  message?: string;
  lastCheckedAt?: string;
  lastSuccessAt?: string;
  missing?: string[];
}

export interface DfirClientInfo {
  id: string;
  hostname: string;
  system: string;
  release: string;
  architecture: string;
  fqdn: string;
  ip: string;
  labels: string[];
  agentVersion: string;
  firstSeenAt?: string | null;
  lastSeenAt?: string | null;
  lastInterrogateFlowId?: string | null;
}

export interface DfirArtifact {
  name: string;
  label: string;
  category: string;
}

export interface DfirCollection {
  id: string;
  clientId: string;
  artifact: string;
  flowId: string;
  state: string;
  createdAt?: string;
  requestedBy?: string;
  reason?: string;
  updatedAt?: string;
  totalCollectedRows?: number | null;
}

export interface DfirFlow {
  flowId: string;
  clientId: string;
  state: string;
  artifacts?: string[];
  creator?: string;
  createdAt?: unknown;
  startedAt?: unknown;
  completedAt?: unknown;
  totalCollectedRows?: number | null;
}

export interface DfirCoverage {
  assetId: string;
  hostname: string;
  ip?: string;
  os?: string;
  wazuhAgent?: string | null;
  wazuhStatus?: string;
  velociraptorClientId?: string | null;
  velociraptorLastSeenAt?: string | null;
  velociraptorOnline?: boolean;
  edrCovered: boolean;
}

export interface DfirRecentAlert {
  _id: string;
  eventId: string;
  source: string;
  eventType: string;
  severity: Severity;
  timestamp: string;
  rule?: { description?: string };
  asset?: { hostname?: string; ip?: string };
  workflow?: { provider?: string; status?: string; shuffleStatus?: string; error?: string };
  isTest?: boolean;
}

export interface DfirOverview {
  integration: DfirIntegrationInfo;
  generatedAt?: string;
  connected: boolean;
  error?: string;
  clients: DfirClientInfo[];
  collections: DfirCollection[];
  artifacts: DfirArtifact[];
  coverage?: DfirCoverage[];
  recentNetworkAlerts?: DfirRecentAlert[];
  recentDecisions?: Array<{
    _id: string;
    decisionId: string;
    title: string;
    status: string;
    severity: Severity;
    srcIp?: string;
    targetHostname?: string;
    createdAt?: string;
  }>;
}

export interface DfirCollectionResults {
  collection: DfirCollection;
  rows: unknown[];
  rowCount: number;
}

// ------------------------------------------------------------------ Vulnerabilities

export interface VulnerabilityItem extends FindingRow {
  cve?: string;
  assessmentId?: string;
}

export interface VulnerabilityAssetSummary {
  assetId: string;
  hostname?: string;
  os?: string;
  lastScanAt?: string | null;
  open?: number | null;
}

export interface VulnerabilityLastScan {
  runId?: string;
  status: string;
  startedAt?: string;
  finishedAt?: string;
  durationMs?: number;
  sources?: string[];
  osv?: Array<{ assetId?: string; hostname?: string; status?: string; findings?: number; error?: string }>;
  errors?: string[];
}

export interface VulnerabilitySummary {
  open: { total: number; critical: number; high: number; medium: number; low: number; informational: number };
  byStatus: Array<{ status: string; count: number }>;
  bySource: Array<{ source: string; count: number }>;
  byAsset: Array<{
    assetId: string;
    hostname?: string;
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    lastDetectedAt?: string;
  }>;
  topItems: Array<{ cve: string; title?: string; count: number }>;
  lastDetectedAt?: string | null;
  assets: VulnerabilityAssetSummary[];
  lastScan: VulnerabilityLastScan | null;
}

export interface VulnerabilityListResponse extends Paginated<VulnerabilityItem> {
  summary: VulnerabilitySummary;
}

// ------------------------------------------------------------------ Compliance

export interface ScaPolicy {
  policyId: string;
  name: string;
  description?: string;
  pass: number;
  fail: number;
  invalid: number;
  total: number;
  score: number;
  startScan?: string;
  endScan?: string;
}

export interface ComplianceAsset {
  assetId: string;
  hostname: string;
  ip?: string;
  os?: string;
  agentId?: string;
  agentStatus?: string;
  policies: ScaPolicy[];
  score: number | null;
  pass: number;
  fail: number;
  invalid: number;
  total: number;
  error?: string;
  openBaselineFindings?: number;
}

export interface ComplianceSummary {
  assets: number;
  assetsWithPolicies: number;
  assetsWithErrors: number;
  policies: number;
  totalChecks: number;
  passed: number;
  failed: number;
  invalid: number;
  weightedScore: number | null;
  openBaselineFindings: number;
}

export interface ComplianceResponse {
  generatedAt?: string;
  integration: {
    enabled: boolean;
    configured: boolean;
    state: string;
    message?: string;
    lastCheckedAt?: string | null;
    missing?: string[];
  };
  lastBaseline: { runId: string; status: string; startedAt?: string; finishedAt?: string } | null;
  connected: boolean;
  error?: string;
  assets: ComplianceAsset[];
  summary: ComplianceSummary | null;
}

export interface ScaCheck {
  id: string;
  title: string;
  description?: string;
  rationale?: string;
  remediation?: string;
  compliance?: string[];
  result: string;
  reason?: string;
  command?: string;
  file?: string;
  directory?: string;
  process?: string;
  references?: string;
}

export interface ScaPolicyDetail {
  generatedAt?: string;
  agentId: string;
  policyId: string;
  asset?: { assetId: string; hostname: string; ip?: string; os?: Record<string, unknown> } | null;
  policy: ScaPolicy | null;
  summary: { total: number; passed: number; failed: number; invalid: number; score: number | null };
  frameworks: Array<{ name: string; passed: number; failed: number; total: number }>;
  failed: ScaCheck[];
  invalid: ScaCheck[];
  findings: FindingRow[];
}
