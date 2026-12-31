import {
  CheckService,
  DashboardService,
  DomainService,
  ReportService,
  SettingsService,
  type CheckSummaryDTO,
  type ClientDTO,
  type ClientDetailDTO,
  type ConfirmPublishedRequest,
  type ConfirmResultDTO,
  type DNSRouteTestDTO,
  type DashboardData,
  type DashboardDomainItem,
  type DomainDetailDTO,
  type DomainImportPreviewDTO,
  type DomainReportsDTO,
  type EstateData,
  type EstateExportRequest,
  type ImportDomainsFileRequest,
  type ImportSummaryDTO,
  type PruneReportsPreviewDTO,
  type PruneReportsResultDTO,
  type UnknownReportDomainDTO,
  type UploadStateDTO,
  type ParseDomainPreview,
  type SettingsDTO,
  type SettingsUpdateDTO,
  type StartBulkCheckRequest,
  type SuggestStageRequest,
  type SuggestStageResponse,
  type UpdateDomainSettingsRequest,
} from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';
import type { ConfirmedDestination } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/store';
import type { RDNSStats } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/sender';
import type { SuggestedRecord } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/stage';
import type { State as UpdateStateDTO } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/update';
import { Events } from '@wailsio/runtime';

export type { UpdateStateDTO };

export interface CheckProgressEvent {
  completed: number;
  total: number;
  currentDomain: string;
  route: string;
}

export interface ImportProgressEvent {
  uploadId: number;
  processedFiles: number;
  totalFiles: number;
  currentFile: string;
}

export interface RecordReportAPI {
  // Dashboard & Estate
  getDashboard(): Promise<DashboardData>;
  getEstate?(): Promise<EstateData>;
  getClient?(clientId: number): Promise<ClientDetailDTO>;
  createClient(name: string, notes: string, dnsHost?: string): Promise<ClientDTO>;
  updateClient(id: number, name: string, notes: string, dnsHost?: string): Promise<ClientDTO>;
  deleteClient(id: number): Promise<void>;
  deleteClientKeepDomains(id: number): Promise<void>;
  exportEstateCSV?(req: EstateExportRequest): Promise<string>;
  exportEstatePDF?(req: EstateExportRequest): Promise<string>;
  getClientSummaryText?(clientId: number): Promise<string>;
  exportClientSummaryCSV?(clientId: number): Promise<string>;

  // Check & Import
  parseDomainInput(raw: string): Promise<ParseDomainPreview>;
  openDomainListFile(): Promise<ParseDomainPreview>;
  saveDomainImportTemplate?(): Promise<string>;
  openDomainImportFile?(): Promise<DomainImportPreviewDTO>;
  importDomainsFromFile?(req: ImportDomainsFileRequest): Promise<CheckSummaryDTO>;
  startBulkCheck(req: StartBulkCheckRequest): Promise<CheckSummaryDTO>;
  recheckFailed(): Promise<CheckSummaryDTO>;
  checkClientDomains?(clientId: number): Promise<CheckSummaryDTO>;
  moveDomainsToClient?(clientId: number, domainIds: number[]): Promise<void>;
  cancelCheck(): Promise<boolean>;
  getLatestCheckSummary(): Promise<CheckSummaryDTO>;

  // Domain
  listDomains(): Promise<DashboardDomainItem[]>;
  getDomain(domainId: number): Promise<DomainDetailDTO>;
  addParentDomain(clientId: number, parentFqdn: string): Promise<DomainDetailDTO>;
  checkDomainNow(domainId: number): Promise<DomainDetailDTO>;
  suggestNextStage(req: SuggestStageRequest): Promise<SuggestStageResponse>;
  confirmPublishedRecord(req: ConfirmPublishedRequest): Promise<ConfirmResultDTO>;
  prepareRollbackRecord(domainId: number, reason: string): Promise<SuggestedRecord>;
  confirmRollbackRecord(domainId: number, reason: string): Promise<ConfirmResultDTO>;
  stayAtStageOneMonth(domainId: number, reason: string): Promise<DomainDetailDTO>;
  confirmReportDestination(domainId: number, receivingAddress: string, kind: string): Promise<DomainDetailDTO>;
  updateDomainSettings(req: UpdateDomainSettingsRequest): Promise<DomainDetailDTO>;
  addCustomSelector(domainId: number, selector: string): Promise<DomainDetailDTO>;
  removeCustomSelector(domainId: number, selector: string): Promise<DomainDetailDTO>;
  deleteDomain(domainId: number): Promise<void>;
  exportReviewICS(domainId: number): Promise<string>;
  formatDNSRequest?(domainId: number, recordType: string, host: string, value: string): Promise<string>;

  // Reports
  getDomainReports(domainId: number): Promise<DomainReportsDTO>;
  getDomainReportsWindow?(domainId: number, windowDays: number): Promise<DomainReportsDTO>;
  pickAndImportReports(activeDomainId: number): Promise<ImportSummaryDTO>;
  cancelImport(): Promise<boolean>;
  getUploadState(): Promise<UploadStateDTO>;
  dismissUploadSummary(uploadId: number): Promise<void>;
  retryReverseDNS(ips: string[]): Promise<RDNSStats>;
  getPendingUnknownDomains(): Promise<UnknownReportDomainDTO[]>;
  resolveUnknownReportDomain(policyDomain: string, clientId: number, action: string): Promise<number>;
  addUnknownReportDomains?(policyDomains: string[], clientId: number): Promise<number[]>;
  classifySender(domainId: number, senderId: number, classification: string): Promise<DomainReportsDTO>;
  renameSender(domainId: number, senderId: number, newName: string): Promise<DomainReportsDTO>;
  mergeSenders(domainId: number, targetSenderId: number, sourceIds: number[]): Promise<DomainReportsDTO>;
  splitSender(domainId: number, senderId: number, identityIds: number[]): Promise<DomainReportsDTO>;
  exportDomainReportCSV?(domainId: number, detailed: boolean): Promise<string>;
  exportDomainReportCSVWindow?(domainId: number, detailed: boolean, windowDays: number): Promise<string>;
  getDomainReportTextSummary?(domainId: number, detailed: boolean): Promise<string>;
  getDomainReportTextSummaryWindow?(domainId: number, detailed: boolean, windowDays: number): Promise<string>;

  // Settings
  getSettings(): Promise<SettingsDTO>;
  setAppearance?(mode: string): Promise<SettingsDTO>;
  saveSettings(req: SettingsUpdateDTO): Promise<SettingsDTO>;
  restoreDefaultSettings(): Promise<SettingsDTO>;
  testDNSRoute(): Promise<DNSRouteTestDTO>;
  removeConfirmedDestination(id: number): Promise<SettingsDTO>;
  restoreConfirmedDestination?(dest: ConfirmedDestination): Promise<SettingsDTO>;
  backupDatabase(): Promise<string>;
  restoreDatabase(): Promise<boolean>;
  exportCSV(): Promise<string>;
  previewPruneOldReports?(keepDays: number): Promise<PruneReportsPreviewDTO>;
  pruneOldReports?(keepDays: number): Promise<PruneReportsResultDTO>;
  getThirdPartyNotices(): Promise<string>;
  setHasUnsavedChanges?(dirty: boolean): Promise<void>;
  confirmCloseApp?(): Promise<void>;

  // Signed self-updates
  getUpdateState?(): Promise<UpdateStateDTO>;
  setCheckUpdatesDaily?(enabled: boolean): Promise<UpdateStateDTO>;
  checkForUpdatesNow?(): Promise<UpdateStateDTO>;
  dismissUpdateBanner?(): Promise<UpdateStateDTO>;
  downloadUpdate?(): Promise<UpdateStateDTO>;
  installUpdate?(): Promise<void>;
  openUpdateReleasePage?(): Promise<void>;

  // Events
  onEvent(name: string, handler: (data: unknown) => void): () => void;
}

const wailsAPI: RecordReportAPI = {
  getDashboard: () => DashboardService.GetDashboard(),
  getEstate: () => DashboardService.GetEstate(),
  getClient: (clientId) => DashboardService.GetClient(clientId),
  createClient: (name, notes, dnsHost = '') => DashboardService.CreateClient(name, notes, dnsHost),
  updateClient: (id, name, notes, dnsHost = '') => DashboardService.UpdateClient(id, name, notes, dnsHost),
  deleteClient: (id) => DashboardService.DeleteClient(id),
  deleteClientKeepDomains: (id) => DashboardService.DeleteClientKeepDomains(id),
  exportEstateCSV: (req) => DashboardService.ExportEstateCSV(req),
  exportEstatePDF: (req) => DashboardService.ExportEstatePDF(req),
  getClientSummaryText: (clientId) => DashboardService.GetClientSummaryText(clientId),
  exportClientSummaryCSV: (clientId) => DashboardService.ExportClientSummaryCSV(clientId),

  parseDomainInput: (raw) => CheckService.ParseDomainInput(raw),
  openDomainListFile: () => CheckService.OpenDomainListFile(),
  saveDomainImportTemplate: () => CheckService.SaveDomainImportTemplate(),
  openDomainImportFile: () => CheckService.OpenDomainImportFile(),
  importDomainsFromFile: (req) => CheckService.ImportDomainsFromFile(req),
  startBulkCheck: (req) => CheckService.StartBulkCheck(req),
  recheckFailed: () => CheckService.RecheckFailed(),
  checkClientDomains: (clientId) => CheckService.CheckClientDomains(clientId),
  moveDomainsToClient: (clientId, domainIds) => CheckService.MoveDomainsToClient(clientId, domainIds),
  cancelCheck: () => CheckService.CancelCheck(),
  getLatestCheckSummary: () => CheckService.GetLatestCheckSummary(),

  listDomains: () => DomainService.ListDomains(),
  getDomain: (domainId) => DomainService.GetDomain(domainId),
  addParentDomain: (clientId, parentFqdn) => DomainService.AddParentDomain(clientId, parentFqdn),
  checkDomainNow: (domainId) => DomainService.CheckDomainNow(domainId),
  suggestNextStage: (req) => DomainService.SuggestNextStage(req),
  confirmPublishedRecord: (req) => DomainService.ConfirmPublishedRecord(req),
  prepareRollbackRecord: (domainId, reason) => DomainService.PrepareRollbackRecord(domainId, reason),
  confirmRollbackRecord: (domainId, reason) => DomainService.ConfirmRollbackRecord(domainId, reason),
  stayAtStageOneMonth: (domainId, reason) => DomainService.StayAtStageOneMonth(domainId, reason),
  confirmReportDestination: (domainId, addr, kind) => DomainService.ConfirmReportDestination(domainId, addr, kind),
  updateDomainSettings: (req) => DomainService.UpdateDomainSettings(req),
  addCustomSelector: (domainId, selector) => DomainService.AddCustomSelector(domainId, selector),
  removeCustomSelector: (domainId, selector) => DomainService.RemoveCustomSelector(domainId, selector),
  deleteDomain: (domainId) => DomainService.DeleteDomain(domainId),
  exportReviewICS: (domainId) => DomainService.ExportReviewICS(domainId),
  formatDNSRequest: (domainId, recordType, host, value) =>
    DomainService.FormatDNSRequest(domainId, recordType, host, value),

  getDomainReports: (domainId) => ReportService.GetDomainReports(domainId),
  getDomainReportsWindow: (domainId, windowDays) =>
    ReportService.GetDomainReportsWindow(domainId, windowDays),
  pickAndImportReports: (activeDomainId) => ReportService.PickAndImportReports(activeDomainId),
  cancelImport: () => ReportService.CancelImport(),
  getUploadState: () => ReportService.GetUploadState(),
  dismissUploadSummary: (uploadId) => ReportService.DismissUploadSummary(uploadId),
  retryReverseDNS: (ips) => ReportService.RetryReverseDNS(ips),
  getPendingUnknownDomains: () => ReportService.GetPendingUnknownDomains(),
  resolveUnknownReportDomain: (policyDomain, clientId, action) =>
    ReportService.ResolveUnknownReportDomain(policyDomain, clientId, action),
  addUnknownReportDomains: (policyDomains, clientId) =>
    ReportService.AddUnknownReportDomains(policyDomains, clientId),
  classifySender: (domainId, senderId, classification) =>
    ReportService.ClassifySender(domainId, senderId, classification),
  renameSender: (domainId, senderId, newName) => ReportService.RenameSender(domainId, senderId, newName),
  mergeSenders: (domainId, targetSenderId, sourceIds) =>
    ReportService.MergeSenders(domainId, targetSenderId, sourceIds),
  splitSender: (domainId, senderId, identityIds) =>
    ReportService.SplitSender(domainId, senderId, identityIds),
  exportDomainReportCSV: (domainId, detailed) => ReportService.ExportDomainReportCSV(domainId, detailed),
  exportDomainReportCSVWindow: (domainId, detailed, windowDays) =>
    ReportService.ExportDomainReportCSVWindow(domainId, detailed, windowDays),
  getDomainReportTextSummary: (domainId, detailed) =>
    ReportService.GetDomainReportTextSummary(domainId, detailed),
  getDomainReportTextSummaryWindow: (domainId, detailed, windowDays) =>
    ReportService.GetDomainReportTextSummaryWindow(domainId, detailed, windowDays),

  getSettings: () => SettingsService.GetSettings(),
  setAppearance: (mode) => SettingsService.SetAppearance(mode),
  saveSettings: (req) => SettingsService.SaveSettings(req),
  restoreDefaultSettings: () => SettingsService.RestoreDefaultSettings(),
  testDNSRoute: () => SettingsService.TestDNSRoute(),
  removeConfirmedDestination: (id) => SettingsService.RemoveConfirmedDestination(id),
  restoreConfirmedDestination: (dest) => SettingsService.RestoreConfirmedDestination(dest),
  backupDatabase: () => SettingsService.BackupDatabase(),
  restoreDatabase: () => SettingsService.RestoreDatabase(),
  exportCSV: () => SettingsService.ExportCSV(),
  previewPruneOldReports: (keepDays) => SettingsService.PreviewPruneOldReports(keepDays),
  pruneOldReports: (keepDays) => SettingsService.PruneOldReports(keepDays),
  getThirdPartyNotices: () => SettingsService.GetThirdPartyNotices(),
  setHasUnsavedChanges: (dirty) => SettingsService.SetHasUnsavedChanges(dirty),
  confirmCloseApp: () => SettingsService.ConfirmCloseApp(),

  getUpdateState: () => SettingsService.GetUpdateState(),
  setCheckUpdatesDaily: (enabled) => SettingsService.SetCheckUpdatesDaily(enabled),
  checkForUpdatesNow: () => SettingsService.CheckForUpdatesNow(),
  dismissUpdateBanner: () => SettingsService.DismissUpdateBanner(),
  downloadUpdate: () => SettingsService.DownloadUpdate(),
  installUpdate: () => SettingsService.InstallUpdate(),
  openUpdateReleasePage: () => SettingsService.OpenUpdateReleasePage(),

  onEvent: (name, handler) => {
    const cancel = Events.On(name, (ev) => {
      handler(ev.data);
    });
    return () => {
      if (typeof cancel === 'function') cancel();
    };
  },
};

let overrideAPI: RecordReportAPI | null = null;

export function setTestAPI(mock: RecordReportAPI | null): void {
  overrideAPI = mock;
}

export function getAPI(): RecordReportAPI {
  if (overrideAPI) return overrideAPI;
  const winOverride = (globalThis as unknown as { __RECORDREPORT_MOCK_API__?: RecordReportAPI })
    .__RECORDREPORT_MOCK_API__;
  if (winOverride) return winOverride;
  return wailsAPI;
}

export function isMissingDomainError(err: unknown): boolean {
  let raw = '';
  if (err instanceof Error) raw = err.message;
  else if (typeof err === 'string') raw = err;
  const low = raw.toLowerCase();
  return low.includes('record not found') || low.includes('that domain has been removed');
}

export function errorMessage(err: unknown): string {
  let raw = '';
  if (err instanceof Error) raw = err.message;
  else if (typeof err === 'string') raw = err;
  else return 'An unexpected error occurred.';

  const low = raw.toLowerCase();
  if (low.includes('record not found') || low.includes('that domain has been removed')) {
    return 'That domain has been removed.';
  }
  if (low.includes('context canceled')) return 'Cancelled.';
  if (low.includes('context deadline exceeded') || low.includes('i/o timeout')) {
    return 'DNS lookup timed out.';
  }
  if (low.includes('database is closed')) return 'The database has closed.';
  if (low.includes('sql:') || low.includes('sqlite')) return 'Could not read or update the local database.';
  return raw;
}

export function statusTagKind(st: string): 'ok' | 'mon' | 'norua' | 'warn' | 'fail' | 'rev' | 'off' {
  switch (st) {
    case 'ok':
    case 'pass':
    case 'matches':
      return 'ok';
    case 'mon':
      return 'mon';
    case 'norua':
      return 'norua';
    case 'warn':
    case 'pass_with_notes':
    case 'mismatch':
    case 'couldnt_check':
    case 'still_updating':
    case 'err':
      return 'warn';
    case 'fail':
    case 'fails':
    case 'inconsistent':
      return 'fail';
    case 'rev':
    case 'review':
      return 'rev';
    default:
      return 'off';
  }
}
