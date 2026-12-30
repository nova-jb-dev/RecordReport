<script lang="ts">
  import { untrack } from 'svelte';
  import Icon from './Icon.svelte';
  import { errorMessage, getAPI, type CheckProgressEvent, type ImportProgressEvent } from '../lib/api';
  import type {
    ClientDTO,
    ImportSummaryDTO,
    UnknownReportDomainDTO,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';

  interface Props {
    activeDomainId?: number;
    defaultClientId?: number;
    clients: ClientDTO[];
    showDropZone?: boolean;
    uploading?: boolean;
    onNavigate: (view: string, domainId?: number) => void;
    onToast: (msg: string) => void;
    onRefreshNeeded?: (targetDomainId?: number) => void | Promise<void>;
    onRdnsUpdate?: (stats: unknown) => void;
  }

  let {
    activeDomainId = 0,
    defaultClientId = 0,
    clients,
    showDropZone = false,
    uploading = $bindable(false),
    onNavigate,
    onToast,
    onRefreshNeeded,
    onRdnsUpdate,
  }: Props = $props();

  let dragOver = $state(false);
  let progress = $state<ImportProgressEvent | null>(null);
  const finishedUploadIds = new Set<number>();
  let uploadSummaries = $state<ImportSummaryDTO[]>([]);
  let dropError = $state('');
  let pendingUnknown = $state<UnknownReportDomainDTO[]>([]);
  let unknownClientId = $state(0);
  let resolvingUnknown = $state(false);
  let checkingUnknown = $state(false);
  let checkProgress = $state<CheckProgressEvent | null>(null);

  $effect(() => {
    if (defaultClientId > 0 && clients.some((c) => c.id === defaultClientId)) {
      unknownClientId = defaultClientId;
    } else {
      const current = untrack(() => unknownClientId);
      if (current === 0 || !clients.some((c) => c.id === current)) {
        const unassigned = clients.find((c) => c.isSystem);
        unknownClientId = unassigned ? unassigned.id : clients[0]?.id ?? 0;
      }
    }
  });

  function mergeSummary(sum: ImportSummaryDTO): ImportSummaryDTO[] {
    if (sum.uploadId && uploadSummaries.some((s) => s.uploadId === sum.uploadId)) {
      return uploadSummaries;
    }
    return [...uploadSummaries, sum];
  }

  export async function syncUploadState() {
    try {
      const [upState, unknownList] = await Promise.all([
        getAPI().getUploadState ? getAPI().getUploadState() : Promise.resolve(null),
        getAPI().getPendingUnknownDomains ? getAPI().getPendingUnknownDomains() : Promise.resolve([]),
      ]);
      if (upState) {
        uploading = upState.inProgress;
        progress = upState.progress ?? null;
        uploadSummaries = upState.summaries ?? [];
        for (const s of uploadSummaries) {
          if (s.uploadId) finishedUploadIds.add(s.uploadId);
        }
      }
      pendingUnknown = unknownList ?? [];
    } catch {
      // Ignore background state polling errors on secondary screens.
    }
  }

  $effect(() => {
    void syncUploadState();
    const offProg = getAPI().onEvent('reports:progress', (payload) => {
      const ev = payload as ImportProgressEvent;
      if (ev.uploadId && finishedUploadIds.has(ev.uploadId)) return;
      uploading = true;
      progress = ev;
    });
    const offDropErr = getAPI().onEvent('reports:drop-error', (payload) => {
      uploading = false;
      dropError = typeof payload === 'string' ? payload : String(payload ?? '');
    });
    const offDropDone = getAPI().onEvent('reports:drop-done', (payload) => {
      const sum = payload as ImportSummaryDTO;
      if (sum.uploadId) finishedUploadIds.add(sum.uploadId);
      if (!progress || !sum.uploadId || progress.uploadId === sum.uploadId) {
        progress = null;
      }
      uploading = false;
      dropError = '';
      uploadSummaries = mergeSummary(sum);
      void getAPI().getPendingUnknownDomains?.().then((u) => {
        pendingUnknown = u ?? [];
      });
      void onRefreshNeeded?.();
    });
    const offRdns = getAPI().onEvent('reports:rdns', (payload) => {
      onRdnsUpdate?.(payload);
      void getAPI().getPendingUnknownDomains?.().then((u) => {
        pendingUnknown = u ?? [];
      });
    });
    const offCheckProg = getAPI().onEvent('check:progress', (payload) => {
      if (checkingUnknown) {
        checkProgress = payload as CheckProgressEvent;
      }
    });
    return () => {
      offProg();
      offDropErr();
      offDropDone();
      offRdns();
      offCheckProg();
    };
  });

  export async function pickFiles() {
    dropError = '';
    uploading = true;
    progress = null;
    try {
      const sum = await getAPI().pickAndImportReports(activeDomainId);
      if (sum.uploadId) finishedUploadIds.add(sum.uploadId);
      progress = null;
      if (sum.filesRead > 0 || sum.failedCount > 0 || (sum.skippedCount ?? 0) > 0 || sum.cancelled) {
        uploadSummaries = mergeSummary(sum);
        onToast(`${sum.newReports} new, ${sum.duplicates} duplicate(s)`);
        pendingUnknown = (await getAPI().getPendingUnknownDomains()) ?? [];
        await onRefreshNeeded?.();
      }
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      uploading = false;
    }
  }

  async function cancelUpload() {
    await getAPI().cancelImport();
    onToast('Stopping upload...');
  }

  async function dismissSummary(uploadId: number, idx: number) {
    uploadSummaries = uploadSummaries.filter((_, i) => i !== idx);
    if (uploadId > 0 && getAPI().dismissUploadSummary) {
      try {
        await getAPI().dismissUploadSummary(uploadId);
      } catch (e) {
        onToast(errorMessage(e));
      }
    }
  }

  async function dismissAllSummaries() {
    const toDismiss = [...uploadSummaries];
    uploadSummaries = [];
    if (getAPI().dismissUploadSummary) {
      for (const sum of toDismiss) {
        if (sum.uploadId > 0) {
          try {
            await getAPI().dismissUploadSummary(sum.uploadId);
          } catch (e) {
            onToast(errorMessage(e));
          }
        }
      }
    }
  }

  async function applyResolvedSummaryLocal(targets: string[]) {
    const targetSet = new Set(targets);
    pendingUnknown = pendingUnknown.filter((u) => !targetSet.has(u.policyDomain));
    uploadSummaries = uploadSummaries.map((s) => ({
      ...s,
      unknownDomains: (s.unknownDomains ?? []).filter((u) => !targetSet.has(u.policyDomain)),
    }));
    if (typeof getAPI().getUploadState === 'function') {
      await syncUploadState();
    }
  }

  async function resolveUnknown(policyDomain: string, action: 'add' | 'ignore') {
    resolvingUnknown = true;
    checkingUnknown = action === 'add';
    checkProgress = null;
    try {
      const newId = await getAPI().resolveUnknownReportDomain(policyDomain, unknownClientId, action);
      await applyResolvedSummaryLocal([policyDomain]);
      if (action === 'add' && newId > 0) {
        onToast(`Added and checked ${policyDomain}`);
        await onRefreshNeeded?.(newId);
      } else {
        onToast(`Ignored ${policyDomain}`);
      }
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      resolvingUnknown = false;
      checkingUnknown = false;
      checkProgress = null;
    }
  }

  async function addAllUnknown() {
    if (pendingUnknown.length === 0) return;
    resolvingUnknown = true;
    checkingUnknown = true;
    checkProgress = null;
    const targets = [...pendingUnknown];
    let added = 0;
    let lastId = 0;
    try {
      const batchFn = getAPI().addUnknownReportDomains;
      if (batchFn) {
        const ids = await batchFn(
          targets.map((u) => u.policyDomain),
          unknownClientId,
        );
        await applyResolvedSummaryLocal(targets.map((u) => u.policyDomain));
        added = ids.length || targets.length;
        lastId = ids.length > 0 ? ids[ids.length - 1] : 0;
      } else {
        for (const item of targets) {
          const newId = await getAPI().resolveUnknownReportDomain(item.policyDomain, unknownClientId, 'add');
          await applyResolvedSummaryLocal([item.policyDomain]);
          if (newId > 0) lastId = newId;
          added++;
        }
      }
      onToast(`Added and checked ${added} domain${added === 1 ? '' : 's'}`);
      await onRefreshNeeded?.(lastId > 0 ? lastId : undefined);
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      resolvingUnknown = false;
      checkingUnknown = false;
      checkProgress = null;
    }
  }

  let checkPct = $derived.by(() => {
    if (!checkProgress || checkProgress.total <= 0) return 0;
    return Math.min(100, Math.round((checkProgress.completed / checkProgress.total) * 100));
  });

  let uploadPct = $derived.by(() => {
    if (!progress || progress.totalFiles <= 0) return 0;
    return Math.min(100, Math.round((progress.processedFiles / progress.totalFiles) * 100));
  });

  let hasActivity = $derived(
    showDropZone || Boolean(dropError) || uploading || uploadSummaries.length > 0 || pendingUnknown.length > 0,
  );

  let sortedClients = $derived.by(() => {
    const sys = clients.filter((c) => c.isSystem);
    const custom = [...clients.filter((c) => !c.isSystem)].sort((a, b) =>
      a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }),
    );
    return [...sys, ...custom];
  });
</script>

{#if hasActivity}
  <div class={showDropZone ? 'stack' : 'stack mb-20'}>
    {#if dropError}
      <div class="banner warn-box" role="alert">
        <span>{dropError}</span>
        <button class="b sm-btn" type="button" onclick={() => (dropError = '')}>Dismiss</button>
      </div>
    {/if}

    {#if showDropZone}
      <div
        class={`drop ${dragOver ? 'over' : ''}`}
        role="region"
        aria-label="Upload DMARC reports"
        ondragover={(e) => {
          e.preventDefault();
          dragOver = true;
        }}
        ondragleave={() => (dragOver = false)}
        ondrop={(e) => {
          e.preventDefault();
          dragOver = false;
        }}
      >
        <div>
          <h2>Drop report files here</h2>
          <p class="dim">.xml, .gz, .zip, or whole saved emails (.eml, .msg). Your files stay on this computer.</p>
        </div>
        <div class="acts">
          <button class="b p" type="button" disabled={uploading} onclick={pickFiles}>
            <Icon name="rep" />
            {uploading ? 'Importing...' : 'Add report files'}
          </button>
          {#if uploading}
            <button class="b danger" type="button" onclick={cancelUpload}>Cancel</button>
          {/if}
        </div>
        {#if uploading}
          <div class="full-w">
            {#if progress}
              <p class="dim sm">{progress.processedFiles} of {progress.totalFiles}: {progress.currentFile || 'Importing...'}</p>
              <progress class="progress-bar" max={100} value={uploadPct}></progress>
            {:else}
              <p class="dim sm">Importing report files...</p>
            {/if}
          </div>
        {/if}
      </div>
    {:else if uploading}
      <section class="panel stack">
        <div class="card-top">
          <h2>Upload in progress</h2>
          <button class="b danger sm-btn" type="button" onclick={cancelUpload}>Cancel</button>
        </div>
        {#if progress}
          <p class="dim sm">{progress.processedFiles} of {progress.totalFiles}: {progress.currentFile || 'Importing...'}</p>
          <progress class="progress-bar" max={100} value={uploadPct}></progress>
        {:else}
          <p class="dim sm">Importing report files...</p>
        {/if}
      </section>
    {/if}

    {#if uploadSummaries.length > 1}
      <div class="card-top">
        <span class="dim sm">{uploadSummaries.length} upload summaries</span>
        <button class="b t sm-btn" type="button" onclick={dismissAllSummaries}>
          Dismiss all
        </button>
      </div>
    {/if}

    {#each uploadSummaries as uploadSummary, idx}
      <section class="panel stack">
        <div class="card-top">
          <h2>Upload summary {uploadSummaries.length > 1 ? `#${idx + 1}` : ''}</h2>
          <button
            class="b t sm-btn"
            type="button"
            onclick={() => dismissSummary(uploadSummary.uploadId, idx)}
          >
            Dismiss
          </button>
        </div>
        <p class="sm">
          {uploadSummary.filesRead} file(s) read: <b>{uploadSummary.newReports}</b> new,
          {uploadSummary.duplicates} duplicate(s){#if (uploadSummary.skippedCount ?? 0) > 0}, {uploadSummary.skippedCount} skipped{/if}, {uploadSummary.failedCount} failed.
          {#if uploadSummary.cancelled}
            Upload was cancelled; {uploadSummary.unreadFiles} file(s) were not read. Files read earlier remain saved.
          {/if}
        </p>
        {#if uploadSummary.filedByDomain && uploadSummary.filedByDomain.length > 0}
          <ul class="tree-list sm">
            {#each uploadSummary.filedByDomain as fd}
              <li class="field-row">
                <span>
                  <b>{fd.domainFqdn}</b>: {fd.newCount} new, {fd.dupCount} duplicate(s)
                </span>
                {#if uploadSummary.filedByDomain.length > 1 || activeDomainId !== fd.domainId}
                  <a
                    class="link sm"
                    href="#reports"
                    onclick={(e) => {
                      e.preventDefault();
                      onNavigate('reports', fd.domainId);
                    }}
                  >
                    Open reports
                  </a>
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
        {#if uploadSummary.skipped && uploadSummary.skipped.length > 0}
          <details>
            <summary class="sm dim">Skipped emails ({uploadSummary.skipped.length})</summary>
            <ul class="tree-list sm">
              {#each uploadSummary.skipped as skip}
                <li><code>{skip.fileName}</code> — {skip.reason}</li>
              {/each}
            </ul>
          </details>
        {/if}
        {#if uploadSummary.failures && uploadSummary.failures.length > 0}
          <details>
            <summary class="sm txt-bad">Failed files ({uploadSummary.failures.length})</summary>
            <ul class="tree-list sm">
              {#each uploadSummary.failures as fail}
                <li><code>{fail.fileName}</code> — {fail.reason}</li>
              {/each}
            </ul>
          </details>
        {/if}
        {#if uploadSummary.unknownDomains && uploadSummary.unknownDomains.length > 0}
          <p class="dim sm">
            Unknown policy domains found: {uploadSummary.unknownDomains.map((u) => u.policyDomain).join(', ')} (choose below).
          </p>
        {/if}
      </section>
    {/each}

    {#if pendingUnknown.length > 0}
      <section class="panel stack">
        <div class="card-top">
          <h2>Unknown policy domains</h2>
          {#if pendingUnknown.length > 1}
            <button
              class="b p sm-btn"
              type="button"
              disabled={resolvingUnknown}
              onclick={addAllUnknown}
            >
              Add all ({pendingUnknown.length})
            </button>
          {/if}
        </div>
        <p class="dim sm">
          Choices remain available if you switch screens or upload more files. Closing the app drops unsaved reports for unknown domains.
        </p>
        <label class="field">
          <span class="sm dim">Client for added domains</span>
          <select bind:value={unknownClientId} disabled={resolvingUnknown}>
            {#each sortedClients as c}
              <option value={c.id}>{c.name}</option>
            {/each}
          </select>
        </label>
        {#if checkingUnknown}
          <div class="panel">
            <p class="dim sm">
              {checkProgress
                ? `${checkProgress.completed} of ${checkProgress.total}: ${checkProgress.currentDomain}`
                : 'Checking DNS...'}
            </p>
            <progress class="progress-bar" max={100} value={checkPct}></progress>
          </div>
        {/if}
        {#each pendingUnknown as unk}
          <div class="banner">
            <span><b>{unk.policyDomain}</b> ({unk.reportCount} report{unk.reportCount === 1 ? '' : 's'})</span>
            <div class="acts">
              <button
                class="b p sm-btn"
                type="button"
                disabled={resolvingUnknown}
                onclick={() => resolveUnknown(unk.policyDomain, 'add')}
              >
                Add domain
              </button>
              <button
                class="b sm-btn"
                type="button"
                disabled={resolvingUnknown}
                onclick={() => resolveUnknown(unk.policyDomain, 'ignore')}
              >
                Ignore
              </button>
            </div>
          </div>
        {/each}
      </section>
    {/if}
  </div>
{/if}
