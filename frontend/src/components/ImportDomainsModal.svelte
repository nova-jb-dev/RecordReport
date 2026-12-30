<script lang="ts">
  import Modal from './Modal.svelte';
  import { errorMessage, getAPI, type CheckProgressEvent } from '../lib/api';
  import type {
    CheckDomainResultDTO,
    CheckSummaryDTO,
    ClientDTO,
    DomainImportPreviewDTO,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';

  interface Props {
    open: boolean;
    clients: ClientDTO[];
    initialClientId?: number;
    onClose: () => void;
    onToast: (msg: string) => void;
    onCompleted: (summary: CheckSummaryDTO) => void | Promise<void>;
  }

  let { open, clients, initialClientId = 0, onClose, onToast, onCompleted }: Props = $props();

  let preview = $state<DomainImportPreviewDTO | null>(null);
  let fallbackClientId = $state(0);
  let initialFallbackId = $state(0);
  let loadingFile = $state(false);
  let savingTemplate = $state(false);
  let running = $state(false);
  let errorText = $state('');
  let progress = $state<CheckProgressEvent | null>(null);
  let summary = $state<CheckSummaryDTO | null>(null);
  let movedIds = $state<Record<number, boolean>>({});
  let wasOpen = false;

  let sortedClients = $derived.by(() => {
    const sys = clients.filter((c) => c.isSystem);
    const custom = [...clients.filter((c) => !c.isSystem)].sort((a, b) =>
      a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }),
    );
    return [...sys, ...custom];
  });

  $effect(() => {
    if (open && !wasOpen) {
      wasOpen = true;
      preview = null;
      loadingFile = false;
      savingTemplate = false;
      running = false;
      errorText = '';
      progress = null;
      summary = null;
      movedIds = {};
      let nextId = initialClientId > 0 ? initialClientId : 0;
      if (nextId <= 0) {
        const unassigned = clients.find((c) => c.isSystem);
        nextId = unassigned ? unassigned.id : clients[0]?.id ?? 0;
      }
      fallbackClientId = nextId;
      initialFallbackId = nextId;
    } else if (!open && wasOpen) {
      wasOpen = false;
    }
  });

  $effect(() => {
    if (!open) return;
    const off = getAPI().onEvent('check:progress', (payload) => {
      progress = payload as CheckProgressEvent;
    });
    return () => off();
  });

  let otherClientResults = $derived.by(() =>
    (summary?.results ?? []).filter((r) => r.alreadyInOtherClient && !movedIds[r.domainId]),
  );

  let fallbackClientName = $derived.by(
    () => clients.find((c) => c.id === fallbackClientId)?.name ?? 'Unassigned',
  );

  let needsFallbackPicker = $derived(
    Boolean(preview) && (!preview!.structured || preview!.unassignedCount > 0),
  );

  let isDirty = $derived(
    open && !running && summary === null && (preview !== null || fallbackClientId !== initialFallbackId),
  );

  async function downloadTemplate() {
    if (!getAPI().saveDomainImportTemplate || savingTemplate) return;
    savingTemplate = true;
    errorText = '';
    try {
      const savedPath = await getAPI().saveDomainImportTemplate!();
      if (savedPath) {
        onToast('Template saved');
      }
    } catch (err) {
      errorText = errorMessage(err);
    } finally {
      savingTemplate = false;
    }
  }

  async function chooseFile() {
    if (!getAPI().openDomainImportFile || loadingFile || running) return;
    loadingFile = true;
    errorText = '';
    summary = null;
    movedIds = {};
    try {
      const res = await getAPI().openDomainImportFile!();
      if (res && (res.fileName || (res.rows?.length ?? 0) > 0 || (res.rejected?.length ?? 0) > 0)) {
        preview = res;
      }
    } catch (err) {
      errorText = errorMessage(err);
    } finally {
      loadingFile = false;
    }
  }

  async function submit(e: Event) {
    e.preventDefault();
    if (!preview || preview.rows.length === 0 || running || !getAPI().importDomainsFromFile) return;
    running = true;
    errorText = '';
    summary = null;
    movedIds = {};
    progress = null;
    try {
      const res = await getAPI().importDomainsFromFile!({
        fallbackClientId,
        rows: preview.rows,
      });
      summary = res;
      onToast(
        res.cancelled
          ? `Cancelled: ${res.results.length} of ${res.total} checked`
          : `Imported and checked ${res.total} domain(s)`,
      );
      await onCompleted(res);
      const hasConflicts = (res.results ?? []).some((r) => r.alreadyInOtherClient);
      if (!hasConflicts && !res.cancelled) {
        onClose();
      }
    } catch (err) {
      errorText = errorMessage(err);
    } finally {
      running = false;
    }
  }

  async function cancelRun() {
    await getAPI().cancelCheck();
    onToast('Stopping check...');
  }

  async function moveHere(row: CheckDomainResultDTO) {
    if (!getAPI().moveDomainsToClient) return;
    const destId = row.targetClientId && row.targetClientId > 0 ? row.targetClientId : fallbackClientId;
    const destName = row.targetClientName || fallbackClientName;
    try {
      await getAPI().moveDomainsToClient!(destId, [row.domainId]);
      movedIds = { ...movedIds, [row.domainId]: true };
      onToast(`Moved ${row.fqdn} to ${destName}`);
      if (summary) {
        await onCompleted(summary);
      }
    } catch (err) {
      onToast(errorMessage(err));
    }
  }
</script>

{#if open}
  <Modal titleId="import-domains-title" title="Import domains from a file" dirty={isDirty} onClose={onClose}>
    <form id="import-domains-form" class="stack" onsubmit={submit}>
      <p class="dim sm">
        Choose a <code>.csv</code> file using the template (<code>domain, client, dns_host, notes</code>) to
        create clients with their DNS host and notes and auto-assign domains, or choose a plain <code>.txt</code>
        domain list.
      </p>

      <div class="acts">
        <button class="b p" type="button" disabled={loadingFile || running} onclick={chooseFile}>
          {loadingFile ? 'Reading file...' : preview ? 'Choose another file' : 'Choose file (.csv or .txt)'}
        </button>
        <button class="b" type="button" disabled={savingTemplate || running} onclick={downloadTemplate}>
          {savingTemplate ? 'Saving...' : 'Download template (.csv)'}
        </button>
      </div>

      {#if errorText}
        <div class="banner bad-box" role="alert">
          <span>{errorText}</span>
        </div>
      {/if}

      {#if preview}
        <div class="panel stack">
          <p class="sm">
            <b>{preview.fileName || 'Selected file'}</b>: <b>{preview.rows.length}</b> valid domain(s) ready
            {#if preview.duplicatesCount > 0}
              · {preview.duplicatesCount} duplicate(s) skipped
            {/if}
            {#if preview.rejected && preview.rejected.length > 0}
              · <span class="txt-warn">{preview.rejected.length} invalid skipped</span>
            {/if}
            {#if preview.truncated}
              · <span class="txt-warn">capped at 1,000 domains per import</span>
            {/if}
          </p>

          {#if preview.newClients && preview.newClients.length > 0}
            <div>
              <p class="sm"><b>New clients to create ({preview.newClients.length}):</b></p>
              <ul class="tree-list sm">
                {#each preview.newClients as cl}
                  <li>
                    <b>{cl.name}</b> ({cl.domainCount} {cl.domainCount === 1 ? 'domain' : 'domains'})
                    {#if cl.dnsHost}
                      · Provider: {cl.dnsHost}
                    {/if}
                    {#if cl.notes}
                      — <span class="dim">{cl.notes}</span>
                    {/if}
                  </li>
                {/each}
              </ul>
            </div>
          {/if}

          {#if preview.existingClients && preview.existingClients.length > 0}
            <div>
              <p class="sm"><b>Existing clients matched ({preview.existingClients.length}):</b></p>
              <ul class="tree-list sm">
                {#each preview.existingClients as cl}
                  <li>
                    <b>{cl.name}</b> ({cl.domainCount} {cl.domainCount === 1 ? 'domain' : 'domains'})
                    {#if cl.willFillDnsHost || cl.willFillNotes}
                      · <span class="dim">will fill blank {[cl.willFillDnsHost ? 'DNS host' : '', cl.willFillNotes ? 'notes' : ''].filter(Boolean).join(' and ')}</span>
                    {/if}
                  </li>
                {/each}
              </ul>
            </div>
          {/if}

          {#if preview.rejected && preview.rejected.length > 0}
            <details>
              <summary class="sm dim">View skipped entries ({preview.rejected.length})</summary>
              <ul class="tree-list sm">
                {#each preview.rejected as item}
                  <li><code>{item.Raw}</code> — {item.Reason}</li>
                {/each}
              </ul>
            </details>
          {/if}
        </div>

        {#if needsFallbackPicker}
          <label class="field">
            <span class="sm">
              <b>
                {preview.structured
                  ? `Client for ${preview.unassignedCount} domain(s) with no client column`
                  : 'Assign imported domains to client'}
              </b>
            </span>
            <select bind:value={fallbackClientId} disabled={running}>
              {#each sortedClients as c}
                <option value={c.id}>{c.name}</option>
              {/each}
            </select>
          </label>
        {/if}
      {/if}

      {#if running}
        <div class="panel">
          <p class="sm">
            {progress ? `${progress.completed} of ${progress.total}: ${progress.currentDomain}` : 'Importing and checking domains...'}
          </p>
          <progress
            class="progress-bar"
            max={100}
            value={progress && progress.total > 0 ? Math.min(100, Math.round((progress.completed / progress.total) * 100)) : 0}
          ></progress>
        </div>
      {/if}

      {#if summary && otherClientResults.length > 0}
        <div class="stack">
          <p class="sm"><b>Already belonging to another client (left where they are):</b></p>
          {#each otherClientResults as row}
            <div class="banner">
              <span class="sm">
                <b>{row.fqdn}</b> is already under <b>{row.clientName}</b>.
              </span>
              <button class="b sm-btn" type="button" onclick={() => moveHere(row)}>
                Move to {row.targetClientName || fallbackClientName}
              </button>
            </div>
          {/each}
        </div>
      {/if}
    </form>

    {#snippet footer(requestClose)}
      <button
        class="b p"
        type="submit"
        form="import-domains-form"
        disabled={running || !preview || preview.rows.length === 0}
      >
        {running ? 'Checking...' : 'Import and check'}
      </button>
      {#if running}
        <button class="b danger" type="button" onclick={cancelRun}>Cancel check</button>
      {:else}
        <button class="b" type="button" onclick={requestClose}>
          {summary && otherClientResults.length > 0 ? 'Done' : 'Cancel'}
        </button>
      {/if}
    {/snippet}
  </Modal>
{/if}
