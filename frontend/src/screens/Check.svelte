<script lang="ts">
  import DomainCheckRow from '../components/DomainCheckRow.svelte';
  import Icon from '../components/Icon.svelte';
  import { errorMessage, getAPI, type CheckProgressEvent } from '../lib/api';
  import type {
    CheckDomainResultDTO,
    CheckSummaryDTO,
    ClientDTO,
    ParseDomainPreview,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';

  interface Props {
    onNavigate: (view: string, domainId?: number) => void;
    onToast: (msg: string) => void;
  }

  let { onNavigate, onToast }: Props = $props();

  let rawInput = $state('');
  let clients = $state<ClientDTO[]>([]);
  let selectedClientId = $state(0);
  let preview = $state<ParseDomainPreview | null>(null);
  let summary = $state<CheckSummaryDTO | null>(null);
  let running = $state(false);
  let progress = $state<CheckProgressEvent | null>(null);
  let checkError = $state('');
  let movedIds = $state<Record<number, boolean>>({});

  async function initLoad() {
    try {
      const [dash, last] = await Promise.all([getAPI().getDashboard(), getAPI().getLatestCheckSummary()]);
      clients = dash.clients;
      if (selectedClientId === 0) {
        const unassigned = dash.clients.find((c) => c.isSystem);
        selectedClientId = unassigned ? unassigned.id : dash.clients[0]?.id ?? 0;
      }
      if (last && last.total > 0) {
        summary = last;
      }
    } catch (e) {
      checkError = errorMessage(e);
    }
  }

  $effect(() => {
    void initLoad();
    const offProgress = getAPI().onEvent('check:progress', (payload) => {
      progress = payload as CheckProgressEvent;
    });
    const offDone = getAPI().onEvent('check:done', (payload) => {
      summary = payload as CheckSummaryDTO;
      running = false;
    });
    return () => {
      offProgress();
      offDone();
    };
  });

  async function updatePreview() {
    if (!rawInput.trim()) {
      preview = null;
      return;
    }
    try {
      preview = await getAPI().parseDomainInput(rawInput);
    } catch {
      preview = null;
    }
  }

  async function pickFile() {
    checkError = '';
    try {
      const res = await getAPI().openDomainListFile();
      if (res.accepted.length > 0 || res.rejected.length > 0) {
        rawInput = res.accepted.join('\n');
        preview = res;
        onToast(`Loaded ${res.accepted.length} domain(s) from file`);
      }
    } catch (e) {
      checkError = errorMessage(e);
    }
  }

  async function startCheck() {
    checkError = '';
    running = true;
    progress = null;
    movedIds = {};
    try {
      const res = await getAPI().startBulkCheck({
        clientId: selectedClientId,
        rawInput,
      });
      summary = res;
      onToast(
        res.cancelled
          ? `Cancelled: ${res.results.length} of ${res.total} checked`
          : `Checked ${res.total} domain(s)`,
      );
    } catch (e) {
      checkError = errorMessage(e);
    } finally {
      running = false;
    }
  }

  async function recheckFailed() {
    checkError = '';
    running = true;
    progress = null;
    try {
      const res = await getAPI().recheckFailed();
      summary = res;
      onToast(
        res.cancelled
          ? `Cancelled: ${res.results.length} of ${res.total} checked`
          : `Rechecked ${res.total} domain(s)`,
      );
    } catch (e) {
      checkError = errorMessage(e);
    } finally {
      running = false;
    }
  }

  async function cancelCheck() {
    await getAPI().cancelCheck();
    onToast('Stopping check...');
  }

  let targetClientName = $derived.by(
    () => clients.find((c) => c.id === selectedClientId)?.name ?? '',
  );

  async function moveHere(res: CheckDomainResultDTO) {
    if (!getAPI().moveDomainsToClient || selectedClientId <= 0) return;
    try {
      await getAPI().moveDomainsToClient!(selectedClientId, [res.domainId]);
      movedIds = { ...movedIds, [res.domainId]: true };
      onToast(`Moved ${res.fqdn} to ${targetClientName || 'client'}`);
    } catch (e) {
      checkError = errorMessage(e);
    }
  }

  function routeText(route: string, cached: boolean): string {
    if (!cached && route === 'direct') return 'Direct authoritative DNS (port 53)';
    if (route === 'doh_cloudflare') return 'Cloudflare DNS-over-HTTPS (answers may be cached)';
    if (route === 'doh_google') return 'Google DNS-over-HTTPS (answers may be cached)';
    return route;
  }

  let failedOrErroredCount = $derived.by(() => {
    if (!summary) return 0;
    return summary.failCount + summary.errorCount + summary.updatingCount;
  });

  let progressPct = $derived.by(() => {
    if (!progress || progress.total <= 0) return 0;
    return Math.min(100, Math.round((progress.completed / progress.total) * 100));
  });
</script>

<div class="head">
  <div>
    <h1>Check domains</h1>
    <p>Paste one per line, or a list separated by commas, URLs, emails, or CSV.</p>
  </div>
</div>

{#if checkError}
  <div class="banner bad-box mb-12" role="alert">
    <span>{checkError}</span>
  </div>
{/if}

<div class="two">
  <div class="stack">
    <label class="field">
      <span class="sm dim">Assign new domains to client</span>
      <select bind:value={selectedClientId} disabled={running}>
        {#each clients as c}
          <option value={c.id}>{c.name}</option>
        {/each}
      </select>
    </label>

    <textarea
      rows={8}
      aria-label="Domains to check"
      spellcheck={false}
      placeholder="example.com&#10;mail.example.org"
      bind:value={rawInput}
      oninput={updatePreview}
      disabled={running}
    ></textarea>

    {#if preview}
      <div class="panel">
        <p class="sm">
          <b>{preview.accepted.length}</b> valid domain(s) ready
          {#if preview.rejected.length > 0}
            · <span class="txt-warn">{preview.rejected.length} skipped</span>
          {/if}
          {#if preview.truncated}
            · <span class="txt-warn">capped at 1,000 domains per batch</span>
          {/if}
        </p>
        {#if preview.rejected.length > 0}
          <details class="mt-8">
            <summary class="sm dim">View skipped entries ({preview.rejected.length})</summary>
            <ul class="tree-list sm">
              {#each preview.rejected as item}
                <li><code>{item.Raw}</code> — {item.Reason}</li>
              {/each}
            </ul>
          </details>
        {/if}
      </div>
    {/if}

    <div class="acts">
      <button
        class="b p"
        type="button"
        disabled={running || !rawInput.trim()}
        onclick={startCheck}
      >
        {running ? 'Checking...' : 'Check these domains'}
      </button>
      <button class="b" type="button" disabled={running} onclick={pickFile}>Open a file</button>
      {#if running}
        <button class="b danger" type="button" onclick={cancelCheck}>Cancel</button>
      {/if}
    </div>
  </div>

  <div class="panel stack">
    {#if running}
      <h2>Checking DNS...</h2>
      <p class="dim sm">
        {#if progress}
          {progress.completed} of {progress.total} checked · Current: <code>{progress.currentDomain}</code>
        {:else}
          Discovering authoritative nameservers...
        {/if}
      </p>
      <progress class="progress-bar full-w" max={100} value={progressPct}></progress>
    {:else if summary && summary.total > 0}
      {#if summary.cancelled}
        <h2>Cancelled: {summary.results.length} of {summary.total} checked</h2>
      {:else}
        <h2>
          {summary.passCount + summary.notesCount} pass, {summary.failCount} fail
          {#if summary.errorCount > 0}
            , {summary.errorCount} couldn't check
          {/if}
          {#if summary.updatingCount > 0}
            , {summary.updatingCount} still updating
          {/if}
        </h2>
      {/if}
      <p class="dim sm">
        Route: {routeText(summary.dnsRoute, summary.cachedWarning)}.
        {#if summary.cachedWarning}
          Port 53 was unreachable for at least one lookup, so cached DoH answers were used.
        {/if}
      </p>
      <button
        class="b p"
        type="button"
        disabled={failedOrErroredCount === 0}
        onclick={recheckFailed}
      >
        <Icon name="check" />
        Recheck {failedOrErroredCount} that failed
      </button>
    {:else}
      <h2>Ready to check</h2>
      <p class="dim sm">
        RecordReport queries each domain's authoritative nameservers directly on port 53 and only
        falls back to DNS-over-HTTPS when port 53 is blocked.
      </p>
    {/if}
  </div>
</div>

{#if summary && summary.results.length > 0}
  <div class="mt-26">
    {#each summary.results as res}
      <DomainCheckRow
        domainId={res.domainId}
        fqdn={res.fqdn}
        spfStatus={res.spfStatus}
        dkimStatus={res.dkimStatus}
        dmarcStatus={res.dmarcStatus}
        overallStatus={res.overallStatus}
        errorDetail={res.errorDetail}
        findings={res.findings ?? []}
        defaultOpen={res.overallStatus === 'fail' || res.overallStatus === 'couldnt_check' || res.overallStatus === 'still_updating'}
        alreadyInClientName={res.alreadyInOtherClient && !movedIds[res.domainId] ? res.clientName : ''}
        targetClientName={targetClientName}
        onMoveHere={() => moveHere(res)}
        onOpenDomain={(id) => onNavigate('domain', id)}
      />
    {/each}
  </div>
{/if}
