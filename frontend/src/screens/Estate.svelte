<script lang="ts">
  import { tick } from 'svelte';
  import AddDomainsModal from '../components/AddDomainsModal.svelte';
  import Icon from '../components/Icon.svelte';
  import ImportDomainsModal from '../components/ImportDomainsModal.svelte';
  import Modal from '../components/Modal.svelte';
  import Tag from '../components/Tag.svelte';
  import { errorMessage, getAPI, statusTagKind, type CheckProgressEvent } from '../lib/api';
  import type {
    CheckDomainResultDTO,
    CheckSummaryDTO,
    EstateClientGroup,
    EstateData,
    EstateDomainItem,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';

  interface Props {
    searchQuery?: string;
    clientFilter?: number;
    stageFilter?: string;
    onFilterChange?: (next: {
      searchQuery: string;
      clientFilter: number;
      stageFilter: string;
    }) => void;
    onNavigate: (view: string, id?: number) => void;
    onToast: (msg: string) => void;
    onLoaded?: () => void;
  }

  let {
    searchQuery = '',
    clientFilter = 0,
    stageFilter = '',
    onFilterChange,
    onNavigate,
    onToast,
    onLoaded,
  }: Props = $props();

  let data = $state<EstateData | null>(null);
  let loading = $state(true);
  let loadError = $state('');

  let q = $state('');
  let selectedClient = $state(0);
  let selectedStage = $state('');

  let exportingEstate = $state(false);
  let pendingExportFormat = $state<'csv' | 'pdf' | null>(null);

  $effect(() => {
    q = searchQuery;
    selectedClient = clientFilter;
    selectedStage = stageFilter;
  });

  function updateFilters(
    nextQ: string,
    nextClient: number,
    nextStage: string,
  ) {
    q = nextQ;
    selectedClient = nextClient;
    selectedStage = nextStage;
    onFilterChange?.({
      searchQuery: nextQ,
      clientFilter: nextClient,
      stageFilter: nextStage,
    });
  }

  let showNewClient = $state(false);
  let clientNameInput = $state('');
  let clientDnsHostInput = $state('');
  let clientNotesInput = $state('');
  let clientDomainsInput = $state('');
  let clientSaving = $state(false);
  let newClientChecking = $state(false);
  let newClientProgress = $state<CheckProgressEvent | null>(null);
  let newClientError = $state('');
  let newClientCreatedId = $state(0);
  let newClientCreatedName = $state('');
  let newClientSummary = $state<CheckSummaryDTO | null>(null);
  let newClientMovedIds = $state<Record<number, boolean>>({});
  let newClientOtherResults = $derived.by(() =>
    (newClientSummary?.results ?? []).filter(
      (r) => r.alreadyInOtherClient && !newClientMovedIds[r.domainId],
    ),
  );
  let newClientDirty = $derived(
    showNewClient &&
      !clientSaving &&
      !newClientChecking &&
      newClientSummary === null &&
      (clientNameInput !== '' ||
        clientDnsHostInput !== '' ||
        clientNotesInput !== '' ||
        clientDomainsInput !== ''),
  );

  let showAddDomains = $state(false);
  let showImportDomains = $state(false);
  let notifiedLoaded = false;

  $effect(() => {
    if (!showNewClient) return;
    const off = getAPI().onEvent('check:progress', (payload) => {
      if (newClientChecking) {
        newClientProgress = payload as CheckProgressEvent;
      }
    });
    return () => off();
  });

  export async function refresh() {
    loading = true;
    loadError = '';
    try {
      if (getAPI().getEstate) {
        data = await getAPI().getEstate!();
      } else {
        // Fallback for older mock objects that only provide getDashboard.
        const dash = await getAPI().getDashboard();
        const byClient = new Map<number, EstateDomainItem[]>();
        const fixByClient = new Map<number, number>();
        for (const d of dash.domains) {
          const item: EstateDomainItem = {
            id: d.id,
            clientId: d.clientId,
            clientName: d.clientName,
            fqdn: d.fqdn,
            isParked: d.isParked,
            managedByParent: d.managedByParent,
            currentStage: d.currentStage,
            stageLabel: d.stageLabel,
            regressionFlagged: d.regressionFlagged,
            overallStatus: d.overallStatus,
            spfStatus: d.spfStatus,
            dkimStatus: d.dkimStatus,
            dmarcStatus: d.dmarcStatus,
            missingRua: d.missingRua,
            lastCheckedAt: d.lastCheckedAt,
            nextReviewDue: d.nextReviewDue,
            reviewStatus: d.reviewStatus,
            daysUntilDue: d.daysUntilDue,
          };
          const arr = byClient.get(d.clientId) ?? [];
          arr.push(item);
          byClient.set(d.clientId, arr);
          if (d.currentStage === 'fix_records') {
            fixByClient.set(d.clientId, (fixByClient.get(d.clientId) ?? 0) + 1);
          }
        }
        const unassigned: EstateClientGroup[] = [];
        const custom: EstateClientGroup[] = [];
        for (const c of dash.clients) {
          const doms = byClient.get(c.id) ?? [];
          const grp: EstateClientGroup = {
            id: c.id,
            name: c.name,
            dnsHost: c.dnsHost ?? '',
            notes: c.notes,
            isSystem: c.isSystem,
            domainCount: doms.length,
            fixCount: fixByClient.get(c.id) ?? 0,
            domains: doms,
          };
          if (c.isSystem) {
            if (doms.length > 0) unassigned.push(grp);
          } else {
            custom.push(grp);
          }
        }
        custom.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
        data = {
          clients: dash.clients,
          groups: [...unassigned, ...custom],
          stageCounts: dash.stageCounts,
          totalClients: custom.length,
          totalDomains: dash.stageCounts.total,
          fixCount: dash.fixCount,
          overdueCount: dash.overdueCount,
          missingRuaCount: dash.domains.filter((d) => d.missingRua).length,
        };
      }
    } catch (e) {
      loadError = errorMessage(e);
    } finally {
      loading = false;
      if (data && !notifiedLoaded) {
        notifiedLoaded = true;
        await tick();
        onLoaded?.();
      }
    }
  }

  $effect(() => {
    void refresh();
  });

  function stageIndex(key: string): number {
    switch (key) {
      case 'fix_records':
        return 0;
      case 'monitor':
        return 1;
      case 'quarantine':
        return 2;
      case 'reject':
        return 3;
      default:
        return 0;
    }
  }

  function domainSummaryText(count: number, fix: number): string {
    const base = `${count} ${count === 1 ? 'domain' : 'domains'}`;
    return fix > 0 ? `${base}, ${fix} to fix` : base;
  }

  function formatEstateStage(dom: EstateDomainItem): string {
    if (dom.regressionFlagged) return `${dom.stageLabel}, record dropped`;
    if (dom.managedByParent) return `Managed by ${dom.managedByParent}`;
    if (dom.overallStatus === 'not_checked') return 'Not checked yet';
    if (dom.reviewStatus === 'overdue') {
      const days = Math.abs(dom.daysUntilDue);
      return `Overdue by ${days} ${days === 1 ? 'day' : 'days'}`;
    }
    if (dom.missingRua) {
      return `${dom.stageLabel} · No RUA`;
    }
    if (dom.reviewStatus === 'due_today') return `${dom.stageLabel}, due today`;
    if (dom.nextReviewDue) return `${dom.stageLabel}, ${dom.nextReviewDue}`;
    return dom.stageLabel;
  }

  function stageLabelByKey(key: string): string {
    switch (key) {
      case 'fix_records':
        return 'Fix records';
      case 'monitor':
        return 'Monitor';
      case 'quarantine':
        return 'Quarantine';
      case 'reject':
        return 'Reject';
      case 'missing_rua':
        return 'Missing RUA';
      default:
        return key;
    }
  }

  let hasActiveFilters = $derived(
    selectedClient > 0 || selectedStage !== '' || q.trim() !== '',
  );

  let activeFiltersSummary = $derived.by(() => {
    const parts: string[] = [];
    if (selectedClient > 0) {
      const cl = data?.clients.find((c) => c.id === selectedClient);
      parts.push(cl ? `Client: ${cl.name}` : `Client #${selectedClient}`);
    }
    if (selectedStage) {
      parts.push(stageLabelByKey(selectedStage));
    }
    if (q.trim()) {
      parts.push(`Search: "${q.trim()}"`);
    }
    return parts.join(' · ');
  });

  async function runEstateExport(format: 'csv' | 'pdf', useFilters: boolean) {
    const fn = format === 'pdf' ? getAPI().exportEstatePDF : getAPI().exportEstateCSV;
    if (!fn || exportingEstate) return;
    pendingExportFormat = null;
    exportingEstate = true;
    const isMissingRuaStage = selectedStage === 'missing_rua';
    try {
      const saved = await fn({
        useFilters,
        clientId: useFilters ? selectedClient : 0,
        stage: useFilters && !isMissingRuaStage ? selectedStage : '',
        query: useFilters ? q.trim() : '',
        missingRua: useFilters && isMissingRuaStage,
      });
      if (saved) {
        onToast(format === 'pdf' ? 'Estate PDF exported' : 'Estate CSV exported');
      }
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      exportingEstate = false;
    }
  }

  function requestEstateExport(format: 'csv' | 'pdf') {
    if (exportingEstate) return;
    if (hasActiveFilters) {
      pendingExportFormat = format;
      return;
    }
    void runEstateExport(format, false);
  }

  let clientOptions = $derived.by(() => {
    if (!data) return [];
    const sys = data.clients.filter((c) => c.isSystem && c.domainCount > 0);
    const custom = [...data.clients.filter((c) => !c.isSystem)].sort((a, b) =>
      a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }),
    );
    return [...sys, ...custom];
  });

  let stageOptionCounts = $derived.by(() => {
    const counts = {
      all: 0,
      fix_records: 0,
      monitor: 0,
      quarantine: 0,
      reject: 0,
      missing_rua: 0,
    };
    if (!data) return counts;
    const term = q.trim().toLowerCase();
    for (const grp of data.groups) {
      if (selectedClient > 0 && grp.id !== selectedClient) continue;
      if (grp.isSystem && grp.domains.length === 0) continue;
      const clientMatches =
        term !== '' &&
        (grp.name.toLowerCase().includes(term) ||
          (grp.dnsHost ?? '').toLowerCase().includes(term) ||
          grp.notes.toLowerCase().includes(term));
      for (const d of grp.domains) {
        if (term && !clientMatches && !d.fqdn.toLowerCase().includes(term)) continue;
        counts.all++;
        if (d.currentStage === 'fix_records') counts.fix_records++;
        else if (d.currentStage === 'monitor') counts.monitor++;
        else if (d.currentStage === 'quarantine') counts.quarantine++;
        else if (d.currentStage === 'reject') counts.reject++;
        if (d.missingRua) counts.missing_rua++;
      }
    }
    return counts;
  });

  let filteredGroups = $derived.by(() => {
    if (!data) return [] as { group: EstateClientGroup; visibleDomains: EstateDomainItem[] }[];
    const term = q.trim().toLowerCase();
    const out: { group: EstateClientGroup; visibleDomains: EstateDomainItem[] }[] = [];

    for (const grp of data.groups) {
      if (selectedClient > 0 && grp.id !== selectedClient) continue;
      if (grp.isSystem && grp.domains.length === 0) continue;

      const clientMatches =
        term !== '' &&
        (grp.name.toLowerCase().includes(term) ||
          (grp.dnsHost ?? '').toLowerCase().includes(term) ||
          grp.notes.toLowerCase().includes(term));

      const visibleDomains = grp.domains.filter((d) => {
        if (selectedStage === 'missing_rua') {
          if (!d.missingRua) return false;
        } else if (selectedStage && d.currentStage !== selectedStage) {
          return false;
        }
        if (!term) return true;
        return clientMatches || d.fqdn.toLowerCase().includes(term);
      });

      const showEmptyCustom =
        !grp.isSystem &&
        grp.domains.length === 0 &&
        !selectedStage &&
        (!term || clientMatches);
      if (visibleDomains.length === 0 && !showEmptyCustom) continue;

      out.push({ group: grp, visibleDomains });
    }
    return out;
  });

  function protoTitle(name: string, st: string): string {
    const map: Record<string, string> = {
      ok: 'pass',
      mon: 'monitoring (p=none with RUA)',
      norua: 'missing RUA (no reporting address)',
      warn: 'warning',
      fail: 'fail',
      rev: 'review',
      off: 'not needed',
      err: 'error',
    };
    return `${name}: ${map[st] ?? st}`;
  }

  function resetNewClientState() {
    clientNameInput = '';
    clientDnsHostInput = '';
    clientNotesInput = '';
    clientDomainsInput = '';
    clientSaving = false;
    newClientChecking = false;
    newClientProgress = null;
    newClientError = '';
    newClientCreatedId = 0;
    newClientCreatedName = '';
    newClientSummary = null;
    newClientMovedIds = {};
  }

  function openNewClient() {
    resetNewClientState();
    showNewClient = true;
  }

  async function saveNewClient(e: Event) {
    e.preventDefault();
    if (clientSaving || newClientChecking) return;
    clientSaving = true;
    newClientError = '';
    newClientSummary = null;
    newClientMovedIds = {};
    newClientProgress = null;
    try {
      const created = await getAPI().createClient(clientNameInput, clientNotesInput, clientDnsHostInput);
      newClientCreatedId = created.id;
      newClientCreatedName = created.name;
      const rawDomains = clientDomainsInput.trim();
      if (!rawDomains) {
        onToast('Client added');
        showNewClient = false;
        resetNewClientState();
        await refresh();
        return;
      }
      clientSaving = false;
      newClientChecking = true;
      const res = await getAPI().startBulkCheck({ clientId: created.id, rawInput: rawDomains });
      newClientSummary = res;
      onToast(
        res.cancelled
          ? `Added ${created.name}; cancelled check (${res.results.length} of ${res.total} checked)`
          : `Added ${created.name} and checked ${res.total} domain(s)`,
      );
      await refresh();
      const hasConflicts = (res.results ?? []).some((r) => r.alreadyInOtherClient);
      if (!hasConflicts && !res.cancelled) {
        showNewClient = false;
        resetNewClientState();
      }
    } catch (err) {
      newClientError = errorMessage(err);
      if (newClientCreatedId > 0) {
        await refresh();
      }
    } finally {
      clientSaving = false;
      newClientChecking = false;
    }
  }

  async function cancelNewClientCheck() {
    await getAPI().cancelCheck();
    onToast('Stopping check...');
  }

  async function moveNewClientConflict(row: CheckDomainResultDTO) {
    if (!getAPI().moveDomainsToClient || newClientCreatedId <= 0) return;
    try {
      await getAPI().moveDomainsToClient!(newClientCreatedId, [row.domainId]);
      newClientMovedIds = { ...newClientMovedIds, [row.domainId]: true };
      onToast(`Moved ${row.fqdn} to ${newClientCreatedName}`);
      await refresh();
    } catch (err) {
      onToast(errorMessage(err));
    }
  }
</script>

{#if loading && !data}
  <p class="dim">Loading estate...</p>
{:else if loadError}
  <div class="banner bad-box" role="alert">
    <span>{loadError}</span>
    <button class="b sm-btn" type="button" onclick={refresh}>Try again</button>
  </div>
{:else if data}
  <div class="head">
    <div>
      <h1>Estate</h1>
      <p>
        {data.totalDomains} {data.totalDomains === 1 ? 'domain' : 'domains'} across
        {data.totalClients} {data.totalClients === 1 ? 'client' : 'clients'}.
      </p>
    </div>
    <div class="acts">
      <button class="b" type="button" onclick={openNewClient}>New client</button>
      <button class="b" type="button" onclick={() => onNavigate('reports')}>View reports</button>
      <button class="b" type="button" onclick={() => (showImportDomains = true)}>Import file</button>
      <button class="b p" type="button" onclick={() => (showAddDomains = true)}>Add domains</button>
    </div>
  </div>

  <div class="bar">
    <input
      type="search"
      placeholder="Search clients, domains, DNS hosts or notes"
      aria-label="Search clients, domains, DNS hosts or notes"
      value={q}
      oninput={(e) => updateFilters((e.currentTarget as HTMLInputElement).value, selectedClient, selectedStage)}
    />
    <select
      aria-label="Client"
      class="auto-w"
      value={selectedClient}
      onchange={(e) => updateFilters(q, Number((e.currentTarget as HTMLSelectElement).value), selectedStage)}
    >
      <option value={0}>All clients</option>
      {#each clientOptions as c}
        <option value={c.id}>{c.name}</option>
      {/each}
    </select>
    <select
      aria-label="Stage"
      class="auto-w"
      value={selectedStage}
      onchange={(e) => updateFilters(q, selectedClient, (e.currentTarget as HTMLSelectElement).value)}
    >
      <option value="">All stages ({stageOptionCounts.all})</option>
      <option value="fix_records">Fix records ({stageOptionCounts.fix_records})</option>
      <option value="monitor">Monitor ({stageOptionCounts.monitor})</option>
      <option value="quarantine">Quarantine ({stageOptionCounts.quarantine})</option>
      <option value="reject">Reject ({stageOptionCounts.reject})</option>
      <option value="missing_rua">Missing RUA ({stageOptionCounts.missing_rua})</option>
    </select>
  </div>

  {#if filteredGroups.length === 0}
    <p class="dim mt-20">
      {data.totalDomains === 0 && data.totalClients === 0
        ? 'No clients or domains yet. Use New client or Add domains to get started.'
        : 'Nothing matches. Clear the search or choose another filter.'}
    </p>
  {:else}
    <div id="elist">
      {#each filteredGroups as { group, visibleDomains } (group.id)}
        <section class="cl">
          <div class="clh">
            <h2>
              <a
                href={`#client`}
                onclick={(e) => {
                  e.preventDefault();
                  onNavigate('client', group.id);
                }}
              >
                {group.name}
                <Icon name="go" />
              </a>
            </h2>
            <span class="dim sm">
              {domainSummaryText(group.domainCount, group.fixCount)}{#if !group.isSystem && group.dnsHost}{' '}· Provider: {group.dnsHost}{/if}
            </span>
          </div>

          {#if group.isSystem}
            <p class="nt sm">Open a domain and choose Manage to give it a client.</p>
          {:else if group.notes}
            <p class="nt sm">{group.notes}</p>
          {/if}

          <div class="ers">
            {#if visibleDomains.length === 0}
              <p class="dim sm empty-note-pad">No domains yet. Open the client to add some.</p>
            {:else}
              {#each visibleDomains as dom (dom.id)}
                <a
                  class="er"
                  href={`#domain`}
                  onclick={(e) => {
                    e.preventDefault();
                    onNavigate('domain', dom.id);
                  }}
                >
                  <b>{dom.fqdn}</b>
                  <span class="tri">
                    <Tag kind={statusTagKind(dom.spfStatus)} label="SPF" title={protoTitle('SPF', dom.spfStatus)} />
                    <Tag kind={statusTagKind(dom.dkimStatus)} label="DKIM" title={protoTitle('DKIM', dom.dkimStatus)} />
                    <Tag kind={statusTagKind(dom.dmarcStatus)} label="DMARC" title={protoTitle('DMARC', dom.dmarcStatus)} />
                  </span>
                  <span class="es">
                    <div class={`track ${dom.currentStage === 'fix_records' ? 'f' : ''}`} aria-hidden="true">
                      {#each [0, 1, 2, 3] as idx}
                        <i class={idx <= stageIndex(dom.currentStage) ? 'on' : ''}></i>
                      {/each}
                    </div>
                    <span
                      class={`sm ${
                        dom.reviewStatus === 'overdue' || dom.regressionFlagged
                          ? 'txt-bad'
                          : dom.missingRua
                            ? 'txt-norua'
                            : 'dim'
                      }`}
                    >
                      {formatEstateStage(dom)}
                    </span>
                  </span>
                  <Icon name="go" />
                </a>
              {/each}
            {/if}
          </div>
        </section>
      {/each}
    </div>
  {/if}

  {#if data.totalDomains > 0}
    <section class="panel mt-20">
      <div class="export-bar">
        <div>
          <h2>Export estate</h2>
          <p class="dim sm mt-8">
            Export clients, domains, stages, and SPF, DKIM and DMARC statuses as CSV or PDF.
          </p>
        </div>
        <div class="acts">
          <button
            class="b"
            type="button"
            disabled={exportingEstate}
            onclick={() => requestEstateExport('csv')}
          >
            {exportingEstate ? 'Exporting...' : 'Export CSV'}
          </button>
          <button
            class="b p"
            type="button"
            disabled={exportingEstate}
            onclick={() => requestEstateExport('pdf')}
          >
            {exportingEstate ? 'Exporting...' : 'Export PDF'}
          </button>
        </div>
      </div>
    </section>
  {/if}
{/if}

{#if pendingExportFormat}
  <Modal
    titleId="estate-export-filter-title"
    title="Export with current filters?"
    onClose={() => (pendingExportFormat = null)}
  >
    <p class="sm">
      <b>Filters active:</b> {activeFiltersSummary}
    </p>
    <p class="dim sm">
      Choose Yes to export only the filtered estate list, or export the full estate instead.
    </p>
    {#snippet footer(requestClose)}
      <button
        class="b p"
        type="button"
        onclick={() => runEstateExport(pendingExportFormat!, true)}
      >
        Yes
      </button>
      <button
        class="b"
        type="button"
        onclick={() => runEstateExport(pendingExportFormat!, false)}
      >
        Export full estate
      </button>
      <button class="b t" type="button" onclick={requestClose}>Cancel</button>
    {/snippet}
  </Modal>
{/if}

{#if showNewClient}
  <Modal
    titleId="estate-new-client-title"
    title="New client"
    dirty={newClientDirty}
    onClose={() => {
      resetNewClientState();
      showNewClient = false;
    }}
  >
    <form id="estate-new-client-form" class="stack" onsubmit={saveNewClient}>
      <label class="field">
        <span class="sm"><b>Client name</b></span>
        <input
          type="text"
          required
          maxlength="120"
          bind:value={clientNameInput}
          placeholder="Northgate Motors"
          disabled={clientSaving || newClientChecking}
        />
      </label>
      <label class="field">
        <span class="sm"><b>DNS Host</b></span>
        <input
          type="text"
          maxlength="120"
          bind:value={clientDnsHostInput}
          placeholder="Cloudflare, GoDaddy, 123-reg..."
          disabled={clientSaving || newClientChecking}
        />
      </label>
      <label class="field">
        <span class="sm"><b>Notes</b></span>
        <textarea
          rows="3"
          maxlength="500"
          bind:value={clientNotesInput}
          placeholder="Change windows, contacts..."
          disabled={clientSaving || newClientChecking}
        ></textarea>
        <span class="dim sm">Shown on the client's page and in Estate.</span>
      </label>
      <label class="field">
        <span class="sm"><b>Domains (optional)</b></span>
        <textarea
          rows="4"
          spellcheck="false"
          bind:value={clientDomainsInput}
          placeholder="example.com"
          disabled={clientSaving || newClientChecking}
        ></textarea>
        <span class="dim sm">One per line, or separated by commas. Added and checked when you save.</span>
      </label>

      {#if newClientError}
        <div class="banner bad-box" role="alert">
          <span>{newClientError}</span>
        </div>
      {/if}

      {#if newClientChecking}
        <div class="panel">
          <p class="sm">
            {newClientProgress
              ? `${newClientProgress.completed} of ${newClientProgress.total}: ${newClientProgress.currentDomain}`
              : 'Checking domains...'}
          </p>
          <progress
            class="progress-bar"
            max={100}
            value={newClientProgress && newClientProgress.total > 0
              ? Math.min(100, Math.round((newClientProgress.completed / newClientProgress.total) * 100))
              : 0}
          ></progress>
        </div>
      {/if}

      {#if newClientSummary && newClientOtherResults.length > 0}
        <div class="stack">
          <p class="sm"><b>Already belonging to another client (left where they are):</b></p>
          {#each newClientOtherResults as row}
            <div class="banner">
              <span class="sm">
                <b>{row.fqdn}</b> is already under <b>{row.clientName}</b>.
              </span>
              <button class="b sm-btn" type="button" onclick={() => moveNewClientConflict(row)}>
                Move it here
              </button>
            </div>
          {/each}
        </div>
      {/if}
    </form>
    {#snippet footer(requestClose)}
      {#if newClientSummary && newClientOtherResults.length > 0}
        <button class="b p" type="button" onclick={requestClose}>Done</button>
      {:else}
        <button
          class="b p"
          type="submit"
          form="estate-new-client-form"
          disabled={clientSaving || newClientChecking}
        >
          {#if newClientChecking}
            Checking...
          {:else if clientSaving}
            Saving...
          {:else if clientDomainsInput.trim()}
            Create &amp; check domains
          {:else}
            Save client
          {/if}
        </button>
        {#if newClientChecking}
          <button class="b danger" type="button" onclick={cancelNewClientCheck}>Cancel check</button>
        {:else}
          <button class="b" type="button" onclick={requestClose}>Cancel</button>
        {/if}
      {/if}
    {/snippet}
  </Modal>
{/if}

<AddDomainsModal
  open={showAddDomains}
  clients={data?.clients ?? []}
  initialClientId={selectedClient}
  onClose={() => (showAddDomains = false)}
  onToast={onToast}
  onCompleted={refresh}
/>

<ImportDomainsModal
  open={showImportDomains}
  clients={data?.clients ?? []}
  initialClientId={selectedClient}
  onClose={() => (showImportDomains = false)}
  onToast={onToast}
  onCompleted={refresh}
/>
