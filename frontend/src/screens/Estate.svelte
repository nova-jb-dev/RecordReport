<script lang="ts">
  import AddDomainsModal from '../components/AddDomainsModal.svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import ReportUploadArea from '../components/ReportUploadArea.svelte';
  import Tag from '../components/Tag.svelte';
  import { errorMessage, getAPI, statusTagKind } from '../lib/api';
  import type {
    EstateClientGroup,
    EstateData,
    EstateDomainItem,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';

  interface Props {
    searchQuery?: string;
    clientFilter?: number;
    stageFilter?: string;
    onFilterChange?: (next: { searchQuery: string; clientFilter: number; stageFilter: string }) => void;
    onNavigate: (view: string, id?: number) => void;
    onToast: (msg: string) => void;
  }

  let {
    searchQuery = '',
    clientFilter = 0,
    stageFilter = '',
    onFilterChange,
    onNavigate,
    onToast,
  }: Props = $props();

  let data = $state<EstateData | null>(null);
  let loading = $state(true);
  let loadError = $state('');

  let q = $state('');
  let selectedClient = $state(0);
  let selectedStage = $state('');

  $effect(() => {
    q = searchQuery;
    selectedClient = clientFilter;
    selectedStage = stageFilter;
  });

  function updateFilters(nextQ: string, nextClient: number, nextStage: string) {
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
  let clientNotesInput = $state('');
  let clientSaving = $state(false);
  let newClientDirty = $derived(showNewClient && (clientNameInput !== '' || clientNotesInput !== ''));

  let showAddDomains = $state(false);
  let uploadAreaRef = $state<ReturnType<typeof ReportUploadArea> | undefined>();
  let uploading = $state(false);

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
        };
      }
    } catch (e) {
      loadError = errorMessage(e);
    } finally {
      loading = false;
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
    if (dom.reviewStatus === 'due_today') return `${dom.stageLabel}, due today`;
    if (dom.nextReviewDue) return `${dom.stageLabel}, ${dom.nextReviewDue}`;
    return dom.stageLabel;
  }

  let clientOptions = $derived.by(() => {
    if (!data) return [];
    const sys = data.clients.filter((c) => c.isSystem && c.domainCount > 0);
    const custom = [...data.clients.filter((c) => !c.isSystem)].sort((a, b) =>
      a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }),
    );
    return [...sys, ...custom];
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
        (grp.name.toLowerCase().includes(term) || grp.notes.toLowerCase().includes(term));

      const visibleDomains = grp.domains.filter((d) => {
        if (selectedStage && d.currentStage !== selectedStage) return false;
        if (!term) return true;
        return clientMatches || d.fqdn.toLowerCase().includes(term);
      });

      const showEmptyCustom =
        !grp.isSystem && grp.domains.length === 0 && !selectedStage && (!term || clientMatches);
      if (visibleDomains.length === 0 && !showEmptyCustom) continue;

      out.push({ group: grp, visibleDomains });
    }
    return out;
  });

  function protoTitle(name: string, st: string): string {
    const map: Record<string, string> = {
      ok: 'pass',
      warn: 'warning',
      fail: 'fail',
      rev: 'review',
      off: 'not needed',
      err: 'error',
    };
    return `${name}: ${map[st] ?? st}`;
  }

  function openNewClient() {
    clientNameInput = '';
    clientNotesInput = '';
    showNewClient = true;
  }

  async function saveNewClient(e: Event) {
    e.preventDefault();
    clientSaving = true;
    try {
      await getAPI().createClient(clientNameInput, clientNotesInput);
      onToast('Client added');
      showNewClient = false;
      await refresh();
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      clientSaving = false;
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
      <button class="b" type="button" disabled={uploading} onclick={() => uploadAreaRef?.pickFiles()}>
        Upload reports
      </button>
      <button class="b p" type="button" onclick={() => (showAddDomains = true)}>Add domains</button>
    </div>
  </div>

  <ReportUploadArea
    bind:this={uploadAreaRef}
    bind:uploading
    activeDomainId={0}
    defaultClientId={selectedClient}
    clients={data.clients}
    showDropZone={false}
    onNavigate={onNavigate}
    onToast={onToast}
    onRefreshNeeded={refresh}
  />

  <div class="bar">
    <input
      type="search"
      placeholder="Search clients, domains or notes"
      aria-label="Search clients, domains or notes"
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
      <option value="">All stages</option>
      <option value="fix_records">Fix records</option>
      <option value="monitor">Monitor</option>
      <option value="quarantine">Quarantine</option>
      <option value="reject">Reject</option>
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
            <span class="dim sm">{domainSummaryText(group.domainCount, group.fixCount)}</span>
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
                      class={`sm ${dom.reviewStatus === 'overdue' || dom.regressionFlagged ? 'txt-bad' : 'dim'}`}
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
{/if}

{#if showNewClient}
  <Modal
    titleId="estate-new-client-title"
    title="New client"
    dirty={newClientDirty}
    onClose={() => {
      clientNameInput = '';
      clientNotesInput = '';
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
        />
      </label>
      <label class="field">
        <span class="sm"><b>Notes</b></span>
        <textarea
          rows="4"
          maxlength="500"
          bind:value={clientNotesInput}
          placeholder="Who manages their DNS, change windows..."
        ></textarea>
        <span class="dim sm">Shown on the client's page and in Estate.</span>
      </label>
    </form>
    {#snippet footer(requestClose)}
      <button class="b p" type="submit" form="estate-new-client-form" disabled={clientSaving}>
        {clientSaving ? 'Saving...' : 'Save changes'}
      </button>
      <button class="b" type="button" onclick={requestClose}>Cancel</button>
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
