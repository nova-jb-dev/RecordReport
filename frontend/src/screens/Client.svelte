<script lang="ts">
  import AddDomainsModal from '../components/AddDomainsModal.svelte';
  import DomainCheckRow from '../components/DomainCheckRow.svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import { errorMessage, getAPI, type CheckProgressEvent } from '../lib/api';
  import type {
    ClientDTO,
    ClientDetailDTO,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';

  interface Props {
    clientId: number;
    onNavigate: (view: string, id?: number) => void;
    onToast: (msg: string) => void;
    onClearSelection?: () => void;
  }

  let { clientId, onNavigate, onToast, onClearSelection }: Props = $props();

  let client = $state<ClientDetailDTO | null>(null);
  let clients = $state<ClientDTO[]>([]);
  let loading = $state(true);
  let loadError = $state('');

  let runningCheck = $state(false);
  let progress = $state<CheckProgressEvent | null>(null);

  let showEditModal = $state(false);
  let editName = $state('');
  let editDnsHost = $state('');
  let editNotes = $state('');
  let savingClient = $state(false);
  let confirmDelete = $state(false);
  let editDirty = $derived(
    showEditModal &&
      Boolean(client) &&
      (editName !== client!.name ||
        editDnsHost !== (client!.dnsHost ?? '') ||
        editNotes !== client!.notes),
  );

  let showAddDomains = $state(false);
  let copyingSummary = $state(false);
  let exportingCSV = $state(false);

  async function copyClientSummary() {
    if (!client || copyingSummary || !getAPI().getClientSummaryText) return;
    copyingSummary = true;
    try {
      const text = await getAPI().getClientSummaryText!(client.id);
      await navigator.clipboard.writeText(text);
      onToast('Client summary copied');
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      copyingSummary = false;
    }
  }

  async function exportClientCSV() {
    if (!client || exportingCSV || !getAPI().exportClientSummaryCSV) return;
    exportingCSV = true;
    try {
      const saved = await getAPI().exportClientSummaryCSV!(client.id);
      if (saved) onToast('Client CSV exported');
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      exportingCSV = false;
    }
  }

  export async function refresh(targetId = clientId) {
    if (targetId <= 0) {
      onNavigate('estate');
      return;
    }
    loading = true;
    loadError = '';
    try {
      const [est, det] = await Promise.all([
        getAPI().getEstate ? getAPI().getEstate!() : getAPI().getDashboard(),
        getAPI().getClient!(targetId),
      ]);
      clients = est.clients;
      client = det;
    } catch (err) {
      const msg = errorMessage(err);
      if (msg.toLowerCase().includes('not found')) {
        onToast('That client has been removed.');
        onNavigate('estate');
        return;
      }
      loadError = msg;
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void refresh(clientId);
  });

  $effect(() => {
    const off = getAPI().onEvent('check:progress', (payload) => {
      if (runningCheck) progress = payload as CheckProgressEvent;
    });
    return () => off();
  });

  function formatCheckedAt(iso?: string): string {
    if (!iso) return 'Not checked yet.';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return `Last checked ${iso}.`;
    const dateStr = d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
    const timeStr = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', hour12: false });
    return `Last checked ${dateStr} at ${timeStr}.`;
  }

  function domainCountSummary(count: number, fix: number): string {
    const base = `${count} ${count === 1 ? 'domain' : 'domains'}`;
    return fix > 0 ? `${base}, ${fix} to fix` : base;
  }

  async function checkAll() {
    if (!client || runningCheck || !getAPI().checkClientDomains) return;
    runningCheck = true;
    progress = null;
    try {
      const res = await getAPI().checkClientDomains!(client.id);
      onToast(
        res.cancelled
          ? `Cancelled: ${res.results.length} of ${res.total} checked`
          : `Checked ${res.total} ${res.total === 1 ? 'domain' : 'domains'}`,
      );
      await refresh(client.id);
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      runningCheck = false;
    }
  }

  async function cancelCheck() {
    await getAPI().cancelCheck();
    onToast('Stopping check...');
  }

  function openEdit() {
    if (!client || client.isSystem) return;
    editName = client.name;
    editDnsHost = client.dnsHost ?? '';
    editNotes = client.notes;
    confirmDelete = false;
    showEditModal = true;
  }

  async function saveEdit(e: Event) {
    e.preventDefault();
    if (!client) return;
    savingClient = true;
    try {
      await getAPI().updateClient(client.id, editName, editNotes, editDnsHost);
      showEditModal = false;
      onToast('Changes saved');
      await refresh(client.id);
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      savingClient = false;
    }
  }

  async function confirmRemove(keepDomains: boolean) {
    if (!client) return;
    const deletedName = client.name;
    try {
      if (keepDomains) {
        await getAPI().deleteClientKeepDomains(client.id);
      } else {
        await getAPI().deleteClient(client.id);
      }
      showEditModal = false;
      onClearSelection?.();
      onToast(`Removed ${deletedName}`);
      onNavigate('estate');
    } catch (err) {
      onToast(errorMessage(err));
    }
  }
</script>

<nav class="crumb" aria-label="Where you are">
  <button class="back" type="button" onclick={() => onNavigate('estate')}>
    <Icon name="go" />Estate
  </button>
  <span aria-hidden="true">/</span>
  <span>{client?.name ?? 'Client'}</span>
</nav>

{#if loading && !client}
  <p class="dim">Loading client...</p>
{:else if loadError}
  <div class="banner bad-box" role="alert">
    <span>{loadError}</span>
    <button class="b sm-btn" type="button" onclick={() => refresh(clientId)}>Try again</button>
  </div>
{:else if client}
  <div class="head">
    <div>
      <h1>{client.name}</h1>
      <p>
        {domainCountSummary(client.domainCount, client.fixCount)}. {formatCheckedAt(client.lastCheckedAt)}{#if !client.isSystem && client.dnsHost}{' '}Provider: {client.dnsHost}{/if}
      </p>
    </div>
    <div class="acts">
      {#if !client.isSystem}
        <button class="b" type="button" onclick={openEdit}>Edit client</button>
      {/if}
      <button class="b" type="button" onclick={() => (showAddDomains = true)}>Add domains</button>
      <button class="b" type="button" onclick={() => onNavigate('reports')}>View reports</button>
      <button
        class="b p"
        type="button"
        disabled={runningCheck || client.domainCount === 0}
        onclick={checkAll}
      >
        <Icon name="check" />
        {runningCheck ? 'Checking...' : 'Check all'}
      </button>
      {#if runningCheck}
        <button class="b danger" type="button" onclick={cancelCheck}>Cancel</button>
      {/if}
    </div>
  </div>

  {#if runningCheck}
    <section class="panel mb-12">
      <p class="sm">
        {#if progress}
          {progress.completed} of {progress.total} checked · Current: <code>{progress.currentDomain}</code>
        {:else}
          Checking {client.name}'s domains...
        {/if}
      </p>
      <progress
        class="progress-bar"
        max={100}
        value={progress && progress.total > 0 ? Math.min(100, Math.round((progress.completed / progress.total) * 100)) : 0}
      ></progress>
    </section>
  {/if}

  <section class="panel mb-20">
    <h2>Notes</h2>
    <p class={`mt-8 note-pre ${client.notes ? '' : 'dim'}`}>
      {#if client.isSystem}
        These domains have no client yet.
      {:else if client.notes}
        {client.notes}
      {:else}
        No notes yet. Choose Edit client to add some.
      {/if}
    </p>
  </section>

  {#if client.domains.length === 0}
    <p class="dim">No domains yet. Choose Add domains to start.</p>
  {:else}
    <div>
      {#each client.domains as dom (dom.domainId)}
        <DomainCheckRow
          domainId={dom.domainId}
          fqdn={dom.fqdn}
          spfStatus={dom.spfStatus}
          dkimStatus={dom.dkimStatus}
          dmarcStatus={dom.dmarcStatus}
          overallStatus={dom.overallStatus}
          findings={dom.findings ?? []}
          defaultOpen={dom.overallStatus === 'fail' || dom.currentStage === 'fix_records'}
          onOpenDomain={(id) => onNavigate('domain', id)}
        />
      {/each}
    </div>
  {/if}

  {#if client.domains.length > 0}
    <section class="panel mt-20">
      <div class="export-bar">
        <div>
          <h2>Export client summary</h2>
          <p class="dim sm mt-8">
            Copy a plain-text status update or save a CSV of {client.name}'s domains, stages, and blockers.
          </p>
        </div>
        <div class="acts">
          <button
            class="b"
            type="button"
            disabled={copyingSummary}
            onclick={copyClientSummary}
          >
            {copyingSummary ? 'Copying...' : 'Copy summary'}
          </button>
          <button
            class="b p"
            type="button"
            disabled={exportingCSV}
            onclick={exportClientCSV}
          >
            {exportingCSV ? 'Exporting...' : 'Export CSV'}
          </button>
        </div>
      </div>
    </section>
  {/if}
{/if}

{#if showEditModal && client}
  <Modal
    titleId="edit-client-title"
    title="Edit client"
    dirty={editDirty}
    onClose={() => {
      confirmDelete = false;
      showEditModal = false;
    }}
  >
    <form id="edit-client-form" class="stack" onsubmit={saveEdit}>
      <label class="field">
        <span class="sm"><b>Client name</b></span>
        <input type="text" required maxlength="120" bind:value={editName} />
      </label>
      <label class="field">
        <span class="sm"><b>DNS Host</b></span>
        <input
          type="text"
          maxlength="120"
          bind:value={editDnsHost}
          placeholder="Cloudflare, GoDaddy, 123-reg..."
        />
      </label>
      <label class="field">
        <span class="sm"><b>Notes</b></span>
        <textarea rows="4" maxlength="500" bind:value={editNotes}></textarea>
        <span class="dim sm">Shown on the client's page and in Estate.</span>
      </label>
    </form>

    {#snippet footer(requestClose)}
      {#if confirmDelete}
        <p>
          Remove {client!.name}? It has {client!.domainCount} {client!.domainCount === 1 ? 'domain' : 'domains'}.
        </p>
        <button class="b p" type="button" onclick={() => confirmRemove(true)}>
          Remove client, keep domains
        </button>
        <button class="b danger" type="button" onclick={() => confirmRemove(false)}>
          Remove everything
        </button>
        <button class="b" type="button" onclick={() => (confirmDelete = false)}>Cancel</button>
      {:else}
        <button class="b p" type="submit" form="edit-client-form" disabled={savingClient}>
          {savingClient ? 'Saving...' : 'Save changes'}
        </button>
        <button class="b" type="button" onclick={requestClose}>Cancel</button>
        <button
          class="b t danger-text sp"
          type="button"
          onclick={() => (confirmDelete = true)}
        >
          Remove client
        </button>
      {/if}
    {/snippet}
  </Modal>
{/if}

<AddDomainsModal
  open={showAddDomains}
  clients={clients}
  initialClientId={client?.id ?? 0}
  onClose={() => (showAddDomains = false)}
  onToast={onToast}
  onCompleted={() => refresh(clientId)}
/>
