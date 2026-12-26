<script lang="ts">
  import Modal from './Modal.svelte';
  import { errorMessage, getAPI, type CheckProgressEvent } from '../lib/api';
  import type {
    CheckDomainResultDTO,
    CheckSummaryDTO,
    ClientDTO,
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

  let rawInput = $state('');
  let clientId = $state(0);
  let initialSelectedClientId = $state(0);
  let running = $state(false);
  let progress = $state<CheckProgressEvent | null>(null);
  let summary = $state<CheckSummaryDTO | null>(null);
  let movedIds = $state<Record<number, boolean>>({});
  let errorText = $state('');

  let sortedClients = $derived.by(() => {
    const sys = clients.filter((c) => c.isSystem);
    const custom = [...clients.filter((c) => !c.isSystem)].sort((a, b) =>
      a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }),
    );
    return [...sys, ...custom];
  });

  let wasOpen = false;
  $effect(() => {
    if (open && !wasOpen) {
      wasOpen = true;
      rawInput = '';
      summary = null;
      movedIds = {};
      errorText = '';
      progress = null;
      let nextClientId = initialClientId > 0 ? initialClientId : 0;
      if (nextClientId <= 0) {
        const unassigned = clients.find((c) => c.isSystem);
        nextClientId = unassigned ? unassigned.id : clients[0]?.id ?? 0;
      }
      clientId = nextClientId;
      initialSelectedClientId = nextClientId;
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

  let targetClientName = $derived.by(() => clients.find((c) => c.id === clientId)?.name ?? 'this client');

  let isDirty = $derived(
    open && !running && summary === null && (rawInput !== '' || clientId !== initialSelectedClientId),
  );

  async function submit(e: Event) {
    e.preventDefault();
    if (!rawInput.trim() || running) return;
    running = true;
    errorText = '';
    summary = null;
    movedIds = {};
    progress = null;
    try {
      const res = await getAPI().startBulkCheck({ clientId, rawInput });
      summary = res;
      onToast(
        res.cancelled
          ? `Cancelled: ${res.results.length} of ${res.total} checked`
          : `Checked ${res.total} domain(s)`,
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
    try {
      await getAPI().moveDomainsToClient!(clientId, [row.domainId]);
      movedIds = { ...movedIds, [row.domainId]: true };
      onToast(`Moved ${row.fqdn} to ${targetClientName}`);
      if (summary) {
        await onCompleted(summary);
      }
    } catch (err) {
      onToast(errorMessage(err));
    }
  }
</script>

{#if open}
  <Modal titleId="add-domains-title" title="Add domains" dirty={isDirty} onClose={onClose}>
    <form id="add-domains-form" class="stack" onsubmit={submit}>
      <label class="field">
        <span class="sm"><b>Domains</b></span>
        <textarea
          rows="6"
          placeholder="example.com"
          spellcheck="false"
          bind:value={rawInput}
          disabled={running}
        ></textarea>
        <span class="dim sm">One per line, or separated by commas.</span>
      </label>

      <label class="field">
        <span class="sm"><b>Client</b></span>
        <select bind:value={clientId} disabled={running}>
          {#each sortedClients as c}
            <option value={c.id}>{c.name}</option>
          {/each}
        </select>
      </label>

      {#if errorText}
        <div class="banner bad-box" role="alert">
          <span>{errorText}</span>
        </div>
      {/if}

      {#if running}
        <div class="panel">
          <p class="sm">
            {progress ? `${progress.completed} of ${progress.total}: ${progress.currentDomain}` : 'Checking domains...'}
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
                Move it here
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
        form="add-domains-form"
        disabled={running || !rawInput.trim()}
      >
        {running ? 'Checking...' : 'Add and check'}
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
