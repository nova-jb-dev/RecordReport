<script lang="ts">
  import DomainSwitcher from '../components/DomainSwitcher.svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import Tag from '../components/Tag.svelte';
  import SPFTree from '../components/SPFTree.svelte';
  import { errorMessage, getAPI, isMissingDomainError, statusTagKind } from '../lib/api';
  import type {
    ClientDTO,
    ConfirmResultDTO,
    DashboardDomainItem,
    DomainDetailDTO,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';
  import type { SuggestedRecord } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/stage';

  interface Props {
    domainId: number;
    onNavigate: (view: string, domainId?: number) => void;
    onToast: (msg: string) => void;
    onClearSelection?: () => void;
  }

  let { domainId, onNavigate, onToast, onClearSelection }: Props = $props();

  let domains = $state<DashboardDomainItem[]>([]);
  let clients = $state<ClientDTO[]>([]);
  let detail = $state<DomainDetailDTO | null>(null);
  let loading = $state(true);
  let loadError = $state('');
  let busy = $state(false);
  let confirmResult = $state<ConfirmResultDTO | null>(null);
  let lowVolumeAck = $state(false);

  // Override / Stay / Rollback dialogs
  let showOverride = $state(false);
  let overrideReason = $state('');
  let showStay = $state(false);
  let stayReason = $state('');
  let showRollback = $state(false);
  let rollbackReason = $state('');
  let rollbackPrep = $state<SuggestedRecord | null>(null);

  // Manage modal
  let showManage = $state(false);
  let manageFocusSelector = $state(false);
  let manageClientId = $state(0);
  let manageTarget = $state<'reject' | 'quarantine'>('reject');
  let manageTargetReason = $state('');
  let manageParked = $state(false);
  let manageM365 = $state<'auto' | 'yes' | 'no'>('auto');
  let manageSelectors = $state<string[]>([]);
  let initialManageSelectors = $state<string[]>([]);
  let newSelector = $state('');
  let confirmRemoveDomain = $state(false);

  const selectorRegex = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/;

  async function loadAll(targetId = domainId) {
    loading = true;
    loadError = '';
    confirmResult = null;
    try {
      const [dash, list] = await Promise.all([getAPI().getDashboard(), getAPI().listDomains()]);
      clients = dash.clients;
      domains = list;
      let idToLoad = targetId;
      if (idToLoad > 0 && !list.some((d) => d.id === idToLoad)) {
        onClearSelection?.();
        onToast('That domain has been removed.');
        onNavigate('estate');
        return;
      }
      if (idToLoad <= 0 && list.length > 0) {
        idToLoad = list[0].id;
      }
      if (idToLoad > 0) {
        const d = await getAPI().getDomain(idToLoad);
        detail = d;
        syncManageForm(d);
      } else {
        detail = null;
      }
    } catch (e) {
      if (isMissingDomainError(e)) {
        onClearSelection?.();
        onToast('That domain has been removed.');
        onNavigate('estate');
        return;
      }
      loadError = errorMessage(e);
    } finally {
      loading = false;
    }
  }

  function syncManageForm(d: DomainDetailDTO) {
    manageClientId = d.clientId;
    manageTarget = d.targetPolicy === 'quarantine' ? 'quarantine' : 'reject';
    manageTargetReason = d.targetReason || '';
    manageParked = d.isParked;
    if (d.m365Override === undefined || d.m365Override === null) {
      manageM365 = 'auto';
    } else {
      manageM365 = d.m365Override ? 'yes' : 'no';
    }
    const sels = (d.customSelectors ?? []).map((cs) => cs.Selector);
    manageSelectors = [...sels];
    initialManageSelectors = [...sels];
    newSelector = '';
    confirmRemoveDomain = false;
  }

  function openManage(focusSel = false) {
    if (!detail) return;
    syncManageForm(detail);
    manageFocusSelector = focusSel;
    showManage = true;
  }

  let manageDirty = $derived.by(() => {
    if (!detail) return false;
    const origTarget = detail.targetPolicy === 'quarantine' ? 'quarantine' : 'reject';
    const origM365 =
      detail.m365Override === undefined || detail.m365Override === null
        ? 'auto'
        : detail.m365Override
          ? 'yes'
          : 'no';
    return (
      manageClientId !== detail.clientId ||
      manageTarget !== origTarget ||
      manageTargetReason !== (detail.targetReason || '') ||
      manageParked !== detail.isParked ||
      manageM365 !== origM365 ||
      manageSelectors.join(',') !== initialManageSelectors.join(',') ||
      newSelector.trim() !== ''
    );
  });

  $effect(() => {
    void loadAll(domainId);
  });

  async function copyText(val: string, label: string) {
    try {
      await navigator.clipboard.writeText(val);
      onToast(`${label} copied`);
    } catch {
      onToast('Copy was blocked. Select the text instead.');
    }
  }

  async function copyDNSRequest(recordType: string, host: string, value: string) {
    if (!detail) return;
    try {
      let text = '';
      if (getAPI().formatDNSRequest) {
        text = await getAPI().formatDNSRequest!(detail.id, recordType, host, value);
      } else {
        const cleanHost = host.trim().replace(/\.$/, '').toLowerCase();
        const cleanDom = detail.fqdn.trim().replace(/\.$/, '').toLowerCase();
        let hostLine = cleanHost;
        if (cleanHost === cleanDom) {
          hostLine = `${cleanHost} (or @ if your provider auto fills)`;
        } else if (cleanHost.endsWith(`.${cleanDom}`)) {
          const shortHost = cleanHost.slice(0, -(cleanDom.length + 1));
          hostLine = `${cleanHost} (or ${shortHost} if your provider auto fills)`;
        }
        text = `Record Type: ${recordType.toUpperCase()}\nHost: ${hostLine}\nPoints to address: ${value}`;
      }
      await navigator.clipboard.writeText(text);
      onToast('DNS request copied');
    } catch (e) {
      onToast(errorMessage(e));
    }
  }

  async function checkNow() {
    if (!detail) return;
    busy = true;
    confirmResult = null;
    try {
      const updated = await getAPI().checkDomainNow(detail.id);
      detail = updated;
      syncManageForm(updated);
      onToast(`Checked ${updated.fqdn}`);
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      busy = false;
    }
  }

  async function openOrAddParent() {
    if (!detail || !detail.managedByParent) return;
    if (detail.parentDomainId && detail.parentDomainId > 0) {
      onNavigate('domain', detail.parentDomainId);
      return;
    }
    busy = true;
    try {
      const parent = await getAPI().addParentDomain(detail.clientId, detail.managedByParent);
      onToast(`Added ${parent.fqdn}`);
      onNavigate('domain', parent.id);
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      busy = false;
    }
  }

  async function prepareWithAckOrOverride(override: boolean, reason: string) {
    if (!detail || !detail.gate.nextStage) return;
    busy = true;
    try {
      await getAPI().suggestNextStage({
        domainId: detail.id,
        targetStage: detail.gate.nextStage,
        override,
        overrideReason: reason,
        lowVolumeAck,
      });
      detail = await getAPI().getDomain(detail.id);
      showOverride = false;
      overrideReason = '';
      onToast('Next record prepared');
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      busy = false;
    }
  }

  function spfParts(rec: string): string[] {
    return rec.trim().split(/\s+/).filter(Boolean);
  }

  async function confirmPublished(sug: SuggestedRecord) {
    if (!detail) return;
    const wasReportAddressAdd = detail.needsReportAddress;
    busy = true;
    confirmResult = null;
    try {
      const res = await getAPI().confirmPublishedRecord({
        domainId: detail.id,
        targetStage: sug.targetStage,
        expectedValue: sug.value,
        override: false,
        overrideReason: '',
        lowVolumeAck,
      });
      confirmResult = res;
      if (res.domain) {
        detail = res.domain;
        syncManageForm(res.domain);
      }
      if (res.confirmed) {
        if (wasReportAddressAdd) {
          onToast(`Report address confirmed for ${detail.fqdn}`);
        } else {
          onToast(`${detail.fqdn} is now at ${detail.stageLabel}`);
        }
      } else {
        onToast('Live DNS does not match yet');
      }
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      busy = false;
    }
  }

  async function submitStay(e: Event) {
    e.preventDefault();
    if (!detail) return;
    busy = true;
    try {
      detail = await getAPI().stayAtStageOneMonth(detail.id, stayReason);
      showStay = false;
      stayReason = '';
      onToast('Review moved out by 1 month');
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      busy = false;
    }
  }

  async function prepareRollback() {
    if (!detail) return;
    busy = true;
    try {
      rollbackPrep = await getAPI().prepareRollbackRecord(detail.id, rollbackReason);
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      busy = false;
    }
  }

  async function confirmRollback() {
    if (!detail) return;
    busy = true;
    try {
      const res = await getAPI().confirmRollbackRecord(detail.id, rollbackReason);
      confirmResult = res;
      if (res.domain) detail = res.domain;
      if (res.confirmed) {
        showRollback = false;
        rollbackReason = '';
        rollbackPrep = null;
        onToast(`Rolled back to ${detail.stageLabel}`);
      } else {
        onToast('Rollback record not live in DNS yet');
      }
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      busy = false;
    }
  }

  async function confirmDestination(addr: string, kind: 'shared_client' | 'accepted_other') {
    if (!detail) return;
    busy = true;
    try {
      detail = await getAPI().confirmReportDestination(detail.id, addr, kind);
      onToast('Report destination confirmed');
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      busy = false;
    }
  }

  async function exportICS() {
    if (!detail) return;
    try {
      const saved = await getAPI().exportReviewICS(detail.id);
      if (saved) onToast(`Saved calendar file to ${saved}`);
    } catch (e) {
      onToast(errorMessage(e));
    }
  }

  async function saveManage(e: Event) {
    e.preventDefault();
    if (!detail) return;
    busy = true;
    try {
      const m365Val = manageM365 === 'auto' ? null : manageM365 === 'yes';
      const updated = await getAPI().updateDomainSettings({
        domainId: detail.id,
        clientId: manageClientId,
        targetPolicy: manageTarget,
        targetReason: manageTargetReason,
        isParked: manageParked,
        m365Override: m365Val,
        customSelectors: manageSelectors,
        syncCustomSelectors: true,
      });
      detail = updated;
      syncManageForm(updated);
      showManage = false;
      manageFocusSelector = false;
      onToast('Changes saved');
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      busy = false;
    }
  }

  function addDraftSelector() {
    let sel = newSelector.trim().toLowerCase().replace(/\._domainkey$/, '');
    if (!sel) return;
    if (sel === 'selector1' || sel === 'selector2') {
      onToast('selector1 and selector2 are always checked.');
      return;
    }
    if (!selectorRegex.test(sel)) {
      onToast('Enter a valid DKIM selector name (letters, numbers, hyphens, dots, or underscores).');
      return;
    }
    if (!manageSelectors.includes(sel)) {
      manageSelectors = [...manageSelectors, sel];
    }
    newSelector = '';
    requestAnimationFrame(() => document.getElementById('manage-selector-input')?.focus());
  }

  function removeDraftSelector(sel: string) {
    manageSelectors = manageSelectors.filter((s) => s !== sel);
  }

  async function removeDomain() {
    if (!detail) return;
    const fqdn = detail.fqdn;
    try {
      await getAPI().deleteDomain(detail.id);
      showManage = false;
      onClearSelection?.();
      onToast(`Removed ${fqdn}`);
      onNavigate('estate');
    } catch (e) {
      onToast(errorMessage(e));
    }
  }

  function protoStatusText(st: string, isDKIM = false): string {
    switch (st) {
      case 'ok':
        return 'Pass';
      case 'mon':
        return 'Monitor';
      case 'norua':
        return 'No RUA';
      case 'warn':
        return 'Warning';
      case 'rev':
        return 'Review';
      case 'fail':
        return 'Fail';
      case 'off':
        return isDKIM ? 'Not needed' : 'Off';
      default:
        return "Couldn't check";
    }
  }
</script>

{#if loading && !detail}
  <p class="dim">Loading domain...</p>
{:else if loadError}
  <div class="banner bad-box" role="alert">
    <span>{loadError}</span>
    <button class="b sm-btn" type="button" onclick={() => loadAll(domainId)}>Try again</button>
  </div>
{:else if !detail}
  <div class="head">
    <div>
      <h1>No domains yet</h1>
      <p>Check a domain first to inspect its SPF, DKIM and DMARC records.</p>
    </div>
    <button class="b p" type="button" onclick={() => onNavigate('estate')}>Check domains</button>
  </div>
{:else}
  <nav class="crumb" aria-label="Where you are">
    <button class="back" type="button" onclick={() => onNavigate('estate')}>
      <Icon name="go" />Estate
    </button>
    <span aria-hidden="true">/</span>
    <a
      href="#client"
      onclick={(e) => {
        e.preventDefault();
        onNavigate('client', detail!.clientId);
      }}
    >
      {detail.clientName || 'Unassigned'}
    </a>
    <span aria-hidden="true">/</span>
    <span>{detail.fqdn}</span>
  </nav>

  <div class="head">
    <div>
      <h1>{detail.fqdn}</h1>
      <p>
        {detail.clientName}{detail.isParked ? ', parked' : ''}.
        Stage: <b class="txt-ink">{detail.stageLabel}</b>.
        {#if detail.openReview}
          Next review: {detail.openReview.dueDate} ({detail.openReview.statusLabel})
        {:else if detail.managedByParent}
          Managed by {detail.managedByParent}
        {/if}
      </p>
    </div>
    <div class="acts">
      <DomainSwitcher
        domains={domains}
        selectedDomainId={detail.id}
        onSelect={(id) => onNavigate('domain', id)}
        idPrefix="domain-switcher"
      />
      <button class="b" type="button" disabled={busy} onclick={checkNow}>
        {busy ? 'Checking...' : 'Check DNS now'}
      </button>
      <button class="b" type="button" onclick={() => onNavigate('reports', detail!.id)}>Reports</button>
      <button class="b" type="button" onclick={() => openManage(false)}>Manage</button>
    </div>
  </div>

  {#if detail.regressionFlagged}
    <div class="banner bad-box mb-12" role="alert">
      <span><b>Regression detected:</b> {detail.regressionSummary}</span>
    </div>
  {/if}

  {#if detail.overallStatus === 'couldnt_check' || detail.overallStatus === 'still_updating'}
    <div class="banner warn-box mb-12" role="status">
      <span>
        <b>{detail.overallStatus === 'still_updating' ? 'DNS still updating:' : "Couldn't check DNS:"}</b>
        {detail.errorDetail || 'Showing the last good result.'}
      </span>
    </div>
  {/if}

  {#if detail.missingRua}
    <div class="banner norua-box mb-12" role="status">
      <div class="norua-box-head">
        <Icon name="eyeOff" />
        <div>
          <span class="norua-box-title">No reporting address (rua) set</span>
          <p class="sm">
            DMARC is published ({detail.dmarcParsed?.p ? `p=${detail.dmarcParsed.p}` : 'no p tag'}),
            but without <code>rua=mailto:...</code> you won't receive aggregate reports to monitor senders.
          </p>
        </div>
      </div>
    </div>
  {/if}

  <div class="two">
    <div class="stack">
      <section class="panel">
        {#if detail.managedByParent}
          <h2>Managed by {detail.managedByParent}</h2>
          <p class="dim mt-8">
            This subdomain has no DMARC record of its own and inherits its policy from
            <b>{detail.managedByParent}</b>. Policy changes, gates, and reviews belong on the parent domain.
          </p>
          <div class="acts mt-14">
            <button class="b p" type="button" disabled={busy} onclick={openOrAddParent}>
              {detail.parentDomainId ? `Open ${detail.managedByParent}` : `Add ${detail.managedByParent}`}
            </button>
          </div>
        {:else if detail.currentStage === 'fix_records'}
          <h2>Fix failing DNS records</h2>
          {#if (detail.findings ?? []).some((f) => f.Level === 'fail')}
            <ul class="chk fix-list mt-14">
              {#each (detail.findings ?? []).filter((f) => f.Level === 'fail') as f}
                <li>
                  <Tag kind="fail" label={f.Protocol.toUpperCase()} />
                  <span>
                    {f.Message}
                    {#if f.ActionHint}
                      <span class="dim"> {f.ActionHint}</span>
                    {/if}
                    {#if f.Code === 'dkim_missing'}
                      {' '}<button class="b sm-btn" type="button" onclick={() => openManage(true)}>Add selector</button>
                    {/if}
                  </span>
                </li>
              {/each}
            </ul>
          {/if}
          {#if detail.suggestedSpf}
            <p class="dim mt-14">Suggested clean SPF record:</p>
            <div class="rec">
              <code class="spf-rec"><span class="dim">{detail.fqdn}, TXT</span><br />{#each spfParts(detail.suggestedSpf) as part, idx}{#if idx > 0}{' '}{/if}<span class="spf-part">{part}</span>{/each}</code>
              <span class="rec-acts">
                <button class="b sm-btn" type="button" onclick={() => copyText(detail!.fqdn, 'Host')}>Copy host</button>
                <button class="b sm-btn" type="button" onclick={() => copyText(detail!.suggestedSpf!, 'Value')}>Copy value</button>
                <button class="b sm-btn" type="button" onclick={() => copyDNSRequest('TXT', detail!.fqdn, detail!.suggestedSpf!)}>Copy DNS request</button>
              </span>
            </div>
            {#if detail.suggestedSpfNote}
              <p class="dim sm mt-8">{detail.suggestedSpfNote}</p>
            {/if}
          {/if}
          {#if detail.savedSuggestion && !detail.needsReportAddress}
            <p class="dim mt-14">
              {detail.isParked
                ? 'Parked domains skip straight to p=reject and v=spf1 -all:'
                : `Publish or repair the DMARC record (${detail.savedSuggestion.targetPolicy}):`}
            </p>
            {#if detail.savedSuggestion.spfRecord && detail.savedSuggestion.spfRecord !== detail.suggestedSpf}
              <div class="rec">
                <code class="spf-rec"><span class="dim">{detail.fqdn}, TXT</span><br />{#each spfParts(detail.savedSuggestion.spfRecord) as part, idx}{#if idx > 0}{' '}{/if}<span class="spf-part">{part}</span>{/each}</code>
                <span class="rec-acts">
                  <button class="b sm-btn" type="button" onclick={() => copyText(detail!.fqdn, 'Host')}>Copy host</button>
                  <button class="b sm-btn" type="button" onclick={() => copyText(detail!.savedSuggestion!.spfRecord!, 'SPF value')}>Copy value</button>
                  <button class="b sm-btn" type="button" onclick={() => copyDNSRequest('TXT', detail!.fqdn, detail!.savedSuggestion!.spfRecord!)}>Copy DNS request</button>
                </span>
              </div>
            {/if}
            <div class="rec">
              <code>
                <span class="dim">{detail.savedSuggestion.host}, TXT</span><br />
                {#if detail.savedSuggestion.parts && detail.savedSuggestion.parts.length > 0}
                  {#each detail.savedSuggestion.parts as part, idx}
                    {#if idx > 0}; {/if}
                    {#if part.changed}<mark>{part.raw}</mark>{:else}{part.raw}{/if}
                  {/each}
                {:else}
                  {detail.savedSuggestion.value}
                {/if}
              </code>
              <span class="rec-acts">
                <button class="b sm-btn" type="button" onclick={() => copyText(detail!.savedSuggestion!.host, 'Host')}>Copy host</button>
                <button class="b sm-btn" type="button" onclick={() => copyText(detail!.savedSuggestion!.value, 'Value')}>Copy value</button>
                <button class="b sm-btn" type="button" onclick={() => copyDNSRequest('TXT', detail!.savedSuggestion!.host, detail!.savedSuggestion!.value)}>Copy DNS request</button>
              </span>
            </div>
            <div class="acts mt-14">
              <button
                class="b p"
                type="button"
                disabled={busy}
                onclick={() => confirmPublished(detail!.savedSuggestion!)}
              >
                I've published it, check DNS
              </button>
              <button class="b" type="button" disabled={busy} onclick={checkNow}>
                Check DNS now
              </button>
            </div>
          {:else}
            {#if detail.withdrawnNeedsRecheck && detail.withdrawnSuggestion}
              <p class="sm txt-warn mt-14">
                Live DNS changed since the saved suggestion was prepared. Press "Check DNS now" to update it.
              </p>
            {/if}
            <div class="acts mt-14">
              <button class="b p" type="button" disabled={busy} onclick={checkNow}>
                Check DNS now
              </button>
            </div>
            {#if detail.needsReportAddress && detail.savedSuggestion}
              <div class="mt-14">
                <h3>Add a report address</h3>
                <p class="dim mt-8">No one sends DMARC reports until this is published.</p>
                <div class="rec">
                  <code>
                    <span class="dim">{detail.savedSuggestion.host}, TXT</span><br />
                    {#if detail.savedSuggestion.parts && detail.savedSuggestion.parts.length > 0}
                      {#each detail.savedSuggestion.parts as part, idx}
                        {#if idx > 0}; {/if}
                        {#if part.changed}<mark>{part.raw}</mark>{:else}{part.raw}{/if}
                      {/each}
                    {:else}
                      {detail.savedSuggestion.value}
                    {/if}
                  </code>
                  <span class="rec-acts">
                    <button class="b sm-btn" type="button" onclick={() => copyText(detail!.savedSuggestion!.host, 'Host')}>Copy host</button>
                    <button class="b sm-btn" type="button" onclick={() => copyText(detail!.savedSuggestion!.value, 'Value')}>Copy value</button>
                    <button class="b sm-btn" type="button" onclick={() => copyDNSRequest('TXT', detail!.savedSuggestion!.host, detail!.savedSuggestion!.value)}>Copy DNS request</button>
                  </span>
                </div>
                <p class="dim sm mt-8">Make sure this mailbox exists and accepts email from outside your organisation.</p>
                <div class="acts mt-14">
                  <button
                    class={(detail.findings ?? []).some((f) => f.Level === 'fail') ? 'b' : 'b p'}
                    type="button"
                    disabled={busy}
                    onclick={() => confirmPublished(detail!.savedSuggestion!)}
                  >
                    I've published it, check DNS
                  </button>
                </div>
              </div>
            {/if}
          {/if}
        {:else if detail.needsReportAddress && detail.savedSuggestion}
          <h2>Add a report address first</h2>
          <p class="dim mt-8">No one sends DMARC reports until this is published.</p>
          <div class="rec">
            <code>
              <span class="dim">{detail.savedSuggestion.host}, TXT</span><br />
              {#if detail.savedSuggestion.parts && detail.savedSuggestion.parts.length > 0}
                {#each detail.savedSuggestion.parts as part, idx}
                  {#if idx > 0}; {/if}
                  {#if part.changed}<mark>{part.raw}</mark>{:else}{part.raw}{/if}
                {/each}
              {:else}
                {detail.savedSuggestion.value}
              {/if}
            </code>
            <span class="rec-acts">
              <button class="b sm-btn" type="button" onclick={() => copyText(detail!.savedSuggestion!.host, 'Host')}>Copy host</button>
              <button class="b sm-btn" type="button" onclick={() => copyText(detail!.savedSuggestion!.value, 'Value')}>Copy value</button>
              <button class="b sm-btn" type="button" onclick={() => copyDNSRequest('TXT', detail!.savedSuggestion!.host, detail!.savedSuggestion!.value)}>Copy DNS request</button>
            </span>
          </div>
          <p class="dim sm mt-8">Make sure this mailbox exists and accepts email from outside your organisation.</p>
          <div class="acts mt-14">
            <button
              class="b p"
              type="button"
              disabled={busy}
              onclick={() => confirmPublished(detail!.savedSuggestion!)}
            >
              I've published it, check DNS
            </button>
            {#if detail.openReview}
              <button class="b" type="button" onclick={exportICS}>
                <Icon name="cal" />
                Add review to calendar
              </button>
            {/if}
            <button class="b t" type="button" onclick={() => (showStay = true)}>Stay another month</button>
            {#if detail.canRollback}
              <button class="b t" type="button" onclick={() => (showRollback = true)}>Go back one stage</button>
            {/if}
          </div>
        {:else if !detail.gate.applicable}
          <h2>Target reached: {detail.stageLabel}</h2>
          <p class="dim mt-8">
            {detail.gate.notApplicableReason || 'This domain is at its configured target policy.'}
          </p>
          <div class="acts mt-14">
            {#if detail.openReview}
              <button class="b" type="button" onclick={exportICS}>
                <Icon name="cal" />
                Add review to calendar
              </button>
            {/if}
            <button class="b t" type="button" onclick={() => (showStay = true)}>Stay another month</button>
            {#if detail.canRollback}
              <button class="b t" type="button" onclick={() => (showRollback = true)}>Go back one stage</button>
            {/if}
          </div>
        {:else if detail.savedSuggestion}
          <h2>Publish this record next ({detail.savedSuggestion.targetPolicy})</h2>
          <p class="dim mt-8">
            Replace the current DMARC TXT record with this one. Highlighted parts have changed.
          </p>
          {#if detail.savedSuggestion.npOmittedReason}
            <p class="sm txt-warn mt-8">{detail.savedSuggestion.npOmittedReason}</p>
          {/if}
          <div class="rec">
            <code>
              <span class="dim">{detail.savedSuggestion.host}, TXT</span><br />
              {#if detail.savedSuggestion.parts && detail.savedSuggestion.parts.length > 0}
                {#each detail.savedSuggestion.parts as part, idx}
                  {#if idx > 0}; {/if}
                  {#if part.changed}<mark>{part.raw}</mark>{:else}{part.raw}{/if}
                {/each}
              {:else}
                {detail.savedSuggestion.value}
              {/if}
            </code>
            <span class="rec-acts">
              <button class="b sm-btn" type="button" onclick={() => copyText(detail!.savedSuggestion!.host, 'Host')}>Copy host</button>
              <button class="b sm-btn" type="button" onclick={() => copyText(detail!.savedSuggestion!.value, 'Value')}>Copy value</button>
              <button class="b sm-btn" type="button" onclick={() => copyDNSRequest('TXT', detail!.savedSuggestion!.host, detail!.savedSuggestion!.value)}>Copy DNS request</button>
            </span>
          </div>
          <div class="acts mt-14">
            <button
              class="b p"
              type="button"
              disabled={busy}
              onclick={() => confirmPublished(detail!.savedSuggestion!)}
            >
              I've published it, check DNS
            </button>
            {#if detail.openReview}
              <button class="b" type="button" onclick={exportICS}>
                <Icon name="cal" />
                Add review to calendar
              </button>
            {/if}
            <button class="b t" type="button" onclick={() => (showStay = true)}>Stay another month</button>
            {#if detail.canRollback}
              <button class="b t" type="button" onclick={() => (showRollback = true)}>Go back one stage</button>
            {/if}
          </div>
        {:else if detail.gate.canMoveForward && detail.gate.lowVolumeWarning}
          <h2>Low email volume ({detail.gate.genuineMessages30d} emails)</h2>
          <p class="dim mt-8">{detail.gate.lowVolumeMessage}</p>
          <label class="check-label mt-14">
            <input type="checkbox" bind:checked={lowVolumeAck} />
            <span>I confirm there is enough data to move forward with limited email volume.</span>
          </label>
          {#if detail.withdrawnNeedsRecheck && detail.withdrawnSuggestion}
            <p class="sm txt-warn mt-14">
              Live DNS changed since the saved suggestion was prepared. Press "Check DNS now" to update it.
            </p>
          {/if}
          <div class="acts mt-14">
            <button
              class="b p"
              type="button"
              disabled={busy || !lowVolumeAck}
              onclick={() => prepareWithAckOrOverride(false, '')}
            >
              Prepare next record
            </button>
            {#if detail.withdrawnNeedsRecheck && detail.withdrawnSuggestion}
              <button class="b" type="button" disabled={busy} onclick={checkNow}>
                Check DNS now
              </button>
            {:else if detail.withdrawnSuggestion}
              <button
                class="b"
                type="button"
                disabled={busy}
                onclick={() => confirmPublished(detail!.withdrawnSuggestion!)}
              >
                I already published it, check DNS
              </button>
            {/if}
            <button class="b t" type="button" onclick={() => (showStay = true)}>Stay another month</button>
          </div>
        {:else}
          <h2>Not ready to tighten yet</h2>
          <p class="dim mt-8">
            Complete the move-forward checks on the Reports screen before moving to
            <b>{detail.gate.nextStage}</b>.
          </p>
          {#if detail.gate.quietSenderNotes && detail.gate.quietSenderNotes.length > 0}
            <ul class="tree-list sm mt-8">
              {#each detail.gate.quietSenderNotes as note}
                <li>{note}</li>
              {/each}
            </ul>
          {/if}
          {#if detail.withdrawnNeedsRecheck && detail.withdrawnSuggestion}
            <p class="sm txt-warn mt-14">
              Live DNS changed since the saved suggestion was prepared. Press "Check DNS now" to update it.
            </p>
          {/if}
          <div class="acts mt-14">
            {#if detail.withdrawnNeedsRecheck && detail.withdrawnSuggestion}
              <button class="b p" type="button" disabled={busy} onclick={checkNow}>
                Check DNS now
              </button>
              <button class="b" type="button" onclick={() => onNavigate('reports', detail!.id)}>
                Go to reports
              </button>
            {:else}
              <button class="b p" type="button" onclick={() => onNavigate('reports', detail!.id)}>
                Go to reports
              </button>
            {/if}
            {#if detail.withdrawnSuggestion && !detail.withdrawnNeedsRecheck}
              <button
                class="b"
                type="button"
                disabled={busy}
                onclick={() => confirmPublished(detail!.withdrawnSuggestion!)}
              >
                I already published it, check DNS
              </button>
            {/if}
            {#if detail.openReview}
              <button class="b" type="button" onclick={exportICS}>
                <Icon name="cal" />
                Add review to calendar
              </button>
            {/if}
            <button class="b t" type="button" onclick={() => { lowVolumeAck = false; showOverride = true; }}>Override with a reason</button>
            <button class="b t" type="button" onclick={() => (showStay = true)}>Stay another month</button>
            {#if detail.canRollback}
              <button class="b t" type="button" onclick={() => (showRollback = true)}>Go back one stage</button>
            {/if}
          </div>
        {/if}

        {#if confirmResult && !confirmResult.confirmed}
          <div class="banner warn-box mt-14" role="status">
            <div class="full-w">
              <b>Not confirmed yet ({confirmResult.status}):</b>
              {#each confirmResult.differences ?? [] as diff}
                <p class="sm mt-8">{diff}</p>
              {/each}
              {#if confirmResult.liveRaw || confirmResult.expectedRaw}
                <div class="diff-grid">
                  <div class="diff-box">
                    <span class="dim sm">Live DNS</span><br />
                    <code>{confirmResult.liveRaw || '(none)'}</code>
                  </div>
                  <div class="diff-box">
                    <span class="dim sm">Expected</span><br />
                    <code>{confirmResult.expectedRaw || '(none)'}</code>
                  </div>
                </div>
              {/if}
            </div>
          </div>
        {/if}
      </section>

      {#if detail.ruaChecks && detail.ruaChecks.some((r) => r.status === 'review' || r.status === 'warn')}
        <section class="panel stack">
          <h2>Report destination checks</h2>
          {#each detail.ruaChecks.filter((r) => r.status === 'review' || r.status === 'warn') as rc}
            <div class="stack">
              <p class="sm">{rc.reason}</p>
              {#if rc.status === 'review'}
                <div class="acts">
                  {#if rc.usualMailbox && !rc.sameOrgDomain}
                    <button
                      class="b p sm-btn"
                      type="button"
                      disabled={busy}
                      onclick={() => confirmDestination(rc.address, 'shared_client')}
                    >
                      Yes, same client
                    </button>
                  {/if}
                  <button
                    class="b sm-btn"
                    type="button"
                    disabled={busy}
                    onclick={() => confirmDestination(rc.address, 'accepted_other')}
                  >
                    Accept this mailbox
                  </button>
                </div>
              {:else if rc.suggestedAuthHost}
                <div class="rec">
                  <code>
                    <span class="dim">{rc.suggestedAuthHost}, TXT</span><br />
                    {rc.suggestedAuthValue}
                  </code>
                  <span class="rec-acts">
                    <button class="b sm-btn" type="button" onclick={() => copyText(rc.suggestedAuthHost!, 'Host')}>Copy host</button>
                    <button class="b sm-btn" type="button" onclick={() => copyText(rc.suggestedAuthValue!, 'Value')}>Copy value</button>
                    <button class="b sm-btn" type="button" onclick={() => copyDNSRequest('TXT', rc.suggestedAuthHost!, rc.suggestedAuthValue!)}>Copy DNS request</button>
                  </span>
                </div>
                <div class="acts">
                  <button class="b p sm-btn" type="button" disabled={busy} onclick={checkNow}>
                    I've added it, check DNS
                  </button>
                </div>
              {/if}
            </div>
          {/each}
        </section>
      {/if}

      <section class="panel">
        <h2 class="mb-12">Records in DNS</h2>
        <dl>
          <div>
            <dt>SPF <Tag kind={statusTagKind(detail.spfStatus)} label={protoStatusText(detail.spfStatus)} /></dt>
            <dd>
              {#if detail.spfRecords && detail.spfRecords.length > 0}
                {#each detail.spfRecords as rec}
                  <code class="spf-rec">{#each spfParts(rec) as part, idx}{#if idx > 0}{' '}{/if}<span class="spf-part">{part}</span>{/each}</code>
                {/each}
                <span class="dim sm">
                  DNS lookups: {detail.spfLookupCount}/10 (void lookups: {detail.spfVoidCount})
                </span>
                {#if detail.spfTree}
                  <details>
                    <summary class="sm dim">Show SPF include tree</summary>
                    <ul class="tree-list sm">
                      <SPFTree node={detail.spfTree} />
                    </ul>
                  </details>
                {/if}
              {:else}
                <span class="dim">No SPF record found</span>
              {/if}
              {#if detail.spfPolicyNote}
                <span class="dim sm">{detail.spfPolicyNote}</span>
              {/if}
            </dd>
          </div>

          <div>
            <dt>DKIM <Tag kind={statusTagKind(detail.dkimStatus)} label={protoStatusText(detail.dkimStatus, true)} /></dt>
            <dd>
              {#if detail.dkimSelectors && detail.dkimSelectors.length > 0}
                {#each detail.dkimSelectors as sel}
                  <div>
                    <code>
                      {sel.selector}._domainkey.{detail.fqdn}
                      {#if sel.cnames && sel.cnames.length > 0}
                        → {sel.cnames[sel.cnames.length - 1]}
                      {/if}
                    </code>
                    <span class="dim sm">
                      {#if sel.validKey}
                        Valid key{sel.keyBits ? ` (${sel.keyBits}-bit)` : ''}
                      {:else if sel.m365Match}
                        {#if detail.dkimSelectors?.some((s) => (s.selector === 'selector1' || s.selector === 'selector2') && s.validKey)}
                          CNAME present, no key yet (normal until the first key rotation)
                        {:else}
                          CNAME present, no key yet (switch signing on in Microsoft Defender)
                        {/if}
                      {:else if sel.found}
                        {sel.error || 'Invalid or revoked key'}
                      {:else}
                        Not found
                      {/if}
                    </span>
                  </div>
                {/each}
              {:else}
                <span class="dim">No record at selector1 or selector2</span>
              {/if}
              <span class="dim sm">{detail.dkimDisclaimer}</span>
            </dd>
          </div>

          <div>
            <dt>DMARC <Tag kind={statusTagKind(detail.dmarcStatus)} label={protoStatusText(detail.dmarcStatus)} /></dt>
            <dd>
              {#if detail.dmarcRecords && detail.dmarcRecords.length > 0}
                {#each detail.dmarcRecords as rec}
                  <code class="spf-rec">{rec}</code>
                {/each}
                {#if detail.dmarcInherited}
                  <span class="dim sm">Inherited from {detail.dmarcPolicyDomain}</span>
                {/if}
              {:else}
                <span class="dim">No DMARC record found</span>
              {/if}
            </dd>
          </div>
        </dl>
      </section>
    </div>

    <div class="stack">
      <section class="panel">
        <h2>Notes</h2>
        {#if detail.findings && detail.findings.length > 0}
          {#each detail.findings as f}
            <div class="note">
              <Tag
                kind={statusTagKind(f.Level)}
                label={f.Level === 'fail' ? 'Fail' : f.Level === 'warn' ? 'Warning' : f.Level === 'review' ? 'Review' : 'Note'}
              />
              <span>
                {f.Message}
                {#if f.ActionHint}
                  <br /><span class="dim sm">{f.ActionHint}</span>
                {/if}
                {#if f.Code === 'dkim_missing'}
                  <br /><button class="b sm-btn mt-8" type="button" onclick={() => openManage(true)}>Add selector</button>
                {/if}
              </span>
            </div>
          {/each}
        {:else}
          <p class="dim mt-8">Nothing to fix or review.</p>
        {/if}
      </section>

      <section class="panel">
        <h2>History</h2>
        {#if detail.history && detail.history.length > 0}
          <ul class="hist">
            {#each detail.history as h}
              <li>
                <span class="dim sm">{h.occurredAt}</span>
                <span>
                  {h.summary}
                  {#if h.reason}
                    <br /><span class="dim sm">Reason: {h.reason}</span>
                  {/if}
                </span>
              </li>
            {/each}
          </ul>
        {:else}
          <p class="dim mt-8">No history entries yet.</p>
        {/if}
      </section>
    </div>
  </div>
{/if}

{#if showOverride && detail}
  <Modal titleId="override-title" onClose={() => (showOverride = false)}>
      <h2 id="override-title">Override move-forward checks?</h2>
      <p class="dim">
        Give a reason to prepare the next record for {detail.fqdn} ({detail.gate.nextStage}) before all
        rules pass. Moving directly from Monitor (p=none) to Reject is never allowed.
      </p>
      <label class="field">
        <span>Reason (saved in history)</span>
        <input type="text" required maxlength={500} bind:value={overrideReason} />
      </label>
      {#if detail.gate.lowVolumeWarning}
        <div class="banner warn-box">
          <span class="sm">
            {detail.gate.lowVolumeMessage || 'Fewer than 100 genuine emails were seen in the last 30 days.'}
          </span>
        </div>
        <label class="check-label">
          <input type="checkbox" bind:checked={lowVolumeAck} />
          <span>I confirm there is enough data to move forward with limited email volume.</span>
        </label>
      {/if}
      <div class="acts">
        <button
          class="b p"
          type="button"
          disabled={busy || !overrideReason.trim() || (detail.gate.lowVolumeWarning && !lowVolumeAck)}
          onclick={() => prepareWithAckOrOverride(true, overrideReason)}
        >
          Prepare override record
        </button>
        <button class="b" type="button" onclick={() => (showOverride = false)}>Cancel</button>
      </div>
  </Modal>
{/if}

{#if showStay && detail}
  <Modal titleId="stay-title" onClose={() => (showStay = false)}>
      <h2 id="stay-title">Stay at {detail.stageLabel} for another month?</h2>
      <form class="stack" onsubmit={submitStay}>
        <label class="field">
          <span>Reason (required)</span>
          <input type="text" required maxlength={500} bind:value={stayReason} />
        </label>
        <div class="acts">
          <button class="b p" type="submit" disabled={busy || !stayReason.trim()}>Save and schedule review</button>
          <button class="b" type="button" onclick={() => (showStay = false)}>Cancel</button>
        </div>
      </form>
  </Modal>
{/if}

{#if showRollback && detail}
  <Modal titleId="rb-title" onClose={() => (showRollback = false)}>
      <h2 id="rb-title">Go back one stage (to {detail.rollbackStage})?</h2>
      <p class="dim">Publish the softer record in DNS, then verify it here. Your 30-day clock restarts.</p>
      <label class="field">
        <span>Reason (required)</span>
        <input type="text" required maxlength={500} bind:value={rollbackReason} />
      </label>
      {#if !rollbackPrep}
        <div class="acts">
          <button class="b p" type="button" disabled={busy || !rollbackReason.trim()} onclick={prepareRollback}>
            Show rollback record
          </button>
          <button class="b" type="button" onclick={() => (showRollback = false)}>Cancel</button>
        </div>
      {:else}
        <div class="rec">
          <code><span class="dim">{rollbackPrep.host}, TXT</span><br />{rollbackPrep.value}</code>
          <span class="rec-acts">
            <button class="b sm-btn" type="button" onclick={() => copyText(rollbackPrep!.host, 'Host')}>Copy host</button>
            <button class="b sm-btn" type="button" onclick={() => copyText(rollbackPrep!.value, 'Value')}>Copy value</button>
            <button class="b sm-btn" type="button" onclick={() => copyDNSRequest('TXT', rollbackPrep!.host, rollbackPrep!.value)}>Copy DNS request</button>
          </span>
        </div>
        <div class="acts">
          <button class="b p" type="button" disabled={busy} onclick={confirmRollback}>
            I've published it, check DNS
          </button>
          <button class="b" type="button" onclick={() => (showRollback = false)}>Cancel</button>
        </div>
      {/if}
  </Modal>
{/if}

{#if showManage && detail}
  <Modal
    titleId="manage-title"
    title={`Manage ${detail.fqdn}`}
    dirty={manageDirty}
    initialFocusSelector={manageFocusSelector ? '#manage-selector-input' : undefined}
    onClose={() => {
      syncManageForm(detail!);
      showManage = false;
      manageFocusSelector = false;
    }}
  >
    <form id="manage-domain-form" class="stack" onsubmit={saveManage}>
      <label class="field">
        <span>Client</span>
        <select bind:value={manageClientId}>
          {#each clients as c}
            <option value={c.id}>{c.name}</option>
          {/each}
        </select>
      </label>

      <label class="field">
        <span>Target policy</span>
        <select bind:value={manageTarget}>
          <option value="reject">Reject (default)</option>
          <option value="quarantine">Quarantine (with reason)</option>
        </select>
      </label>

      {#if manageTarget === 'quarantine'}
        <label class="field">
          <span>Reason for Quarantine target</span>
          <input type="text" required maxlength={500} bind:value={manageTargetReason} />
        </label>
      {/if}

      <label class="field">
        <span>Microsoft 365 detection</span>
        <select bind:value={manageM365}>
          <option value="auto">Automatic ({detail.m365Detected ? 'Detected' : 'Not detected'})</option>
          <option value="yes">Always treat as Microsoft 365</option>
          <option value="no">Do not treat as Microsoft 365</option>
        </select>
      </label>

      <label class="check-label">
        <input type="checkbox" bind:checked={manageParked} />
        <span>
          <b>Parked domain</b><br />
          <span class="dim sm">It sends no email. Skips DKIM and goes straight to reject.</span>
        </span>
      </label>

      <div class="stack mt-8">
        <div>
          <b>Extra DKIM selectors</b>
          <p class="dim sm">selector1 and selector2 are always checked.</p>
        </div>
        {#if manageSelectors.length > 0}
          <div class="sel">
            {#each manageSelectors as sel}
              <span class="chip">
                {sel}
                <button
                  class="x"
                  type="button"
                  aria-label={`Remove ${sel}`}
                  onclick={() => removeDraftSelector(sel)}
                >
                  <Icon name="fail" />
                </button>
              </span>
            {/each}
          </div>
        {/if}
        <div class="field-row">
          <input
            id="manage-selector-input"
            type="text"
            placeholder="For example, s1"
            aria-label="Selector to add"
            bind:value={newSelector}
            onkeydown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                addDraftSelector();
              }
            }}
          />
          <button class="b" type="button" disabled={busy || !newSelector.trim()} onclick={addDraftSelector}>Add</button>
        </div>
      </div>
    </form>

    {#snippet footer(requestClose)}
      {#if confirmRemoveDomain}
        <p class="txt-bad">
          Remove {detail!.fqdn} with its reports and history? This can't be undone.
        </p>
        <button class="b danger" type="button" onclick={removeDomain}>Confirm remove</button>
        <button class="b p" type="button" onclick={() => (confirmRemoveDomain = false)}>Keep it</button>
      {:else}
        <button class="b p" type="submit" form="manage-domain-form" disabled={busy}>
          {busy ? 'Saving...' : 'Save changes'}
        </button>
        <button class="b" type="button" onclick={requestClose}>Cancel</button>
        <button
          class="b t danger-text sp"
          type="button"
          onclick={() => (confirmRemoveDomain = true)}
        >
          Remove {detail!.fqdn}
        </button>
      {/if}
    {/snippet}
  </Modal>
{/if}
