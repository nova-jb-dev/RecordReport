<script lang="ts">
  import DomainSwitcher from '../components/DomainSwitcher.svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import ReportUploadArea from '../components/ReportUploadArea.svelte';
  import Tag from '../components/Tag.svelte';
  import { errorMessage, getAPI, isMissingDomainError, statusTagKind } from '../lib/api';
  import type {
    ClientDTO,
    DashboardDomainItem,
    DomainReportsDTO,
    SenderDTO,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';
  import type { RDNSStats } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/sender';

  interface Props {
    domainId: number;
    onNavigate: (view: string, domainId?: number) => void;
    onToast: (msg: string) => void;
    onClearSelection?: () => void;
  }

  let { domainId, onNavigate, onToast, onClearSelection }: Props = $props();

  let domains = $state<DashboardDomainItem[]>([]);
  let clients = $state<ClientDTO[]>([]);
  let reportsData = $state<DomainReportsDTO | null>(null);
  let loading = $state(true);
  let loadError = $state('');

  let uploadAreaRef = $state<ReturnType<typeof ReportUploadArea> | undefined>();
  let rdnsStats = $state<RDNSStats | null>(null);
  let rdnsInProgress = $state(false);
  let pendingIPs = $state<string[]>([]);

  // Sender row menu modals (Rename / Merge / Split)
  let menuSender = $state<SenderDTO | null>(null);
  let renameValue = $state('');
  let mergeTargetId = $state(0);
  let splitSelected = $state<Record<number, boolean>>({});
  let busy = $state(false);
  const EXPORT_MODE_KEY = 'recordreport.supplierExportDetailed';

  function loadExportDetailed(): boolean {
    try {
      if (typeof localStorage !== 'undefined') {
        return localStorage.getItem(EXPORT_MODE_KEY) === 'detailed';
      }
    } catch {
      // Ignore storage unavailability in restricted environments.
    }
    return false;
  }

  let exporting = $state(false);
  let copyingSummary = $state(false);
  let exportDetailed = $state(loadExportDetailed());
  let viewWindowDays = $state(30);

  const WINDOW_OPTIONS: { days: number; label: string }[] = [
    { days: 30, label: '30 days' },
    { days: 60, label: '60 days' },
    { days: 90, label: '90 days' },
    { days: 0, label: 'All time' },
  ];

  async function fetchDomainReports(idToLoad: number, winDays = viewWindowDays): Promise<DomainReportsDTO> {
    if (getAPI().getDomainReportsWindow) {
      return getAPI().getDomainReportsWindow!(idToLoad, winDays);
    }
    return getAPI().getDomainReports(idToLoad);
  }

  function changeWindow(nextDays: number) {
    if (viewWindowDays === nextDays) return;
    viewWindowDays = nextDays;
  }

  function toggleExportMode() {
    exportDetailed = !exportDetailed;
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(EXPORT_MODE_KEY, exportDetailed ? 'detailed' : 'standard');
      }
    } catch {
      // Ignore storage unavailability in restricted environments.
    }
  }

  async function refresh(targetId = domainId, winDays = viewWindowDays) {
    loading = true;
    loadError = '';
    try {
      const [dash, list] = await Promise.all([
        getAPI().getDashboard(),
        getAPI().listDomains(),
      ]);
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
        const rep = await fetchDomainReports(idToLoad, winDays);
        reportsData = rep;
        rdnsInProgress = rep.rdnsInProgress;
        pendingIPs = rep.pendingIps ?? [];
      } else {
        reportsData = null;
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

  $effect(() => {
    void refresh(domainId, viewWindowDays);
  });

  function handleRdnsUpdate(payload: unknown) {
    const st = payload as RDNSStats;
    rdnsStats = st;
    rdnsInProgress = false;
    pendingIPs = st.pendingIps ?? [];
    if (reportsData) {
      void refresh(reportsData.domainId);
    }
  }

  async function retryLookups() {
    if (pendingIPs.length === 0) return;
    rdnsInProgress = true;
    try {
      const st = await getAPI().retryReverseDNS(pendingIPs);
      rdnsStats = st;
      pendingIPs = st.pendingIps ?? [];
      if (reportsData) await refresh(reportsData.domainId);
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      rdnsInProgress = false;
    }
  }

  async function classify(senderId: number, cls: 'genuine' | 'not_ours') {
    if (!reportsData) return;
    try {
      const updated = await getAPI().classifySender(reportsData.domainId, senderId, cls);
      reportsData = viewWindowDays === 30 ? updated : await fetchDomainReports(reportsData.domainId, viewWindowDays);
    } catch (e) {
      onToast(errorMessage(e));
    }
  }

  function openSenderMenu(snd: SenderDTO) {
    menuSender = snd;
    renameValue = snd.displayName;
    const other = reportsData?.senders.find((x) => x.id !== snd.id);
    mergeTargetId = other ? other.id : 0;
    const sel: Record<number, boolean> = {};
    for (const id of snd.identities ?? []) {
      sel[id.id] = false;
    }
    splitSelected = sel;
  }

  async function saveRename(e: Event) {
    e.preventDefault();
    if (!reportsData || !menuSender) return;
    busy = true;
    try {
      reportsData = await getAPI().renameSender(reportsData.domainId, menuSender.id, renameValue);
      menuSender = null;
      onToast('Sender renamed');
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      busy = false;
    }
  }

  async function doMerge() {
    if (!reportsData || !menuSender || mergeTargetId <= 0) return;
    busy = true;
    try {
      reportsData = await getAPI().mergeSenders(reportsData.domainId, mergeTargetId, [menuSender.id]);
      menuSender = null;
      onToast('Senders merged');
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      busy = false;
    }
  }

  async function doSplit() {
    if (!reportsData || !menuSender) return;
    const ids = Object.entries(splitSelected)
      .filter(([, checked]) => checked)
      .map(([k]) => Number(k));
    if (ids.length === 0) return;
    busy = true;
    try {
      reportsData = await getAPI().splitSender(reportsData.domainId, menuSender.id, ids);
      menuSender = null;
      onToast('Sender split');
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      busy = false;
    }
  }

  let hasGenuineSender = $derived(
    (reportsData?.senders ?? []).some((s) => s.classification === 'genuine'),
  );

  async function exportSupplierCSV() {
    if (!reportsData || exporting) return;
    const fn = getAPI().exportDomainReportCSVWindow ?? getAPI().exportDomainReportCSV;
    if (!fn) return;
    exporting = true;
    try {
      const savedPath = getAPI().exportDomainReportCSVWindow
        ? await getAPI().exportDomainReportCSVWindow!(reportsData.domainId, exportDetailed, viewWindowDays)
        : await getAPI().exportDomainReportCSV!(reportsData.domainId, exportDetailed);
      if (savedPath) {
        onToast('Report exported');
      }
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      exporting = false;
    }
  }

  async function copySupplierSummary() {
    if (!reportsData || copyingSummary) return;
    const fn = getAPI().getDomainReportTextSummaryWindow ?? getAPI().getDomainReportTextSummary;
    if (!fn) return;
    copyingSummary = true;
    try {
      const text = getAPI().getDomainReportTextSummaryWindow
        ? await getAPI().getDomainReportTextSummaryWindow!(reportsData.domainId, exportDetailed, viewWindowDays)
        : await getAPI().getDomainReportTextSummary!(reportsData.domainId, exportDetailed);
      await navigator.clipboard.writeText(text);
      onToast('Summary copied');
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      copyingSummary = false;
    }
  }

  function authLabel(st: string): string {
    switch (st) {
      case 'matches':
        return 'Matches';
      case 'mismatch':
        return "Doesn't match";
      case 'inconsistent':
        return 'Inconsistent';
      default:
        return 'Fails';
    }
  }
</script>

{#if loading && !reportsData}
  <p class="dim">Loading reports...</p>
{:else if loadError}
  <div class="banner bad-box" role="alert">
    <span>{loadError}</span>
    <button class="b sm-btn" type="button" onclick={() => refresh(domainId)}>Try again</button>
  </div>
{:else if !reportsData}
  <div class="head">
    <div>
      <h1>Reports</h1>
      <p>Add a domain first, then upload its DMARC aggregate reports.</p>
    </div>
    <div class="acts">
      <button class="b" type="button" onclick={() => uploadAreaRef?.pickFiles()}>Upload reports</button>
      <button class="b p" type="button" onclick={() => onNavigate('estate')}>Open Estate</button>
    </div>
  </div>
  <ReportUploadArea
    bind:this={uploadAreaRef}
    activeDomainId={0}
    clients={clients}
    showDropZone={false}
    onNavigate={onNavigate}
    onToast={onToast}
    onRefreshNeeded={(addedId) => refresh(addedId)}
    onRdnsUpdate={handleRdnsUpdate}
  />
{:else}
  <div class="head">
    <div>
      <h1>Reports for {reportsData.domainFqdn}</h1>
      <p>
        Stage: <b class="txt-ink">{reportsData.stageLabel}</b>.
        Drop in everything from the reports mailbox. Files are sorted to the right domain for you.
      </p>
    </div>
    <div class="acts">
      <DomainSwitcher
        domains={domains}
        selectedDomainId={reportsData.domainId}
        onSelect={(id) => onNavigate('reports', id)}
        idPrefix="reports-switcher"
      />
      <button class="b" type="button" onclick={() => onNavigate('domain', reportsData!.domainId)}>
        Open domain
      </button>
    </div>
  </div>

  {#if rdnsInProgress}
    <div class="banner ok-box mb-12" role="status">
      <span>Still identifying senders... (reverse DNS lookups running in the background)</span>
    </div>
  {:else if pendingIPs.length > 0}
    <div class="banner warn-box mb-12" role="status">
      <span>
        {pendingIPs.length} IP address(es) still need reverse DNS lookups
        {#if rdnsStats && rdnsStats.capped > 0}(upload cap of 1,000 reached){/if}.
      </span>
      <button class="b sm-btn" type="button" onclick={retryLookups}>Try again</button>
    </div>
  {/if}

  <div class="two">
    <div class="stack">
      <ReportUploadArea
        bind:this={uploadAreaRef}
        activeDomainId={reportsData.domainId}
        clients={clients}
        showDropZone={true}
        onNavigate={onNavigate}
        onToast={onToast}
        onRefreshNeeded={(addedId) => refresh(addedId ?? reportsData?.domainId ?? 0)}
        onRdnsUpdate={handleRdnsUpdate}
      />

      <section class="panel">
        <div class="window-head">
          <h2>
            {#if viewWindowDays === 0}
              {reportsData.coveredDaysCount} {reportsData.coveredDaysCount === 1 ? 'day' : 'days'} covered (all time)
            {:else}
              {reportsData.coveredDaysCount} of {reportsData.windowDays} days covered
            {/if}
          </h2>
          <div class="window-seg" role="group" aria-label="Report date window">
            {#each WINDOW_OPTIONS as opt}
              <button
                type="button"
                aria-pressed={viewWindowDays === opt.days}
                onclick={() => changeWindow(opt.days)}
              >
                {opt.label}
              </button>
            {/each}
          </div>
        </div>
        <div
          class="days mt-12"
          role="img"
          aria-label={viewWindowDays === 0
            ? `${reportsData.coveredDaysCount} days covered across all stored reports. ${reportsData.missingSummary}.`
            : `${reportsData.coveredDaysCount} of ${reportsData.windowDays} days covered. ${reportsData.missingSummary}.`}
        >
          {#each reportsData.days as day}
            <i class={day.covered ? '' : 'no'} title={`${day.label}: ${day.covered ? 'Covered' : 'Missing'}`}></i>
          {/each}
        </div>
        <div class="ends sm dim">
          <span>{reportsData.windowStartLabel}</span>
          <span>{reportsData.missingSummary}</span>
          <span>{reportsData.windowEndLabel}</span>
        </div>
      </section>
    </div>

    <section class="panel">
      {#if reportsData.managedByParent}
        <h2>Managed by {reportsData.managedByParent}</h2>
        <p class="dim mt-8">
          Policy changes belong on {reportsData.managedByParent}, which provides this subdomain's DMARC policy.
        </p>
      {:else if reportsData.needsReportAddress}
        <h2>Add a report address first</h2>
        <p class="dim mt-8">No one sends DMARC reports until this is published.</p>
        <p class="dim sm mt-8">
          Publish a DMARC record with a report address on the Domain screen. You can still upload older reports here.
        </p>
        <button
          class="b p full-w mt-14"
          type="button"
          onclick={() => onNavigate('domain', reportsData!.domainId)}
        >
          Go to domain
        </button>
      {:else if !reportsData.gate.applicable}
        <h2>{reportsData.stageLabel}</h2>
        <p class="dim mt-8">{reportsData.gate.notApplicableReason}</p>
      {:else}
        <h2>
          {reportsData.gate.canMoveForward
            ? `Ready for ${reportsData.gate.nextStage}`
            : `Stay at ${reportsData.stageLabel} for now`}
        </h2>
        <p class="dim mt-8">
          {#if reportsData.gate.canMoveForward}
            All checks pass. Publish the new record next.
          {:else}
            {(reportsData.gate.rules ?? []).filter((r) => !r.passed).length} of {(reportsData.gate.rules ?? []).length} checks still to pass.
          {/if}
        </p>

        <ul class="chk">
          {#each reportsData.gate.rules ?? [] as r}
            <li class={r.passed ? 'pass' : r.waiting ? 'wait-item' : 'fail-item'}>
              <Icon name={r.passed ? 'ok' : r.waiting ? 'off' : 'fail'} />
              <span>
                {r.title}
                <br /><span class="dim sm">{r.summary}</span>
                {#if !r.passed && r.actionHint}
                  <br /><span class="dim sm">{r.actionHint}</span>
                {/if}
              </span>
            </li>
          {/each}
        </ul>

        {#if reportsData.gate.quietSenderNotes && reportsData.gate.quietSenderNotes.length > 0}
          <div class="banner warn-box mt-14">
            <div class="sm">
              {#each reportsData.gate.quietSenderNotes as qn}
                <p>{qn}</p>
              {/each}
            </div>
          </div>
        {/if}

        {#if reportsData.gate.lowVolumeWarning && hasGenuineSender}
          <div class="banner warn-box mt-14">
            <span class="sm">{reportsData.gate.lowVolumeMessage}</span>
          </div>
        {/if}

        <button
          class={reportsData.gate.canMoveForward ? 'b p full-w mt-14' : 'b full-w mt-14'}
          type="button"
          onclick={() => onNavigate('domain', reportsData!.domainId)}
        >
          {reportsData.gate.canMoveForward ? 'See the new record' : 'Open domain'}
        </button>
      {/if}
    </section>
  </div>

  <section class="mt-26">
    <h2 class="mb-8">Who is sending as this domain</h2>
    <p class="dim sm mb-8">
      "Doesn't match" means the check passed, but for the sender's own domain instead of this one.
    </p>
    {#if reportsData.senders.length === 0}
      <p class="dim mt-14">No report rows stored for {reportsData.domainFqdn} yet.</p>
    {:else}
      <table>
        <thead>
          <tr>
            <th>Sender</th>
            <th>Emails</th>
            <th>SPF</th>
            <th>DKIM</th>
            <th>DMARC</th>
            <th>Whose is it?</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {#each reportsData.senders as snd}
            <tr>
              <td data-l="Sender">
                <div>
                  <b>{snd.displayName}</b>
                  {#if snd.isForwardedGroup}
                    <Tag kind="off" label="Forwarded" />
                  {/if}
                  <br />
                  <span class="dim sm">{snd.detailText}</span>
                  {#if snd.nonMatchingHint}
                    <br /><span class="dim sm">{snd.nonMatchingHint}</span>
                  {/if}
                  {#if snd.exemptForwarded}
                    <br /><span class="dim sm">Forwarded via a Genuine sender (no decision needed)</span>
                  {/if}
                </div>
              </td>
              <td data-l="Emails">
                {(viewWindowDays === 0 ? snd.emailsTotal : snd.emails30d).toLocaleString('en-GB')}
              </td>
              <td data-l="SPF">
                <Tag kind={statusTagKind(snd.spfStatus)} label={authLabel(snd.spfStatus)} />
              </td>
              <td data-l="DKIM">
                <Tag kind={statusTagKind(snd.dkimStatus)} label={authLabel(snd.dkimStatus)} />
              </td>
              <td data-l="DMARC">
                <Tag kind={snd.dmarcPass ? 'ok' : 'fail'} label={snd.dmarcPass ? 'Pass' : 'Fail'} />
                {#if snd.lastSeenDay}
                  <br /><span class="dim sm">last {snd.lastSeenDay}</span>
                {/if}
              </td>
              <td data-l="Whose?">
                <div class="stack">
                  <span class="seg" role="group" aria-label={snd.displayName}>
                    <button
                      type="button"
                      aria-pressed={snd.classification === 'genuine'}
                      onclick={() => classify(snd.id, 'genuine')}
                    >
                      Genuine
                    </button>
                    <button
                      type="button"
                      aria-pressed={snd.classification === 'not_ours'}
                      onclick={() => classify(snd.id, 'not_ours')}
                    >
                      Not ours
                    </button>
                  </span>
                  {#if snd.siblingUnmatchedNote}
                    <span class="dim sm">{snd.siblingUnmatchedNote}</span>
                  {/if}
                </div>
              </td>
              <td data-l="Menu">
                <button
                  class="b t sm-btn"
                  type="button"
                  aria-label={`Manage ${snd.displayName}`}
                  onclick={() => openSenderMenu(snd)}
                >
                  ⋯
                </button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </section>

  <section class="panel mt-20">
    <div class="export-bar">
      <div class="export-bar-left">
        <div>
          <h2>Export report for supplier</h2>
          <p class="dim sm mt-8">
            {#if !exportDetailed}
              Standard: one row per sender matching the table above, plus days covered.
            {:else}
              Detailed: broken down by every source IP and reverse DNS, plus days covered.
            {/if}
          </p>
        </div>
        <div class="toggle-wrap">
          <span class={!exportDetailed ? 'on-label' : ''}>Standard</span>
          <button
            class="pill-switch"
            type="button"
            role="switch"
            aria-checked={exportDetailed}
            aria-label="Detailed export (split by source IP)"
            onclick={toggleExportMode}
          >
            <span class="knob" aria-hidden="true"></span>
          </button>
          <span class={exportDetailed ? 'on-label' : ''}>Detailed</span>
        </div>
      </div>
      <div class="acts">
        <button
          class="b"
          type="button"
          disabled={copyingSummary || reportsData.senders.length === 0}
          onclick={copySupplierSummary}
        >
          {copyingSummary ? 'Copying...' : 'Copy summary'}
        </button>
        <button
          class="b p"
          type="button"
          disabled={exporting || reportsData.senders.length === 0}
          onclick={exportSupplierCSV}
        >
          {exporting ? 'Exporting...' : 'Export report (CSV)'}
        </button>
      </div>
    </div>
  </section>
{/if}

{#if menuSender && reportsData}
  <Modal titleId="snd-menu-title" onClose={() => (menuSender = null)}>
      <h2 id="snd-menu-title">Edit sender: {menuSender.displayName}</h2>

      <form class="stack" onsubmit={saveRename}>
        <label class="field">
          <span>Display name</span>
          <input type="text" required maxlength={200} bind:value={renameValue} />
        </label>
        <div class="acts">
          <button class="b p" type="submit" disabled={busy || !renameValue.trim()}>Rename</button>
        </div>
      </form>

      {#if reportsData.senders.length > 1}
        <div class="stack">
          <h3>Merge into another sender</h3>
          <div class="field-row">
            <select bind:value={mergeTargetId}>
              {#each reportsData.senders.filter((x) => x.id !== menuSender!.id) as other}
                <option value={other.id}>{other.displayName}</option>
              {/each}
            </select>
            <button class="b" type="button" disabled={busy || mergeTargetId <= 0} onclick={doMerge}>
              Merge
            </button>
          </div>
        </div>
      {/if}

      {#if menuSender.identities && menuSender.identities.length > 1}
        <div class="stack">
          <h3>Split identities</h3>
          {#each menuSender.identities as ident}
            <label class="check-label sm">
              <input type="checkbox" bind:checked={splitSelected[ident.id]} />
              <span><b>{ident.defaultName}</b> ({ident.defaultDetail})</span>
            </label>
          {/each}
          <div class="acts">
            <button class="b" type="button" disabled={busy} onclick={doSplit}>Split selected</button>
          </div>
        </div>
      {/if}

      <div class="acts">
        <button class="b" type="button" onclick={() => (menuSender = null)}>Close</button>
      </div>
  </Modal>
{/if}
