<script lang="ts">
  import Modal from '../components/Modal.svelte';
  import Tag from '../components/Tag.svelte';
  import { errorMessage, getAPI } from '../lib/api';
  import { setDirtySource } from '../lib/dirty';
  import { applyTheme, normalizeAppearance, type AppearanceMode } from '../lib/theme';
  import type { ConfirmedDestination } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/store';
  import type {
    DNSRouteTestDTO,
    SettingsDTO,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';

  interface ToastOptions {
    undoLabel?: string;
    onUndo?: () => void | Promise<void>;
    durationMs?: number;
  }

  interface Props {
    onToast: (msg: string, opts?: ToastOptions) => void;
    onClearSelection?: () => void;
  }

  let { onToast, onClearSelection }: Props = $props();

  let settings = $state<SettingsDTO | null>(null);
  let appearance = $state<AppearanceMode>('system');
  let stageDays = $state(30);
  let reportDaysNeeded = $state(25);
  let passRatePct = $state(98);
  let lowVolumeMin = $state(100);
  let reviewMonthsChange = $state(1);
  let reviewMonthsTarget = $state(3);
  let dnsConcurrency = $state(20);
  let mailboxesText = $state('quarantine, dmarcreports');

  let saving = $state(false);
  let routeTest = $state<DNSRouteTestDTO | null>(null);
  let testingRoute = $state(false);
  let showRestoreConfirm = $state(false);
  let showLicences = $state(false);
  let licencesText = $state('');
  let licencesLoading = $state(false);
  let loadError = $state('');

  function syncForm(s: SettingsDTO) {
    settings = s;
    appearance = applyTheme(s.appearance);
    stageDays = s.stageDays;
    reportDaysNeeded = s.reportDaysNeeded;
    passRatePct = s.passRatePct;
    lowVolumeMin = s.lowVolumeMin;
    reviewMonthsChange = s.reviewMonthsChange;
    reviewMonthsTarget = s.reviewMonthsTarget;
    dnsConcurrency = s.dnsConcurrency;
    mailboxesText = s.usualMailboxes.join(', ');
  }

  let settingsDirty = $derived.by(() => {
    if (!settings) return false;
    return (
      Number(stageDays) !== settings.stageDays ||
      Number(reportDaysNeeded) !== settings.reportDaysNeeded ||
      Number(passRatePct) !== settings.passRatePct ||
      Number(lowVolumeMin) !== settings.lowVolumeMin ||
      Number(reviewMonthsChange) !== settings.reviewMonthsChange ||
      Number(reviewMonthsTarget) !== settings.reviewMonthsTarget ||
      Number(dnsConcurrency) !== settings.dnsConcurrency ||
      mailboxesText.trim() !== settings.usualMailboxes.join(', ').trim()
    );
  });

  $effect(() => {
    setDirtySource('settings', settingsDirty);
    return () => setDirtySource('settings', false);
  });

  async function load() {
    loadError = '';
    try {
      const s = await getAPI().getSettings();
      syncForm(s);
    } catch (e) {
      loadError = errorMessage(e);
    }
  }

  $effect(() => {
    void load();
  });

  async function changeAppearance(nextMode: string) {
    const clean = applyTheme(nextMode);
    appearance = clean;
    try {
      if (getAPI().setAppearance) {
        settings = await getAPI().setAppearance!(clean);
      }
    } catch (err) {
      onToast(errorMessage(err));
    }
  }

  async function save(e: Event) {
    e.preventDefault();
    saving = true;
    try {
      const updated = await getAPI().saveSettings({
        stageDays: Number(stageDays),
        reportDaysNeeded: Number(reportDaysNeeded),
        passRatePct: Number(passRatePct),
        lowVolumeMin: Number(lowVolumeMin),
        reviewMonthsChange: Number(reviewMonthsChange),
        reviewMonthsTarget: Number(reviewMonthsTarget),
        dnsConcurrency: Number(dnsConcurrency),
        usualMailboxes: mailboxesText.split(',').map((x) => x.trim()).filter(Boolean),
      });
      syncForm(updated);
      onToast('Settings saved');
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      saving = false;
    }
  }

  async function restoreDefaults() {
    saving = true;
    try {
      const updated = await getAPI().restoreDefaultSettings();
      syncForm(updated);
      onToast('Defaults restored');
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      saving = false;
    }
  }

  async function testDNSRoute() {
    testingRoute = true;
    try {
      routeTest = await getAPI().testDNSRoute();
      await load();
    } catch (err) {
      onToast(errorMessage(err));
    } finally {
      testingRoute = false;
    }
  }

  async function removeDestination(dest: ConfirmedDestination) {
    const snapshot = { ...dest };
    try {
      const updated = await getAPI().removeConfirmedDestination(dest.ID);
      syncForm(updated);
      onToast('Destination removed', {
        undoLabel: 'Undo',
        durationMs: 10000,
        onUndo: async () => {
          try {
            if (getAPI().restoreConfirmedDestination) {
              const restored = await getAPI().restoreConfirmedDestination!(snapshot);
              syncForm(restored);
            }
          } catch (err) {
            onToast(errorMessage(err));
          }
        },
      });
    } catch (err) {
      onToast(errorMessage(err));
    }
  }

  async function backupDB() {
    try {
      const dest = await getAPI().backupDatabase();
      if (dest) onToast(`Backup saved to ${dest}`);
    } catch (err) {
      onToast(errorMessage(err));
    }
  }

  async function restoreDB() {
    showRestoreConfirm = false;
    try {
      const ok = await getAPI().restoreDatabase();
      if (ok) {
        onClearSelection?.();
        onToast('Backup restored');
        await load();
      }
    } catch (err) {
      onToast(errorMessage(err));
    }
  }

  async function openLicences() {
    showLicences = true;
    if (licencesText) return;
    licencesLoading = true;
    try {
      licencesText = await getAPI().getThirdPartyNotices();
    } catch (e) {
      onToast(errorMessage(e));
    } finally {
      licencesLoading = false;
    }
  }

  async function exportCSV() {
    try {
      const dest = await getAPI().exportCSV();
      if (dest) onToast(`CSV exported to ${dest}`);
    } catch (err) {
      onToast(errorMessage(err));
    }
  }
</script>

<div class="head">
  <div>
    <h1>Settings</h1>
    <p>These apply to every domain. A single domain can have its own target.</p>
  </div>
  <div class="acts">
    <button class="b" type="button" disabled={saving} onclick={restoreDefaults}>Restore defaults</button>
  </div>
</div>

{#if loadError}
  <div class="banner bad-box mb-12" role="alert">
    <span>{loadError}</span>
  </div>
{/if}

<section class="panel mb-20">
  <div class="set first">
    <div>
      <b id="th">Appearance</b><br />
      <span class="dim sm">Changes straight away. The window title bar updates on next start.</span>
    </div>
    <div class="seg three" role="group" aria-labelledby="th">
      {#each [['light', 'Light'], ['dark', 'Dark'], ['system', 'Match system']] as [val, label]}
        <button
          type="button"
          aria-pressed={appearance === normalizeAppearance(val)}
          onclick={() => changeAppearance(val)}
        >
          {label}
        </button>
      {/each}
    </div>
  </div>
</section>

<form class="panel" onsubmit={save}>
  <div class="set first">
    <label for="s-mailboxes">
      <b>Usual report mailboxes</b><br />
      <span class="dim sm">Comma-separated local parts (or full addresses). Anything else is flagged for review.</span>
    </label>
    <input id="s-mailboxes" type="text" bind:value={mailboxesText} />
  </div>

  <div class="set">
    <label for="s-stage-days">
      <b>Days at each stage</b><br />
      <span class="dim sm">Minimum days before suggesting a move forward (1–365 days).</span>
    </label>
    <input id="s-stage-days" type="number" min={1} max={365} bind:value={stageDays} />
  </div>

  <div class="set">
    <label for="s-report-days">
      <b>Days of reports needed</b><br />
      <span class="dim sm">Covered UTC days required out of the last 30 (1–30 days).</span>
    </label>
    <input id="s-report-days" type="number" min={1} max={30} bind:value={reportDaysNeeded} />
  </div>

  <div class="set">
    <label for="s-pass-rate">
      <b>Pass rate for genuine senders (%)</b><br />
      <span class="dim sm">Measured over the last 14 days with reports (50–100%).</span>
    </label>
    <input id="s-pass-rate" type="number" min={50} max={100} step="0.5" bind:value={passRatePct} />
  </div>

  <div class="set">
    <label for="s-low-vol">
      <b>Low-volume warning threshold (emails)</b><br />
      <span class="dim sm">Ask for confirmation below this genuine 30-day email count (0–1,000,000 emails).</span>
    </label>
    <input id="s-low-vol" type="number" min={0} max={1000000} bind:value={lowVolumeMin} />
  </div>

  <div class="set">
    <label for="s-rev-change">
      <b>Next review after a change (months)</b><br />
      <span class="dim sm">Moves to Monday if it lands on a weekend (1–12 months).</span>
    </label>
    <input id="s-rev-change" type="number" min={1} max={12} bind:value={reviewMonthsChange} />
  </div>

  <div class="set">
    <label for="s-rev-target">
      <b>Review once at target (months)</b><br />
      <span class="dim sm">Catches new senders that nobody set up (1–12 months).</span>
    </label>
    <input id="s-rev-target" type="number" min={1} max={12} bind:value={reviewMonthsTarget} />
  </div>

  <div class="set">
    <label for="s-conc">
      <b>Lookups at once (domains)</b><br />
      <span class="dim sm">Parallel domains checked during bulk runs (1–50).</span>
    </label>
    <input id="s-conc" type="number" min={1} max={50} bind:value={dnsConcurrency} />
  </div>

  <div class="acts mt-14">
    <button class="b p" type="submit" disabled={saving}>
      {saving ? 'Saving...' : 'Save settings'}
    </button>
  </div>
</form>

<section class="panel mt-20">
  <h2>DNS route</h2>
  <p class="dim sm mt-8">
    Active route: <b>{settings?.activeDnsRoute || 'direct'}</b>. RecordReport queries authoritative
    nameservers on port 53 and falls back to Cloudflare or Google DNS-over-HTTPS when port 53 is blocked.
  </p>
  <div class="acts mt-14">
    <button class="b" type="button" disabled={testingRoute} onclick={testDNSRoute}>
      {testingRoute ? 'Testing DNS route...' : 'Test DNS route'}
    </button>
  </div>
  {#if routeTest}
    <div class={`banner mt-14 ${routeTest.ok ? (routeTest.cachedWarning ? 'warn-box' : 'ok-box') : 'bad-box'}`}>
      <div>
        <Tag kind={routeTest.ok ? (routeTest.cachedWarning ? 'warn' : 'ok') : 'fail'} label={routeTest.routeLabel} />
        <p class="sm mt-8">{routeTest.detail}</p>
      </div>
    </div>
  {/if}
</section>

<section class="panel mt-20">
  <h2>Confirmed report destinations</h2>
  <p class="dim sm mt-8">
    Remembered shared-client and accepted third-party DMARC report addresses.
  </p>
  {#if !settings || settings.confirmedDestinations.length === 0}
    <p class="dim sm mt-14">No confirmed destinations saved yet.</p>
  {:else}
    <table class="mt-14">
      <thead>
        <tr>
          <th>Source domain</th>
          <th>Destination</th>
          <th>Type</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        {#each settings.confirmedDestinations as dest}
          <tr>
            <td data-l="Source">{dest.SourceOrgDomain}</td>
            <td data-l="Destination"><code>{dest.ReceivingAddress}</code></td>
            <td data-l="Type">
              {dest.Kind === 'shared_client' ? 'Same client shared mailbox' : 'Accepted mailbox'}
            </td>
            <td data-l="Action">
              <button class="b t sm-btn txt-bad" type="button" onclick={() => removeDestination(dest)}>
                Remove
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</section>

<section class="panel mt-20">
  <h2>Your data</h2>
  <p class="dim mt-8 mb-12">
    Everything is stored on this computer ({settings?.dbPath || 'local app data'}). The app only goes online to look up DNS.
  </p>
  <div class="acts">
    <button class="b" type="button" onclick={backupDB}>Back up</button>
    <button class="b" type="button" onclick={() => (showRestoreConfirm = true)}>Restore</button>
    <button class="b" type="button" onclick={exportCSV}>Export CSV</button>
  </div>
</section>

{#if settings?.appFooter}
  <div class="app-footer">
    <span>{settings.appFooter}</span>
    <button class="b t sm-btn" type="button" onclick={openLicences}>Licences</button>
  </div>
{/if}

{#if showLicences}
  <Modal titleId="licences-title" wide={true} onClose={() => (showLicences = false)}>
      <div class="card-top">
        <h2 id="licences-title">Third-party licences &amp; notices</h2>
        <button class="b sm-btn" type="button" onclick={() => (showLicences = false)}>Close</button>
      </div>
      {#if licencesLoading}
        <p class="dim">Loading notices...</p>
      {:else}
        <pre class="notices-pre">{licencesText}</pre>
      {/if}
  </Modal>
{/if}

{#if showRestoreConfirm}
  <Modal titleId="restore-title" onClose={() => (showRestoreConfirm = false)}>
      <h2 id="restore-title">Restore from a backup file?</h2>
      <p class="dim">
        Restoring replaces all current clients, domains, checks, reports, senders, and reviews with the
        chosen backup file. A safety copy of your current database is saved first.
      </p>
      <div class="acts">
        <button class="b danger" type="button" onclick={restoreDB}>Choose backup file</button>
        <button class="b" type="button" onclick={() => (showRestoreConfirm = false)}>Cancel</button>
      </div>
  </Modal>
{/if}
