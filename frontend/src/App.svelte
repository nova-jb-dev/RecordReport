<script lang="ts">
  import Icon, { type IconName } from './components/Icon.svelte';
  import Modal from './components/Modal.svelte';
  import { errorMessage, getAPI, type UpdateStateDTO } from './lib/api';
  import { clearAllDirty, hasAnyDirty, hasDirtyKey, clearDirtyKey } from './lib/dirty';
  import { applyTheme } from './lib/theme';
  import Dashboard from './screens/Dashboard.svelte';
  import Estate from './screens/Estate.svelte';
  import Client from './screens/Client.svelte';
  import Domain from './screens/Domain.svelte';
  import Reports from './screens/Reports.svelte';
  import Settings from './screens/Settings.svelte';
  import Guide from './screens/Guide.svelte';

  type ViewName = 'dashboard' | 'estate' | 'client' | 'domain' | 'reports' | 'settings' | 'guide';

  const navItems: { view: ViewName; icon: IconName; label: string }[] = [
    { view: 'dashboard', icon: 'dash', label: 'Dashboard' },
    { view: 'estate', icon: 'est', label: 'Estate' },
    { view: 'reports', icon: 'rep', label: 'Reports' },
  ];

  function parseHash(): ViewName {
    const h = location.hash.replace(/^#/, '');
    if (h === 'options') return 'settings';
    if (h === 'check') return 'estate';
    if (h === 'estate' || h === 'client' || h === 'domain' || h === 'reports' || h === 'settings' || h === 'guide') {
      return h;
    }
    return 'dashboard';
  }

  let view = $state<ViewName>(parseHash());
  let selectedDomainId = $state(0);
  let selectedClientId = $state(0);
  let estateFilters = $state({ searchQuery: '', clientFilter: 0, stageFilter: '' });
  let estateScrollTop = 0;
  let pendingEstateScrollRestore = false;
  let overdueCount = $state(0);
  interface ToastOptions {
    undoLabel?: string;
    onUndo?: () => void | Promise<void>;
    durationMs?: number;
  }

  let toastText = $state('');
  let toastUndoLabel = $state('');
  let toastUndoHandler = $state<(() => void | Promise<void>) | null>(null);
  let toastTimer: ReturnType<typeof setTimeout> | undefined;
  let toastStartedAt = 0;
  let toastRemainingMs = 0;
  let toastHovered = false;
  let toastFocused = false;
  let toastEl: HTMLElement | undefined = $state();
  let mainEl: HTMLElement | undefined;

  let pendingLeaveNav = $state<{ nextView: string; targetId?: number } | null>(null);
  let pendingCloseApp = $state(false);
  let updateState = $state<UpdateStateDTO | null>(null);
  let updateActionBusy = $state(false);

  let showUpdateBanner = $derived.by(() => {
    if (!updateState || !updateState.hasWaitingUpdate) return false;
    if (
      updateState.status === 'downloading' ||
      updateState.status === 'ready' ||
      updateState.status === 'installing'
    ) {
      return true;
    }
    return !updateState.bannerDismissed;
  });

  async function startUpdateDownload() {
    if (updateActionBusy || !getAPI().downloadUpdate) return;
    updateActionBusy = true;
    try {
      updateState = await getAPI().downloadUpdate!();
    } catch (e) {
      showToast(errorMessage(e));
    } finally {
      updateActionBusy = false;
    }
  }

  async function startUpdateInstall() {
    if (updateActionBusy || !getAPI().installUpdate) return;
    updateActionBusy = true;
    try {
      await getAPI().installUpdate!();
    } catch (e) {
      showToast(errorMessage(e));
    } finally {
      updateActionBusy = false;
    }
  }

  async function openUpdateRelease() {
    if (!getAPI().openUpdateReleasePage) return;
    try {
      await getAPI().openUpdateReleasePage!();
    } catch (e) {
      showToast(errorMessage(e));
    }
  }

  async function dismissBanner() {
    if (!getAPI().dismissUpdateBanner) {
      if (updateState) updateState = { ...updateState, bannerDismissed: true };
      return;
    }
    try {
      updateState = await getAPI().dismissUpdateBanner!();
    } catch (e) {
      showToast(errorMessage(e));
    }
  }

  function isNavActive(navView: ViewName): boolean {
    if (navView === 'estate') {
      return view === 'estate' || view === 'client' || view === 'domain';
    }
    return view === navView;
  }

  function openEstateStage(stageKey: string) {
    estateFilters = { searchQuery: '', clientFilter: 0, stageFilter: stageKey };
    estateScrollTop = 0;
    pendingEstateScrollRestore = false;
    navigate('estate');
  }

  function restoreEstateScroll() {
    if (!pendingEstateScrollRestore || !mainEl) return;
    const target = estateScrollTop;
    pendingEstateScrollRestore = false;
    requestAnimationFrame(() => {
      if (mainEl && view === 'estate') {
        mainEl.scrollTop = target;
      }
    });
  }

  function clearDomainSelection() {
    selectedDomainId = 0;
  }

  function clearToast() {
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = undefined;
    toastText = '';
    toastUndoLabel = '';
    toastUndoHandler = null;
    toastHovered = false;
    toastFocused = false;
    toastRemainingMs = 0;
  }

  function scheduleToastTimer(ms: number) {
    if (toastTimer) clearTimeout(toastTimer);
    toastRemainingMs = ms;
    toastStartedAt = Date.now();
    toastTimer = setTimeout(() => {
      clearToast();
    }, ms);
  }

  function pauseToastTimer() {
    if (!toastTimer) return;
    clearTimeout(toastTimer);
    toastTimer = undefined;
    const elapsed = Date.now() - toastStartedAt;
    toastRemainingMs = Math.max(1500, toastRemainingMs - elapsed);
  }

  function resumeToastTimer() {
    if (!toastText || toastHovered || toastFocused) return;
    scheduleToastTimer(toastRemainingMs > 0 ? toastRemainingMs : 3600);
  }

  function showToast(msg: string, opts?: ToastOptions) {
    toastText = msg;
    toastUndoHandler = opts?.onUndo ?? null;
    toastUndoLabel = opts?.onUndo ? opts.undoLabel || 'Undo' : '';
    const dur = opts?.durationMs ?? (opts?.onUndo ? 10000 : 3600);
    if (toastHovered || toastFocused) {
      toastRemainingMs = dur;
    } else {
      scheduleToastTimer(dur);
    }
  }

  async function runToastUndo() {
    const fn = toastUndoHandler;
    clearToast();
    if (fn) {
      await fn();
    }
  }

  function performNavigate(nextView: string, targetId?: number) {
    if (view === 'estate' && mainEl) {
      estateScrollTop = mainEl.scrollTop;
    }
    const normalised = nextView === 'check' ? 'estate' : nextView;
    const valid: ViewName =
      normalised === 'estate' ||
      normalised === 'client' ||
      normalised === 'domain' ||
      normalised === 'reports' ||
      normalised === 'settings' ||
      normalised === 'guide'
        ? normalised
        : 'dashboard';
    if (valid === 'client') {
      if (typeof targetId === 'number' && targetId > 0) {
        selectedClientId = targetId;
      }
    } else if (typeof targetId === 'number' && targetId > 0) {
      selectedDomainId = targetId;
    }
    view = valid;
    if (location.hash !== `#${valid}`) {
      location.hash = valid;
    }
    if (mainEl) {
      if (valid === 'estate') {
        pendingEstateScrollRestore = estateScrollTop > 0;
      } else {
        pendingEstateScrollRestore = false;
        mainEl.scrollTop = 0;
      }
    }
  }

  function navigate(nextView: string, targetId?: number) {
    if (view === 'settings' && nextView !== 'settings' && hasDirtyKey('settings')) {
      pendingLeaveNav = { nextView, targetId };
      return;
    }
    performNavigate(nextView, targetId);
  }

  function discardPendingPrompt() {
    if (pendingCloseApp) {
      pendingCloseApp = false;
      clearAllDirty();
      void getAPI().confirmCloseApp?.();
      return;
    }
    if (pendingLeaveNav) {
      const next = pendingLeaveNav;
      pendingLeaveNav = null;
      clearDirtyKey('settings');
      performNavigate(next.nextView, next.targetId);
    }
  }

  function keepEditingPrompt() {
    pendingLeaveNav = null;
    pendingCloseApp = false;
  }

  $effect(() => {
    const onHash = () => {
      const next = parseHash();
      if (next !== view) {
        if (view === 'settings' && hasDirtyKey('settings')) {
          location.hash = 'settings';
          pendingLeaveNav = { nextView: next };
          return;
        }
        if (view === 'estate' && mainEl) {
          estateScrollTop = mainEl.scrollTop;
        }
        view = next;
        if (mainEl) {
          if (next === 'estate') {
            pendingEstateScrollRestore = estateScrollTop > 0;
          } else {
            pendingEstateScrollRestore = false;
            mainEl.scrollTop = 0;
          }
        }
      }
    };
    window.addEventListener('hashchange', onHash);
    const offClose = getAPI().onEvent('app:confirm-close', () => {
      pendingCloseApp = true;
    });
    const offUpdate = getAPI().onEvent('app:update-state', (payload) => {
      updateState = payload as UpdateStateDTO;
    });
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (hasAnyDirty()) {
        e.preventDefault();
      }
    };
    void getAPI()
      .getSettings?.()
      .then((s) => {
        if (s?.appearance) applyTheme(s.appearance);
      })
      .catch(() => {});
    void getAPI()
      .getUpdateState?.()
      .then((u) => {
        if (u) updateState = u;
      })
      .catch(() => {});
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => {
      window.removeEventListener('hashchange', onHash);
      window.removeEventListener('beforeunload', onBeforeUnload);
      offClose();
      offUpdate();
    };
  });
</script>

<div id="window-root">
  {#if showUpdateBanner && updateState}
    <div class="update-banner" role="status" aria-live="polite">
      <div class="update-banner-text">
        {#if updateState.status === 'downloading'}
          <b>Downloading version {updateState.availableVersion}... ({updateState.downloadPercent}%)</b>
          <progress class="progress-bar update-progress" max={100} value={updateState.downloadPercent}></progress>
        {:else if updateState.status === 'ready'}
          <b>Version {updateState.availableVersion} is ready. RecordReport will close, update and open again.</b>
        {:else if updateState.status === 'installing'}
          <b>Starting update to version {updateState.availableVersion}...</b>
        {:else}
          <b>Update available: Version {updateState.availableVersion}</b>
        {/if}
        {#if updateState.error}
          <span class="update-banner-err">{updateState.error}</span>
        {/if}
      </div>

      <div class="update-banner-acts">
        {#if updateState.status !== 'installing'}
          <button class="b t" type="button" onclick={openUpdateRelease}>What's new</button>
        {/if}
        {#if updateState.status === 'ready'}
          <button class="b update-go" type="button" disabled={updateActionBusy} onclick={startUpdateInstall}>
            Update and restart
          </button>
          <button class="b t" type="button" onclick={dismissBanner}>Later</button>
        {:else if updateState.status === 'available'}
          {#if updateState.canSelfUpdate}
            <button class="b update-go" type="button" disabled={updateActionBusy} onclick={startUpdateDownload}>
              Download update
            </button>
          {:else}
            <button class="b update-go" type="button" onclick={openUpdateRelease}>
              Go to download page
            </button>
          {/if}
          <button class="b t" type="button" onclick={dismissBanner}>Later</button>
        {/if}
      </div>
    </div>
  {/if}

  <div id="app-shell">
  <aside>
    <div class="logo">
      <svg viewBox="0 0 96 96" aria-hidden="true">
        <g transform="translate(-3.561 -3.561) scale(1.0631)">
          <path
            class="logo-bars"
            d="M50 20H86M50 48H86M50 76H86"
            fill="none"
            stroke-width="11"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
          <path
            class="logo-marks"
            d="M10 21L18 29L32 12M10 49L18 57L32 40M12 67L30 85M30 67L12 85"
            fill="none"
            stroke-width="9"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
        </g>
      </svg>
      RecordReport
    </div>

    <nav aria-label="Screens">
      {#each navItems as item}
        <a
          href={`#${item.view}`}
          aria-current={isNavActive(item.view) ? 'page' : undefined}
          onclick={(e) => {
            e.preventDefault();
            navigate(item.view);
          }}
        >
          <Icon name={item.icon} />
          {item.label}
          {#if item.view === 'dashboard' && overdueCount > 0}
            <b title={`${overdueCount} overdue review(s)`}>{overdueCount}</b>
          {/if}
        </a>
      {/each}
    </nav>

    <div class="foot">
      <a
        class="foot-settings"
        href="#settings"
        aria-label="Settings"
        title="Settings"
        aria-current={view === 'settings' ? 'page' : undefined}
        onclick={(e) => {
          e.preventDefault();
          navigate('settings');
        }}
      >
        <Icon name="cog" className="i cog-icon" />
      </a>
      <a
        class="foot-guide"
        href="#guide"
        aria-label="User guide"
        title="User guide"
        aria-current={view === 'guide' ? 'page' : undefined}
        onclick={(e) => {
          e.preventDefault();
          navigate('guide');
        }}
      >
        <Icon name="help" className="i cog-icon" />
      </a>
    </div>
  </aside>

  <main id="main" tabindex="-1" bind:this={mainEl}>
    {#if view === 'dashboard'}
      <Dashboard
        onNavigate={navigate}
        onOpenEstate={openEstateStage}
        onToast={showToast}
        onOverdueCountChange={(n) => (overdueCount = n)}
      />
    {:else if view === 'estate'}
      <Estate
        searchQuery={estateFilters.searchQuery}
        clientFilter={estateFilters.clientFilter}
        stageFilter={estateFilters.stageFilter}
        onFilterChange={(next) => (estateFilters = next)}
        onNavigate={navigate}
        onToast={showToast}
        onLoaded={restoreEstateScroll}
      />
    {:else if view === 'client'}
      <Client
        clientId={selectedClientId}
        onNavigate={navigate}
        onToast={showToast}
        onClearSelection={clearDomainSelection}
      />
    {:else if view === 'domain'}
      <Domain
        domainId={selectedDomainId}
        onNavigate={navigate}
        onToast={showToast}
        onClearSelection={clearDomainSelection}
      />
    {:else if view === 'reports'}
      <Reports
        domainId={selectedDomainId}
        onNavigate={navigate}
        onToast={showToast}
        onClearSelection={clearDomainSelection}
      />
    {:else if view === 'guide'}
      <Guide />
    {:else}
      <Settings onToast={showToast} onClearSelection={clearDomainSelection} />
    {/if}
  </main>
  </div>
</div>

<div
  id="toast"
  role="status"
  bind:this={toastEl}
  onmouseenter={() => {
    toastHovered = true;
    pauseToastTimer();
  }}
  onmouseleave={() => {
    toastHovered = false;
    resumeToastTimer();
  }}
  onfocusin={() => {
    toastFocused = true;
    pauseToastTimer();
  }}
  onfocusout={(e) => {
    const next = e.relatedTarget as Node | null;
    if (!next || !toastEl?.contains(next)) {
      toastFocused = false;
      resumeToastTimer();
    }
  }}
>{#if toastText}<span>{toastText}</span>{#if toastUndoHandler}<button type="button" onclick={runToastUndo}>{toastUndoLabel}</button>{/if}{/if}</div>

{#if pendingLeaveNav || pendingCloseApp}
  <Modal titleId="unsaved-guard-title" title="Unsaved changes" onClose={keepEditingPrompt}>
    <p class="dim">You have unsaved changes.</p>
    {#snippet footer()}
      <button class="b danger" type="button" onclick={discardPendingPrompt}>Discard changes</button>
      <button class="b p" type="button" onclick={keepEditingPrompt}>Keep editing</button>
    {/snippet}
  </Modal>
{/if}
