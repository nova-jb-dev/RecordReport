<script lang="ts">
  import Icon from '../components/Icon.svelte';
  import Tag from '../components/Tag.svelte';
  import { errorMessage, getAPI, statusTagKind } from '../lib/api';
  import type {
    DashboardData,
    DashboardDomainItem,
  } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';

  interface Props {
    onNavigate: (view: string, domainId?: number) => void;
    onOpenEstate?: (stageKey: string) => void;
    onToast: (msg: string) => void;
    onOverdueCountChange: (count: number) => void;
  }

  let { onNavigate, onOpenEstate, onToast, onOverdueCountChange }: Props = $props();

  let data = $state<DashboardData | null>(null);
  let loading = $state(true);
  let loadError = $state('');

  const stages = [
    { key: 'fix_records', label: 'Fix records' },
    { key: 'monitor', label: 'Monitor' },
    { key: 'quarantine', label: 'Quarantine' },
    { key: 'reject', label: 'Reject' },
  ];

  export async function refresh() {
    loading = true;
    loadError = '';
    try {
      const res = await getAPI().getDashboard();
      data = res;
      onOverdueCountChange(res.overdueCount ?? 0);
    } catch (e) {
      loadError = errorMessage(e);
      onToast(loadError);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void refresh();
  });

  function stageCount(key: string): number {
    if (!data) return 0;
    switch (key) {
      case 'fix_records':
        return data.stageCounts.fixRecords;
      case 'monitor':
        return data.stageCounts.monitor;
      case 'quarantine':
        return data.stageCounts.quarantine;
      case 'reject':
        return data.stageCounts.reject;
      default:
        return 0;
    }
  }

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

  function fallbackNeedsDoing(d: DashboardDomainItem): boolean {
    if (typeof d.needsDoing === 'boolean') return d.needsDoing;
    return (
      d.reviewStatus === 'overdue' ||
      ((d.reviewStatus === 'due_today' || d.reviewStatus === 'due_soon') && d.daysUntilDue <= 7) ||
      d.regressionFlagged ||
      d.currentStage === 'fix_records' ||
      d.overallStatus === 'fail' ||
      Boolean(d.hasUnmarkedSender) ||
      Boolean(d.readyToMove) ||
      d.nextAction === 'Add a report address' ||
      d.nextAction === 'Confirm where reports go' ||
      d.nextAction === 'Authorise its reports' ||
      /^(Publish|Fix|Merge|Add |Confirm|Authorise|Review )/.test(d.nextAction || '')
    );
  }

  function orderRank(d: DashboardDomainItem): number {
    if (d.reviewStatus === 'overdue') return 0;
    if (d.regressionFlagged) return 1;
    if (d.currentStage === 'fix_records' || d.overallStatus === 'fail') return 2;
    return 3;
  }

  let needsDoing = $derived.by(() => {
    if (!data) return [] as DashboardDomainItem[];
    if (Array.isArray(data.needsDoing)) return data.needsDoing;
    return [...data.domains.filter(fallbackNeedsDoing)].sort((a, b) => {
      const ra = orderRank(a);
      const rb = orderRank(b);
      if (ra !== rb) return ra - rb;
      if (a.reviewStatus === 'overdue' && b.reviewStatus === 'overdue' && a.daysUntilDue !== b.daysUntilDue) {
        return a.daysUntilDue - b.daysUntilDue;
      }
      return a.fqdn.localeCompare(b.fqdn);
    });
  });

  let idleCount = $derived.by(() => {
    if (!data) return 0;
    if (typeof data.idleCount === 'number' && Array.isArray(data.needsDoing)) {
      return data.idleCount;
    }
    return Math.max(0, data.domains.length - needsDoing.length);
  });

  function formatDueLine(d: DashboardDomainItem): string {
    if (d.regressionFlagged) return d.regressionSummary || 'Record dropped in DNS';
    if (d.managedByParent) return `Managed by ${d.managedByParent}`;
    if (d.reviewStatus === 'overdue') {
      const days = Math.abs(d.daysUntilDue);
      return `Overdue by ${days} ${days === 1 ? 'day' : 'days'}`;
    }
    if (d.reviewStatus === 'due_today') return 'Due today';
    if (d.nextReviewDue) {
      const parsed = /^\d{4}-\d{2}-\d{2}$/.test(d.nextReviewDue)
        ? new Date(`${d.nextReviewDue}T00:00:00`)
        : new Date(d.nextReviewDue);
      if (!Number.isNaN(parsed.getTime())) {
        return `${d.stageLabel}, ${parsed.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })}`;
      }
      return `${d.stageLabel}, ${d.nextReviewDue}`;
    }
    return d.stageLabel;
  }

  function isLate(dom: DashboardDomainItem): boolean {
    return dom.regressionFlagged || dom.reviewStatus === 'overdue' || dom.reviewStatus === 'due_today';
  }

  function protoLabel(name: string, st: string): string {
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
</script>

<div class="head">
  <div>
    <h1>What needs doing</h1>
    <p>
      {#if !data || data.domains.length === 0}
        Check a list of domains or upload DMARC reports to get started.
      {:else if needsDoing.length === 0}
        Nothing needs doing across {data.domains.length} {data.domains.length === 1 ? 'domain' : 'domains'} this week.
      {:else}
        {needsDoing.length} of {data.domains.length} {data.domains.length === 1 ? 'domain needs' : 'domains need'} something from you.
      {/if}
    </p>
  </div>
  <div class="acts">
    <button class="b" type="button" onclick={() => onNavigate('reports')}>View reports</button>
    <button class="b p" type="button" onclick={() => onNavigate('estate')}>Check domains</button>
  </div>
</div>

{#if loadError}
  <div class="banner bad-box mb-12" role="alert">
    <span>{loadError}</span>
    <button class="b sm-btn" type="button" onclick={refresh}>Try again</button>
  </div>
{/if}

<div class="pipe" role="group" aria-label="Domains at each stage">
  {#each stages as st}
    <button
      type="button"
      title={`See ${st.label} in Estate`}
      onclick={() => onOpenEstate?.(st.key)}
    >
      <b>{stageCount(st.key)}</b>
      <span>{st.label}</span>
    </button>
  {/each}
</div>

{#if loading && !data}
  <p class="dim">Loading domains...</p>
{:else if data && data.emptyFirstRun}
  <section class="panel stack">
    <h2>No domains added yet</h2>
    <p class="dim">
      Add a client's domains in Estate to test SPF, DKIM and DMARC directly against their
      nameservers, or open Reports to upload DMARC aggregate reports.
    </p>
    <div class="acts">
      <button class="b p" type="button" onclick={() => onNavigate('estate')}>Check domains</button>
      <button class="b" type="button" onclick={() => onNavigate('reports')}>View reports</button>
    </div>
  </section>
{:else if data}
  {#if needsDoing.length === 0}
    <section class="panel stack">
      <h2>All clear</h2>
      <p class="dim">
        Nothing needs doing this week.
        <button class="b t" type="button" onclick={() => onOpenEstate?.('')}>
          See all {data.domains.length} in Estate
        </button>
      </p>
    </section>
  {:else}
    <div>
      {#each needsDoing as dom (dom.id)}
        <div class="row">
          <span>
            <a
              class="link"
              href="#domain"
              onclick={(e) => {
                e.preventDefault();
                onNavigate('domain', dom.id);
              }}
            >
              {dom.fqdn}
            </a>
            <br />
            <span class="dim sm">{dom.clientName || 'Unassigned'}</span>
            <span class={`due sm ${isLate(dom) ? 'txt-bad' : 'dim'}`}>
              {formatDueLine(dom)}
            </span>
          </span>

          <span class="tri">
            <Tag kind={statusTagKind(dom.spfStatus)} label="SPF" title={protoLabel('SPF', dom.spfStatus)} />
            <Tag kind={statusTagKind(dom.dkimStatus)} label="DKIM" title={protoLabel('DKIM', dom.dkimStatus)} />
            <Tag kind={statusTagKind(dom.dmarcStatus)} label="DMARC" title={protoLabel('DMARC', dom.dmarcStatus)} />
          </span>

          <span class="st">
            <div class={`track ${dom.currentStage !== 'fix_records' && !dom.regressionFlagged ? '' : 'f'}`} aria-hidden="true">
              {#each [0, 1, 2, 3] as idx}
                <i class={idx <= stageIndex(dom.currentStage) ? 'on' : ''}></i>
              {/each}
            </div>
            <span class={`sm ${isLate(dom) ? 'txt-bad' : 'dim'}`}>
              {formatDueLine(dom)}
            </span>
          </span>

          <button
            class="b"
            type="button"
            onclick={() => onNavigate(dom.nextRoute === 'reports' ? 'reports' : 'domain', dom.id)}
          >
            {dom.nextAction}
            <Icon name="go" />
          </button>
        </div>
      {/each}
    </div>

    <p class="mt-20 dim">
      {#if idleCount > 0}
        The other {idleCount} {idleCount === 1 ? 'needs' : 'need'} nothing this week.
      {/if}
      <button class="b t" type="button" onclick={() => onOpenEstate?.('')}>See all in Estate</button>
    </p>
  {/if}
{/if}
