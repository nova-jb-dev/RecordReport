<script lang="ts">
  import Icon from './Icon.svelte';
  import type { DashboardDomainItem } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/ui';

  interface Props {
    domains: DashboardDomainItem[];
    selectedDomainId?: number;
    onSelect: (domainId: number) => void;
    idPrefix?: string;
  }

  let { domains, selectedDomainId = 0, onSelect, idPrefix = 'domain-switcher' }: Props = $props();

  let containerEl: HTMLDivElement | undefined = $state();
  let inputEl: HTMLInputElement | undefined = $state();
  let listEl: HTMLUListElement | undefined = $state();
  let open = $state(false);
  let query = $state('');
  let activeIndex = $state(-1);

  const inputId = $derived(`${idPrefix}-input`);
  const listboxId = $derived(`${idPrefix}-listbox`);

  interface IndexedOption {
    dom: DashboardDomainItem;
    idx: number;
  }

  interface ClientGroup {
    clientName: string;
    isSystem: boolean;
    items: DashboardDomainItem[];
    options: IndexedOption[];
  }

  let grouped = $derived.by(() => {
    const term = query.trim().toLowerCase();
    const map = new Map<string, ClientGroup>();
    for (const d of domains) {
      const clientName = d.clientName || 'Unassigned';
      if (term) {
        const hit =
          d.fqdn.toLowerCase().includes(term) ||
          clientName.toLowerCase().includes(term);
        if (!hit) continue;
      }
      let grp = map.get(clientName);
      if (!grp) {
        grp = {
          clientName,
          isSystem: clientName.toLowerCase() === 'unassigned',
          items: [],
          options: [],
        };
        map.set(clientName, grp);
      }
      grp.items.push(d);
    }
    const groups = Array.from(map.values());
    groups.sort((a, b) => {
      if (a.isSystem !== b.isSystem) return a.isSystem ? -1 : 1;
      return a.clientName.localeCompare(b.clientName, undefined, { sensitivity: 'base' });
    });
    let nextIdx = 0;
    for (const g of groups) {
      g.items.sort((a, b) => a.fqdn.localeCompare(b.fqdn, undefined, { sensitivity: 'base' }));
      g.options = g.items.map((dom) => ({ dom, idx: nextIdx++ }));
    }
    return groups;
  });

  let flatOptions = $derived.by(() => grouped.flatMap((g) => g.items));

  function openMenu() {
    open = true;
  }

  function closeMenu() {
    open = false;
    query = '';
    activeIndex = -1;
  }

  function choose(domainId: number) {
    closeMenu();
    inputEl?.blur();
    onSelect(domainId);
  }

  function scrollActiveIntoView(idx: number) {
    requestAnimationFrame(() => {
      const opt = listEl?.querySelector<HTMLElement>(`#${listboxId}-opt-${idx}`);
      opt?.scrollIntoView({ block: 'nearest' });
    });
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!open) {
        open = true;
        activeIndex = -1;
      }
      const len = flatOptions.length;
      if (len === 0) return;
      if (e.key === 'ArrowDown') {
        activeIndex = activeIndex < 0 ? 0 : (activeIndex + 1) % len;
      } else {
        activeIndex = activeIndex <= 0 ? len - 1 : activeIndex - 1;
      }
      scrollActiveIntoView(activeIndex);
      return;
    }
    if (e.key === 'Enter') {
      const pick = flatOptions[activeIndex >= 0 ? activeIndex : 0];
      if (open && pick) {
        e.preventDefault();
        choose(pick.id);
      }
      return;
    }
    if (e.key === 'Escape') {
      if (open) {
        e.preventDefault();
        closeMenu();
      }
    }
  }

  function onFocusOut(e: FocusEvent) {
    const next = e.relatedTarget as Node | null;
    if (!next || !containerEl?.contains(next)) {
      closeMenu();
    }
  }

  $effect(() => {
    const handleDocClick = (ev: MouseEvent) => {
      if (open && containerEl && !containerEl.contains(ev.target as Node)) {
        closeMenu();
      }
    };
    document.addEventListener('mousedown', handleDocClick);
    return () => document.removeEventListener('mousedown', handleDocClick);
  });

  let currentFqdn = $derived(domains.find((d) => d.id === selectedDomainId)?.fqdn ?? 'Switch domain');
</script>

<div class="cb" bind:this={containerEl} onfocusout={onFocusOut}>
  <Icon name="check" />
  <input
    id={inputId}
    bind:this={inputEl}
    type="text"
    role="combobox"
    aria-expanded={open}
    aria-controls={listboxId}
    aria-autocomplete="list"
    aria-activedescendant={open && activeIndex >= 0 && flatOptions[activeIndex] ? `${listboxId}-opt-${activeIndex}` : undefined}
    autocomplete="off"
    aria-label="Switch domain"
    placeholder={currentFqdn}
    value={query}
    onfocus={openMenu}
    onclick={openMenu}
    oninput={(e) => {
      query = (e.currentTarget as HTMLInputElement).value;
      activeIndex = -1;
      open = true;
    }}
    onkeydown={onKeydown}
  />
  {#if open}
    <ul id={listboxId} role="listbox" aria-label="Domains" bind:this={listEl}>
      {#if grouped.length === 0}
        <li role="presentation">No domains match.</li>
      {:else}
        {#each grouped as grp}
          <li role="presentation">{grp.clientName}</li>
          {#each grp.options as opt (opt.dom.id)}
            <li
              role="option"
              id={`${listboxId}-opt-${opt.idx}`}
              aria-selected={opt.idx === activeIndex}
              onmousedown={(e) => {
                e.preventDefault();
                choose(opt.dom.id);
              }}
            >
              {opt.dom.fqdn}
            </li>
          {/each}
        {/each}
      {/if}
    </ul>
  {/if}
</div>
