<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { setDirtySource } from '../lib/dirty';

  interface Props {
    titleId: string;
    title?: string;
    dirty?: boolean;
    onClose: () => void;
    wide?: boolean;
    initialFocusSelector?: string;
    children: Snippet;
    footer?: Snippet<[() => void]>;
  }

  let {
    titleId,
    title,
    dirty = false,
    onClose,
    wide = false,
    initialFocusSelector,
    children,
    footer,
  }: Props = $props();
  let dialogEl: HTMLDialogElement | undefined = $state();
  let askingDiscard = $state(false);
  let keepBtnEl: HTMLButtonElement | undefined = $state();

  const dirtyKey = $derived(`modal:${titleId}`);

  $effect(() => {
    setDirtySource(dirtyKey, Boolean(dirty));
    return () => {
      setDirtySource(dirtyKey, false);
    };
  });

  export function requestClose() {
    if (dirty) {
      askingDiscard = true;
      requestAnimationFrame(() => keepBtnEl?.focus());
      return;
    }
    onClose();
  }

  function discardAndClose() {
    askingDiscard = false;
    setDirtySource(dirtyKey, false);
    onClose();
  }

  function keepEditing() {
    askingDiscard = false;
  }

  function getFocusable(): HTMLElement[] {
    if (!dialogEl) return [];
    const selector = [
      'a[href]',
      'button:not([disabled])',
      'input:not([disabled]):not([type="hidden"])',
      'select:not([disabled])',
      'textarea:not([disabled])',
      '[tabindex]:not([tabindex="-1"])',
    ].join(', ');
    return Array.from(dialogEl.querySelectorAll<HTMLElement>(selector)).filter(
      (el) => el.offsetParent !== null || el === document.activeElement,
    );
  }

  $effect(() => {
    const dlg = dialogEl;
    if (!dlg) return;
    const prev = document.activeElement as HTMLElement | null;
    if (!dlg.open) {
      dlg.showModal();
    }

    const focusInside = () => {
      if (initialFocusSelector) {
        const target = dlg.querySelector<HTMLElement>(initialFocusSelector);
        if (target && !target.hasAttribute('disabled')) {
          target.focus();
          return;
        }
      }
      const items = getFocusable();
      const firstInput = items.find((el) => el.matches('input, select, textarea'));
      if (firstInput) {
        firstInput.focus();
      } else if (items.length > 0) {
        items[0].focus();
      } else {
        dlg.focus();
      }
    };
    const raf = requestAnimationFrame(focusInside);

    const onCancel = (e: Event) => {
      e.preventDefault();
      requestClose();
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        requestClose();
        return;
      }
      if (e.key === 'Tab') {
        const items = getFocusable();
        if (items.length === 0) {
          e.preventDefault();
          dlg.focus();
          return;
        }
        const active = document.activeElement as HTMLElement | null;
        const idx = active ? items.indexOf(active) : -1;
        if (e.shiftKey) {
          if (idx <= 0 || !dlg.contains(active)) {
            e.preventDefault();
            items[items.length - 1].focus();
          }
        } else if (idx === -1 || idx >= items.length - 1 || !dlg.contains(active)) {
          e.preventDefault();
          items[0].focus();
        }
      }
    };

    dlg.addEventListener('cancel', onCancel);
    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      cancelAnimationFrame(raf);
      dlg.removeEventListener('cancel', onCancel);
      window.removeEventListener('keydown', onKeyDown, true);
      if (dlg.open) {
        dlg.close();
      }
      if (prev && typeof prev.focus === 'function' && prev.isConnected) {
        prev.focus();
      }
    };
  });
</script>

<dialog
  bind:this={dialogEl}
  class={`${wide ? 'modal modal-wide' : 'modal'}${title !== undefined ? ' modal-chrome' : ''}`}
  aria-labelledby={titleId}
  tabindex="-1"
>
  {#if title !== undefined}
    <div class="dh">
      <h2 id={titleId}>{title}</h2>
      <button class="x" type="button" aria-label="Close" title="Close" onclick={requestClose}>
        <Icon name="fail" />
      </button>
    </div>
    <div class="db">
      {@render children()}
    </div>
    <div class="df">
      {#if askingDiscard}
        <p>You have unsaved changes.</p>
        <button class="b danger" type="button" onclick={discardAndClose}>Discard changes</button>
        <button class="b p" type="button" bind:this={keepBtnEl} onclick={keepEditing}>Keep editing</button>
      {:else if footer}
        {@render footer(requestClose)}
      {/if}
    </div>
  {:else}
    {@render children()}
  {/if}
</dialog>
