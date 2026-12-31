<script lang="ts">
  import Icon, { type IconName } from './Icon.svelte';

  export type TagKind = 'ok' | 'mon' | 'norua' | 'warn' | 'fail' | 'rev' | 'off';

  interface Props {
    kind: TagKind;
    label: string;
    title?: string;
  }

  let { kind, label, title }: Props = $props();

  const iconFor: Record<TagKind, IconName> = {
    ok: 'ok',
    mon: 'eye',
    norua: 'eyeOff',
    warn: 'warn',
    fail: 'fail',
    rev: 'rev',
    off: 'off',
  };
</script>

<span class={`tag ${kind}`} {title}>
  <Icon name={iconFor[kind]} />
  {label}
</span>
