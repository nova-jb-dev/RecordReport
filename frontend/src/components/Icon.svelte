<script lang="ts">
  export type IconName =
    | 'ok'
    | 'warn'
    | 'fail'
    | 'rev'
    | 'off'
    | 'go'
    | 'dash'
    | 'check'
    | 'rep'
    | 'cog'
    | 'dom'
    | 'est'
    | 'help'
    | 'cal'
    | 'eye'
    | 'eyeOff';

  interface Props {
    name: IconName;
    className?: string;
  }

  let { name, className = 'i' }: Props = $props();

  const paths: Record<IconName, string> = {
    ok: 'M4 12l5 5L20 6',
    warn: 'M12 5v9M12 18.5v.5',
    fail: 'M6 6l12 12M18 6L6 18',
    rev: 'M12 18.5v.5M9 8a3 3 0 1 1 4 3c-1 .5-1 1.5-1 3',
    off: 'M6 12h12',
    go: 'M9 5l7 7-7 7',
    dash: 'M4 4h7v7H4zM13 4h7v4h-7zM13 11h7v9h-7zM4 14h7v6H4z',
    check: 'M10 4a6 6 0 1 1 0 12 6 6 0 0 1 0-12M15 15l5 5',
    rep: 'M12 15V4M7 9l5-5 5 5M4 15v5h16v-5',
    cog: 'M10.2 5.6L10.4 2.8L13.6 2.8L13.8 5.6L15.3 6.3L17.4 4.4L19.6 6.6L17.7 8.7L18.4 10.2L21.2 10.4L21.2 13.6L18.4 13.8L17.7 15.3L19.6 17.4L17.4 19.6L15.3 17.7L13.8 18.4L13.6 21.2L10.4 21.2L10.2 18.4L8.7 17.7L6.6 19.6L4.4 17.4L6.3 15.3L5.6 13.8L2.8 13.6L2.8 10.4L5.6 10.2L6.3 8.7L4.4 6.6L6.6 4.4L8.7 6.3zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6',
    dom: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18',
    est: 'M4 5h16v5H4zM8 14h12M8 19h12M4 10v9h2M4 14h2',
    help: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 16.8v.2M9.6 9.3a2.4 2.4 0 1 1 3.5 2.1c-.8.4-1.1 1-1.1 2',
    cal: 'M4 6h16v14H4zM4 10h16M8 3v4M16 3v4',
    eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
    eyeOff: 'M3 3l18 18M10.6 10.6a2 2 0 0 0 2.8 2.8M9.9 5.1A10.4 10.4 0 0 1 12 5c5 0 9 4 10 7a13 13 0 0 1-2.5 3.6M6.6 6.6C4.4 8 2.8 10 2 12c1 3 5 7 10 7a10.4 10.4 0 0 0 5.4-1.6',
  };
</script>

<svg class={className} viewBox="0 0 24 24" aria-hidden="true">
  <path d={paths[name]} />
</svg>
