<script lang="ts">
  import SPFTree from './SPFTree.svelte';
  import type { TreeNode } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/spf';

  interface Props {
    node: TreeNode;
  }

  let { node }: Props = $props();
</script>

<li>
  <code>{node.domain}</code>
  <span class="dim sm">({node.lookups} lookup{node.lookups === 1 ? '' : 's'})</span>
  {#if node.void}<span class="tag warn">Void</span>{/if}
  {#if node.loop}<span class="tag fail">Loop</span>{/if}
  {#if node.macro}<span class="tag off">Macro</span>{/if}
  {#if node.error}<span class="tag warn">{node.error}</span>{/if}
  {#if node.children && node.children.length > 0}
    <ul class="tree-list">
      {#each node.children as child}
        {#if child}
          <SPFTree node={child} />
        {/if}
      {/each}
    </ul>
  {/if}
</li>
