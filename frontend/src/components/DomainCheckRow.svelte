<script lang="ts">
  import Icon from './Icon.svelte';
  import Tag from './Tag.svelte';
  import { statusTagKind } from '../lib/api';
  import type { CheckFinding } from '../../bindings/github.com/nova-jb-dev/RecordReport/internal/store';

  interface Props {
    domainId: number;
    fqdn: string;
    spfStatus: string;
    dkimStatus: string;
    dmarcStatus: string;
    overallStatus: string;
    errorDetail?: string;
    findings?: CheckFinding[];
    defaultOpen?: boolean;
    alreadyInClientName?: string;
    targetClientName?: string;
    onMoveHere?: () => void;
    onOpenDomain: (domainId: number) => void;
  }

  let {
    domainId,
    fqdn,
    spfStatus,
    dkimStatus,
    dmarcStatus,
    overallStatus,
    errorDetail = '',
    findings = [],
    defaultOpen = false,
    alreadyInClientName = '',
    targetClientName = '',
    onMoveHere,
    onOpenDomain,
  }: Props = $props();

  function overallLabel(st: string): string {
    switch (st) {
      case 'pass':
        return 'Pass';
      case 'pass_with_notes':
        return 'Pass with notes';
      case 'fail':
        return 'Fail';
      case 'couldnt_check':
        return "Couldn't check";
      case 'still_updating':
        return 'Still updating';
      case 'not_checked':
        return 'Not checked yet';
      default:
        return st;
    }
  }
</script>

<details class="res" open={defaultOpen || Boolean(alreadyInClientName)}>
  <summary>
    <Icon name="go" />
    <span class="link">{fqdn}</span>
    <Tag kind={statusTagKind(spfStatus)} label="SPF" />
    <Tag kind={statusTagKind(dkimStatus)} label="DKIM" />
    <Tag kind={statusTagKind(dmarcStatus)} label="DMARC" />
    <Tag kind={statusTagKind(overallStatus)} label={overallLabel(overallStatus)} />
  </summary>
  <div class="in">
    {#if alreadyInClientName && onMoveHere}
      <div class="banner mb-12">
        <span class="sm">
          Already belongs to <b>{alreadyInClientName}</b>, so it was left there.
        </span>
        <button class="b sm-btn" type="button" onclick={onMoveHere}>
          Move it here{targetClientName ? ` (${targetClientName})` : ''}
        </button>
      </div>
    {/if}
    {#if errorDetail}
      <div class="note">
        <Tag kind="warn" label={overallLabel(overallStatus)} />
        <span>{errorDetail}</span>
      </div>
    {/if}
    {#if findings && findings.length > 0}
      {#each findings as f}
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
          </span>
        </div>
      {/each}
    {:else if !errorDetail}
      <p class="dim">
        {overallStatus === 'not_checked' ? 'Not checked yet.' : 'SPF, DKIM and DMARC all pass with no notes.'}
      </p>
    {/if}
    <button
      class="b t mt-8"
      type="button"
      onclick={() => onOpenDomain(domainId)}
    >
      Open domain
    </button>
  </div>
</details>
