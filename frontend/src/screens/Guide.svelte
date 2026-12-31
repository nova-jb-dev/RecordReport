<!-- Auto-generated from docs/user-guide.md by scripts/build-guide.mjs at build time (static Svelte markup). -->
<script lang="ts">
  import img0 from '../../../docs/guide-images/reports-1-overview.png';
  import img1 from '../../../docs/guide-images/reports-2-senders.png';
  import img2 from '../../../docs/guide-images/reports-3-marked.png';
  import img3 from '../../../docs/guide-images/reports-4-not-ready.png';
  import img4 from '../../../docs/guide-images/reports-5-ready.png';
  import img5 from '../../../docs/guide-images/domain-6-next-record.png';
  import img6 from '../../../docs/guide-images/domain-7-not-found-yet.png';
  import img7 from '../../../docs/guide-images/domain-8-go-back.png';

  const sectionIds = ["g0","g1","g2","g3","g4","g5","g6","g7","g8","g9","g10","g11","g12","g13","g14"];
  let activeId = $state(sectionIds[0] ?? '');

  function updateActiveSection() {
    const scroller = document.getElementById('main');
    if (!scroller) return;
    const atBottom = scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 4;
    if (atBottom && sectionIds.length > 0) {
      activeId = sectionIds[sectionIds.length - 1];
      return;
    }
    const threshold = scroller.getBoundingClientRect().top + 48;
    let current = sectionIds[0] ?? '';
    for (const id of sectionIds) {
      const el = document.getElementById(id);
      if (!el) continue;
      if (el.getBoundingClientRect().top <= threshold) {
        current = id;
      } else {
        break;
      }
    }
    activeId = current;
  }

  $effect(() => {
    const scroller = document.getElementById('main');
    updateActiveSection();
    if (!scroller) return;
    let raf = 0;
    const onScroll = () => {
      if (raf) return;
      raf = requestAnimationFrame(() => {
        raf = 0;
        updateActiveSection();
      });
    };
    scroller.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll, { passive: true });
    return () => {
      if (raf) cancelAnimationFrame(raf);
      scroller.removeEventListener('scroll', onScroll);
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
    };
  });

  function jumpToSection(id: string) {
    activeId = id;
    const target = document.getElementById(id);
    if (target) {
      target.scrollIntoView({ block: 'start' });
      target.focus({ preventScroll: true });
    }
  }
</script>

<div class="head">
  <div>
    <h1>User guide</h1>
  </div>
</div>

<div class="g">
  <nav aria-label="Guide sections">
    <a
      href="#guide"
      aria-current={activeId === 'g0' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g0');
      }}
    >
      Quick start
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g1' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g1');
      }}
    >
      SPF, DKIM and DMARC
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g2' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g2');
      }}
    >
      The four stages
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g3' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g3');
      }}
    >
      Getting the reports
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g4' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g4');
      }}
    >
      Working through the reports
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g5' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g5');
      }}
    >
      Marking senders
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g6' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g6');
      }}
    >
      Asking the client
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g7' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g7');
      }}
    >
      When a genuine sender fails
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g8' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g8');
      }}
    >
      The five checks before moving on
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g9' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g9');
      }}
    >
      Publishing the next record
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g10' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g10');
      }}
    >
      Going back a stage
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g11' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g11');
      }}
    >
      Where reports go
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g12' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g12');
      }}
    >
      Clients and domains
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g13' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g13');
      }}
    >
      If something isn't right
    </a>
    <a
      href="#guide"
      aria-current={activeId === 'g14' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('g14');
      }}
    >
      Your data
    </a>
  </nav>
  <article>
    <h2 id="g0" tabindex="-1">Quick start</h2>
    <ol><li>Go to <strong>Estate</strong> (or choose <strong>Check domains</strong> on <strong>Dashboard</strong>). Choose <strong>New client</strong> to create a client with its <strong>DNS Host</strong>, notes and domains in one step, choose <strong>Add domains</strong> to paste domains for an existing client, or choose <strong>Import file</strong> to bulk-import a CSV of clients and domains.</li><li>RecordReport checks SPF, DKIM and DMARC for each domain, then puts it at a stage.</li><li>Open any domain marked <strong>Fix records</strong> and follow the steps on its page.</li><li>Once a month, save the DMARC reports from the reports mailbox and add them on the <strong>Reports</strong> screen (choose <strong>View reports</strong> on <strong>Dashboard</strong>, <strong>Estate</strong> or a client page to jump straight there).</li><li>Mark each sender as <strong>Genuine</strong> or <strong>Not ours</strong>. See <strong>Marking senders</strong> for what to choose. If you need to share findings with a supplier or colleague, use the <strong>Export report for supplier</strong> bar at the bottom of <strong>Reports</strong>.</li><li>When all five checks pass, the app gives you the next record to publish. Publish it, then choose <strong>I've published it, check DNS</strong>.</li></ol>
    <p>RecordReport never changes DNS or opens a mailbox. You publish the records and add the files yourself.</p>
    <h2 id="g1" tabindex="-1">SPF, DKIM and DMARC</h2>
    <p><strong>SPF</strong> lists the servers allowed to send email for a domain. A domain must have only one SPF record, and it can use no more than 10 DNS lookups.</p>
    <p><strong>DKIM</strong> signs each email so the receiver can tell it hasn't been changed. The public key is in DNS under a name called a selector. Microsoft 365 uses <code>selector1</code> and <code>selector2</code>.</p>
    <p><strong>DMARC</strong> tells receivers what to do when an email fails both checks, and where to send reports. SPF or DKIM must pass for the same domain that is in the From address. This is called matching.</p>
    <table class="plain"><thead><tr><th>Part of the record</th><th>What it does</th></tr></thead><tbody><tr><td><code>v=DMARC1</code></td><td>Says this is a DMARC record. It always comes first.</td></tr><tr><td><code>p=</code></td><td>What to do with email that fails: <code>none</code>, <code>quarantine</code> or <code>reject</code>.</td></tr><tr><td><code>sp=</code></td><td>The same, for subdomains. If it is missing, subdomains follow <code>p</code>.</td></tr><tr><td><code>np=</code></td><td>The same, for subdomains that don't exist.</td></tr><tr><td><code>rua=</code></td><td>Where daily summary reports are sent.</td></tr><tr><td><code>ruf=</code></td><td>Where reports on single emails are sent. Few receivers send these.</td></tr></tbody></table>
    <h2 id="g2" tabindex="-1">The four stages</h2>
    <p><strong>Fix records.</strong> SPF, DKIM or DMARC is missing or broken, or a <code>p=none</code> domain has no <code>rua</code> reporting address yet. Fix this first.</p>
    <p><strong>Monitor (<code>p=none</code> with <code>rua</code>).</strong> Nothing is blocked, and daily reports are arriving so you can see who is sending as the domain.</p>
    <p><strong>Quarantine (<code>p=quarantine</code>).</strong> Email that fails usually goes to junk.</p>
    <p><strong>Reject (<code>p=reject</code>).</strong> Email that fails is refused. This is the target for most domains.</p>
    <p>Move one stage at a time. A parked domain, which sends no email, can go straight to Reject.</p>
    <h3>Reading the DMARC badge colours</h3>
    <ul><li><strong>Green (<code>✓ DMARC</code>):</strong> Enforcing (<code>p=quarantine</code> or <code>p=reject</code>) with a valid <code>rua</code> address and no warnings.</li><li><strong>Sky blue (<code>👁 DMARC</code>):</strong> Actively monitoring (<code>p=none</code>) with a valid <code>rua</code> address and no other warnings.</li><li><strong>Burnt orange (<code>⊘ DMARC</code>):</strong> Valid DMARC record, but <strong>no <code>rua</code> reporting address</strong> is set — you won't receive reports until you add one. Non-parked <code>p=none</code> domains without <code>rua</code> are held in <strong>Fix records · No RUA</strong>; enforcing domains show <strong>Quarantine · No RUA</strong> or <strong>Reject · No RUA</strong>.</li><li><strong>Amber (<code>! DMARC</code>):</strong> Other DMARC warning (for example <code>pct</code> below 100, <code>t=y</code>, a weaker <code>sp=</code>, or an unauthorised external <code>rua</code>).</li><li><strong>Indigo (<code>? DMARC</code>):</strong> External <code>rua</code> address waiting for your confirmation on the Domain screen.</li><li><strong>Red (<code>× DMARC</code>):</strong> DMARC record is missing or broken.</li></ul>
    <h2 id="g3" tabindex="-1">Getting the reports</h2>
    <p>Receivers such as Google and Microsoft send a report each day to the address in <code>rua</code>. If a domain has no <code>rua</code> address, nobody sends reports.</p>
    <p>In Outlook on the web:</p>
    <ul><li>open the report email and download its <code>.zip</code> or <code>.gz</code> attachment, or</li><li>right-click the email and choose <strong>Download</strong>, then <strong>Download as EML</strong>.</li></ul>
    <p><strong>One mailbox for several domains.</strong> Upload everything together. RecordReport files each report under the right domain and tells you if any are for a domain you haven't added.</p>
    <p><strong>Saving many emails at once.</strong> In Outlook on the web, start a new email in its own window. Select the report emails and drag them into it, so they are added as attachments. Send it to the same reports mailbox, open it when it arrives, and choose <strong>Download all</strong>. Drop the zip file on the Reports screen.</p>
    <p>Drop the files on the <strong>Reports</strong> screen (or choose <strong>View reports</strong> from <strong>Dashboard</strong>, <strong>Estate</strong> or a client page to open it). Adding the same report twice does no harm.</p>
    <h2 id="g4" tabindex="-1">Working through the reports</h2>
    <p>Do this once a month for each domain. Open <strong>Reports</strong>, then pick the domain in the search box.</p>
    <img src={img0} alt="The Reports screen, with four numbered areas" width="803" height="1020" />
    <ol><li><strong>Add the files.</strong> Drop them in, or choose <strong>Add report files</strong>.</li><li><strong>Read the summary.</strong> It shows how many reports were new. Duplicates are ones you already added. If it lists a domain you don't have, choose <strong>Add domain</strong> or <strong>Ignore</strong>.</li><li><strong>Look for gaps.</strong> Striped days have no report. Go back to the mailbox and find the missing ones. A day or two missing is normal, and so is a gap for days when the domain sent no email.</li><li><strong>Read the checks.</strong> They show what is stopping the domain from moving on.</li></ol>
    <p>Then scroll down to <strong>Who is sending as this domain</strong> and mark every sender.</p>
    <p><strong>Look across longer periods.</strong> Use the <strong>30 days / 60 days / 90 days / All time</strong> switcher above the coverage chart to inspect older report history. The five move-forward checks always stay strictly on the 30-day window.</p>
    <p><strong>Sharing a report with a supplier.</strong> At the bottom of <strong>Reports</strong>, use <strong>Export report for supplier</strong> to save a CSV file (<strong>Export report (CSV)</strong>) or copy a plain-text summary (<strong>Copy summary</strong>) showing days covered, senders, email counts, and SPF, DKIM and DMARC status for the date window you have selected. Use the <strong>Standard / Detailed</strong> switch beside the text to choose between a grouped summary matching the table on screen (<strong>Standard</strong>) or one row per source IP with reverse DNS (<strong>Detailed</strong>). Your choice is remembered across domains and restarts.</p>
    <h2 id="g5" tabindex="-1">Marking senders</h2>
    <p>Each row is a service or server that sent email using the client's domain. Look at the <strong>DMARC</strong> column first, then SPF and DKIM.</p>
    <ul><li><strong>Matches</strong>: the check passed for the client's domain.</li><li><strong>Doesn't match</strong>: the check passed, but for the sender's own domain.</li><li><strong>Fails</strong>: the check didn't pass.</li></ul>
    <p>An email passes DMARC if SPF <strong>or</strong> DKIM matches. It doesn't need both.</p>
    <img src={img1} alt="A sender list with six rows, lettered A to F" width="796" height="801" />
    <table class="plain"><thead><tr><th>Row</th><th>What it means</th><th>What to do</th></tr></thead><tbody><tr><td><strong>A.</strong> Both match</td><td>The client's normal email, set up properly.</td><td>Choose <strong>Genuine</strong>.</td></tr><tr><td><strong>B.</strong> DKIM matches, SPF doesn't</td><td>A service, such as a newsletter tool, that is set up properly. SPF often doesn't match for these, and that is fine.</td><td>Choose <strong>Genuine</strong> if the client uses it.</td></tr><tr><td><strong>C.</strong> Neither matches, DMARC fails</td><td>A real service that isn't set up for the client's domain.</td><td>Ask the client. If they use it, choose <strong>Genuine</strong> and fix it. If not, choose <strong>Not ours</strong>.</td></tr><tr><td><strong>D.</strong> Everything fails, and it's only an IP address</td><td>Often fake. It could also be a printer, website or old server.</td><td>Ask the client. If nobody knows it, choose <strong>Not ours</strong>.</td></tr><tr><td><strong>E.</strong> Named after a service you know, but everything fails</td><td>Forwarded, changed by a recipient's mail filter, or fake.</td><td>Check who owns the IP address, as below.</td></tr><tr><td><strong>F.</strong> Forwarded copies</td><td>Real email passed on by another server.</td><td>Mark the other senders first. If it then says <strong>no decision needed</strong>, leave it. If not, choose <strong>Genuine</strong> when DMARC passes.</td></tr></tbody></table>
    <p><strong>Checking an IP address (row E).</strong> Search the web for the address and the service's list of sending addresses.</p>
    <ul><li>If the service owns it, choose <strong>Genuine</strong> and ask the service why those emails fail.</li><li>If it doesn't, choose <strong>Not ours</strong>. If they were the client's emails and a recipient's mail filter changed them, you can't fix that in the client's DNS. Tell the client that this recipient may send them to junk.</li></ul>
    <p>This is the same list once it has been marked:</p>
    <img src={img2} alt="The same list with A, B and C marked Genuine, and D and E marked Not ours" width="802" height="861" />
    <p>If you aren't sure, leave the sender unmarked and ask. You can change a mark at any time.</p>
    <h2 id="g6" tabindex="-1">Asking the client</h2>
    <p>Ask about any sender you don't recognise. You can copy this and change the details:</p>
    <blockquote><p>Hi [name],</p><p>We're checking which services send email from northgate.example, so that we can block fakes without blocking your real email. Please could you tell us:</p><ol><li>Do you use Ledgerly? It sent 114 emails from your domain between 1 and 20 June.</li><li>If you do, who can sign in to it? We may need them to change a setting.</li><li>Does anything else send email as you? For example newsletters, invoices, bookings, website forms, printers or scanners.</li></ol><p>Please check with accounts, marketing and whoever runs your website. There's nothing to change yet.</p></blockquote>
    <table class="plain"><thead><tr><th>If they say</th><th>Do this</th></tr></thead><tbody><tr><td>&quot;Yes, we use it&quot;</td><td>Choose <strong>Genuine</strong>. If DMARC fails, fix it using the next section.</td></tr><tr><td>&quot;We used to&quot;</td><td>Ask them to turn it off, then choose <strong>Not ours</strong>.</td></tr><tr><td>&quot;We don't know it&quot;</td><td>Ask them to check with accounts, marketing and their web company. If nobody knows it, choose <strong>Not ours</strong>.</td></tr><tr><td>No reply</td><td>Leave it unmarked. Open the domain and choose <strong>Stay another month</strong>.</td></tr></tbody></table>
    <h2 id="g7" tabindex="-1">When a genuine sender fails</h2>
    <p>This is row C: the client uses the service, but its email fails DMARC. Don't move to a stricter policy until it is fixed, or the client's real email will go to junk or be refused.</p>
    <ol><li>Ask whoever runs the service to open its email settings. Look for <strong>domain authentication</strong>, <strong>verify your domain</strong> or <strong>DKIM</strong>.</li><li>Add the client's domain there. The service gives you one or more DNS records.</li><li>Publish those records in the client's DNS, then choose <strong>Verify</strong> in the service.</li><li>Ask the client to send you a test email from the service. In its headers, look for <code>dkim=pass</code> with the client's domain after <code>header.d=</code>.</li><li>Add new reports over the next two weeks. The service appears as a new row without &quot;(not matching)&quot;. Choose <strong>Genuine</strong> for that row too.</li></ol>
    <p>The app looks at the last 14 days of reports, so the old failures stop counting after about two weeks.</p>
    <p><strong>Don't just add the service to SPF.</strong> Many services use their own return address, so SPF would still not match.</p>
    <p><strong>If the service can't use DKIM for the client's domain,</strong> ask if it can send from its own address instead. If not, stay at this stage or move the client to a service that can.</p>
    <h2 id="g8" tabindex="-1">The five checks before moving on</h2>
    <img src={img3} alt="The checks panel at Monitor, with three checks still to pass" width="303" height="916" />
    <table class="plain"><thead><tr><th>Check</th><th>If it doesn't pass</th></tr></thead><tbody><tr><td>At least 30 days at this stage</td><td>Wait. If you have older reports, add them, because they can count towards the 30 days.</td></tr><tr><td>Reports cover 25 of the last 30 days</td><td>Find the missing reports in the mailbox and add them. If the domain sends very little email, some days will never have a report. Once you have at least two months of reports and know every sender, use <strong>Override with a reason</strong>.</td></tr><tr><td>Every sender is marked</td><td>Mark the senders it lists.</td></tr><tr><td>Each genuine sender passed on at least 98%</td><td>Fix the sender it names. See <strong>When a genuine sender fails</strong>.</td></tr><tr><td>SPF, DKIM and DMARC pass today</td><td>Choose <strong>Open domain</strong>, then <strong>Check DNS now</strong>. Fix anything that fails.</td></tr></tbody></table>
    <p><strong>Few emails.</strong> If there were fewer than 100 genuine emails, the app asks you to confirm before moving on. Check with the client that nothing is missing, such as a yearly mailing. Then open the domain, tick the box and choose <strong>Prepare next record</strong>.</p>
    <p>You can change these numbers in <strong>Settings</strong>. <strong>Override with a reason</strong> skips the checks and keeps your reason in the domain's history. Only use it if you know who sends for the domain, because genuine email can end up in junk or be refused.</p>
    <h2 id="g9" tabindex="-1">Publishing the next record</h2>
    <p>When every check passes, the panel says the domain is ready. Choose <strong>See the new record</strong>.</p>
    <img src={img4} alt="The checks panel with every check passed and the See the new record button" width="303" height="714" />
    <table class="plain"><thead><tr><th>Stage now</th><th>Publish next</th><th>Example</th></tr></thead><tbody><tr><td>Fix records</td><td>Monitor</td><td><code>v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example</code></td></tr><tr><td>Monitor</td><td>Quarantine</td><td><code>v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example</code></td></tr><tr><td>Quarantine</td><td>Reject</td><td><code>v=DMARC1; p=reject; sp=reject; np=reject; rua=mailto:quarantine@northgate.example</code></td></tr><tr><td>Reject</td><td>Nothing</td><td>You're done. Keep adding reports each month, and mark any new senders.</td></tr></tbody></table>
    <p>These are only examples. Always copy the record from the app, because it is made for that domain.</p>
    <img src={img5} alt="The next record, with the copy, check DNS and calendar buttons numbered" width="474" height="387" />
    <ol><li><strong>Tell the client first.</strong> Then choose <strong>Copy host</strong> and <strong>Copy value</strong>, or choose <strong>Copy DNS request</strong> to copy a ready-to-paste <code>Record Type</code> / <code>Host</code> (with the short auto-fill hint) / <code>Points to address</code> block for a client email or DNS-host ticket. Change the existing DMARC record in their DNS — don't add a second one, because a domain can only have one.</li><li>Choose <strong>I've published it, check DNS</strong>. The domain moves to its new stage and the 30 days start again.</li><li>Choose <strong>Add review to calendar</strong>, so you remember to come back in a month.</li></ol>
    <p>If it says <strong>Not confirmed yet</strong>, compare the two boxes. The new record may not have spread yet, so try again later. If it still doesn't match, check for a typing mistake or the wrong host name.</p>
    <img src={img6} alt="A Not confirmed yet message comparing live DNS with the expected record" width="474" height="720" />
    <p><strong>In the first week,</strong> ask the client if anyone has missed an email, and add new reports. If real email is going missing, go back.</p>
    <h2 id="g10" tabindex="-1">Going back a stage</h2>
    <p>If real email goes to junk or is refused after a change:</p>
    <ol><li>Open the domain and choose <strong>Go back one stage</strong>. Type a reason, then choose <strong>Show rollback record</strong>.</li><li>Publish that record and check DNS, as before.</li><li>On <strong>Reports</strong>, find the genuine sender that is failing and fix it.</li></ol>
    <img src={img7} alt="The Go back one stage box with a reason typed in" width="560" height="274" />
    <h2 id="g11" tabindex="-1">Where reports go</h2>
    <p>The usual address is <code>quarantine@</code> the domain itself. If reports go to a different domain, that domain must publish a record that accepts them. RecordReport checks for it and gives you the record if it is missing.</p>
    <p>You may be asked to confirm that the other domain belongs to the same client. DNS can show that reports are accepted, but not who owns the domain.</p>
    <h2 id="g12" tabindex="-1">Clients and domains</h2>
    <p><strong>Estate</strong> lists every domain under its client. Domains with no client are at the top.</p>
    <ul><li>Choose <strong>New client</strong> to add a client's name, <strong>DNS Host</strong>, notes and optional initial domains in one step. When <strong>DNS Host</strong> is filled in, it appears as <strong>Provider</strong> next to <strong>Last checked</strong> on the client's page and can be searched from <strong>Estate</strong>.</li><li>Choose <strong>Import file</strong> to bulk-import domains from a <code>.csv</code> or <code>.txt</code> file. Choose <strong>Download template (.csv)</strong> for a ready-made spreadsheet (<code>domain,client,dns_host,notes</code>) that automatically creates clients with their DNS host and notes and assigns each domain to them.</li><li>Use the <strong>Stages</strong> dropdown (which shows live domain counts for <strong>All stages</strong>, <strong>Fix records</strong>, <strong>Monitor</strong>, <strong>Quarantine</strong>, <strong>Reject</strong>, and <strong>Missing RUA</strong>) alongside the client filter and search bar to focus on domains that need attention.</li><li>At the bottom of <strong>Estate</strong>, choose <strong>Export CSV</strong> or <strong>Export PDF</strong> to export companies, domains, stages, and granular SPF, DKIM and DMARC statuses (<code>Pass</code>, <code>Monitor</code>, <code>No RUA</code>, <code>Warning</code>, <code>Review</code>, <code>Fail</code>, <code>Not needed</code>). If any filter is active, RecordReport asks whether to export only the filtered list or the full estate.</li><li>Choose a client to see its provider and notes, check all its domains, jump to <strong>View reports</strong>, add more domains, or use <strong>Export client summary</strong> (<strong>Copy summary</strong> / <strong>Export CSV</strong>) at the bottom of the client page. Returning to <strong>Estate</strong> brings you back to where you scrolled.</li><li>Choose a domain to see its records, next step and history.</li><li>To move a domain to another client, open it and choose <strong>Manage</strong>. If you add or import a domain that already belongs to another client, it stays there and RecordReport offers <strong>Move it here</strong>.</li></ul>
    <h2 id="g13" tabindex="-1">If something isn't right</h2>
    <p><strong>Email has gone missing after a change.</strong> See <strong>Going back a stage</strong>.</p>
    <p><strong>It says &quot;Couldn't check&quot;.</strong> DNS didn't answer. This is not a fail, and the last good result is kept. Check your connection and try again.</p>
    <p><strong>DKIM isn't found, but the client says it is set up.</strong> They may use a different selector. Look at the headers of an email they sent: the selector is after <code>s=</code> in the <code>DKIM-Signature</code> line. Add it under <strong>Manage</strong> and choose <strong>Save changes</strong> to check DNS.</p>
    <p><strong>You published a record, but it isn't found.</strong> DNS changes can take a few hours. Check the host name too, because some DNS providers add the domain for you.</p>
    <h2 id="g14" tabindex="-1">Your data</h2>
    <p>Everything is stored on this computer. RecordReport only goes online for two things:</p>
    <ul><li><strong>DNS lookups</strong> for the domains you check (and reverse DNS for source IPs in imported reports). If direct DNS is blocked, it uses Cloudflare or Google DNS instead, and they can see which names it looks up.</li><li><strong>Signed update checks</strong> (on by default, at most once a day, or when you click <strong>Check now</strong> in <strong>Settings</strong>). RecordReport checks GitHub Releases sending only <code>User-Agent: RecordReport</code> with no user, client, domain or PC data. Every update is cryptographically signed and checked against keys built into the app before anything is downloaded or installed, and nothing is downloaded or installed without your click. You can turn off daily checks in <strong>Settings → Updates</strong>.</li></ul>
    <p>Use <strong>Back up</strong> in <strong>Settings</strong> to save a copy. You can also switch between <strong>Light</strong>, <strong>Dark</strong> and <strong>Match system</strong> there, and use <strong>Report housekeeping</strong> to prune older raw DMARC report rows (keeping the last 90, 180 or 365 days) after an automatic safety backup — stage history, sender names, <strong>Genuine</strong> / <strong>Not ours</strong> decisions, reviews and confirmed destinations are always kept. The backup contains client names and report data, so store it somewhere safe.</p>
  </article>
</div>
