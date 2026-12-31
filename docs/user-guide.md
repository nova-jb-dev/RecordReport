# User guide

## Quick start

1. Go to **Estate** (or choose **Check domains** on **Dashboard**). Choose **New client** to create a client with its **DNS Host**, notes and domains in one step, choose **Add domains** to paste domains for an existing client, or choose **Import file** to bulk-import a CSV of clients and domains.
2. RecordReport checks SPF, DKIM and DMARC for each domain, then puts it at a stage.
3. Open any domain marked **Fix records** and follow the steps on its page.
4. Once a month, save the DMARC reports from the reports mailbox and add them on the **Reports** screen (choose **View reports** on **Dashboard**, **Estate** or a client page to jump straight there).
5. Mark each sender as **Genuine** or **Not ours**. See **Marking senders** for what to choose. If you need to share findings with a supplier or colleague, use the **Export report for supplier** bar at the bottom of **Reports**.
6. When all five checks pass, the app gives you the next record to publish. Publish it, then choose **I've published it, check DNS**.

RecordReport never changes DNS or opens a mailbox. You publish the records and add the files yourself.

## SPF, DKIM and DMARC

**SPF** lists the servers allowed to send email for a domain. A domain must have only one SPF record, and it can use no more than 10 DNS lookups.

**DKIM** signs each email so the receiver can tell it hasn't been changed. The public key is in DNS under a name called a selector. Microsoft 365 uses `selector1` and `selector2`.

**DMARC** tells receivers what to do when an email fails both checks, and where to send reports. SPF or DKIM must pass for the same domain that is in the From address. This is called matching.

| Part of the record | What it does |
|---|---|
| `v=DMARC1` | Says this is a DMARC record. It always comes first. |
| `p=` | What to do with email that fails: `none`, `quarantine` or `reject`. |
| `sp=` | The same, for subdomains. If it is missing, subdomains follow `p`. |
| `np=` | The same, for subdomains that don't exist. |
| `rua=` | Where daily summary reports are sent. |
| `ruf=` | Where reports on single emails are sent. Few receivers send these. |

## The four stages

**Fix records.** SPF, DKIM or DMARC is missing or broken, or a `p=none` domain has no `rua` reporting address yet. Fix this first.

**Monitor (`p=none` with `rua`).** Nothing is blocked, and daily reports are arriving so you can see who is sending as the domain.

**Quarantine (`p=quarantine`).** Email that fails usually goes to junk.

**Reject (`p=reject`).** Email that fails is refused. This is the target for most domains.

Move one stage at a time. A parked domain, which sends no email, can go straight to Reject.

### Reading the DMARC badge colours

- **Green (`✓ DMARC`):** Enforcing (`p=quarantine` or `p=reject`) with a valid `rua` address and no warnings.
- **Sky blue (`👁 DMARC`):** Actively monitoring (`p=none`) with a valid `rua` address and no other warnings.
- **Burnt orange (`⊘ DMARC`):** Valid DMARC record, but **no `rua` reporting address** is set — you won't receive reports until you add one. Non-parked `p=none` domains without `rua` are held in **Fix records · No RUA**; enforcing domains show **Quarantine · No RUA** or **Reject · No RUA**.
- **Amber (`! DMARC`):** Other DMARC warning (for example `pct` below 100, `t=y`, a weaker `sp=`, or an unauthorised external `rua`).
- **Indigo (`? DMARC`):** External `rua` address waiting for your confirmation on the Domain screen.
- **Red (`× DMARC`):** DMARC record is missing or broken.

## Getting the reports

Receivers such as Google and Microsoft send a report each day to the address in `rua`. If a domain has no `rua` address, nobody sends reports.

In Outlook on the web:

- open the report email and download its `.zip` or `.gz` attachment, or
- right-click the email and choose **Download**, then **Download as EML**.

**One mailbox for several domains.** Upload everything together. RecordReport files each report under the right domain and tells you if any are for a domain you haven't added.

**Saving many emails at once.** In Outlook on the web, start a new email in its own window. Select the report emails and drag them into it, so they are added as attachments. Send it to the same reports mailbox, open it when it arrives, and choose **Download all**. Drop the zip file on the Reports screen.

Drop the files on the **Reports** screen (or choose **View reports** from **Dashboard**, **Estate** or a client page to open it). Adding the same report twice does no harm.

## Working through the reports

Do this once a month for each domain. Open **Reports**, then pick the domain in the search box.

![The Reports screen, with four numbered areas](guide-images/reports-1-overview.png)

1. **Add the files.** Drop them in, or choose **Add report files**.
2. **Read the summary.** It shows how many reports were new. Duplicates are ones you already added. If it lists a domain you don't have, choose **Add domain** or **Ignore**.
3. **Look for gaps.** Striped days have no report. Go back to the mailbox and find the missing ones. A day or two missing is normal, and so is a gap for days when the domain sent no email.
4. **Read the checks.** They show what is stopping the domain from moving on.

Then scroll down to **Who is sending as this domain** and mark every sender.

**Look across longer periods.** Use the **30 days / 60 days / 90 days / All time** switcher above the coverage chart to inspect older report history. The five move-forward checks always stay strictly on the 30-day window.

**Sharing a report with a supplier.** At the bottom of **Reports**, use **Export report for supplier** to save a CSV file (**Export report (CSV)**) or copy a plain-text summary (**Copy summary**) showing days covered, senders, email counts, and SPF, DKIM and DMARC status for the date window you have selected. Use the **Standard / Detailed** switch beside the text to choose between a grouped summary matching the table on screen (**Standard**) or one row per source IP with reverse DNS (**Detailed**). Your choice is remembered across domains and restarts.

## Marking senders

Each row is a service or server that sent email using the client's domain. Look at the **DMARC** column first, then SPF and DKIM.

- **Matches**: the check passed for the client's domain.
- **Doesn't match**: the check passed, but for the sender's own domain.
- **Fails**: the check didn't pass.

An email passes DMARC if SPF **or** DKIM matches. It doesn't need both.

![A sender list with six rows, lettered A to F](guide-images/reports-2-senders.png)

| Row | What it means | What to do |
|---|---|---|
| **A.** Both match | The client's normal email, set up properly. | Choose **Genuine**. |
| **B.** DKIM matches, SPF doesn't | A service, such as a newsletter tool, that is set up properly. SPF often doesn't match for these, and that is fine. | Choose **Genuine** if the client uses it. |
| **C.** Neither matches, DMARC fails | A real service that isn't set up for the client's domain. | Ask the client. If they use it, choose **Genuine** and fix it. If not, choose **Not ours**. |
| **D.** Everything fails, and it's only an IP address | Often fake. It could also be a printer, website or old server. | Ask the client. If nobody knows it, choose **Not ours**. |
| **E.** Named after a service you know, but everything fails | Forwarded, changed by a recipient's mail filter, or fake. | Check who owns the IP address, as below. |
| **F.** Forwarded copies | Real email passed on by another server. | Mark the other senders first. If it then says **no decision needed**, leave it. If not, choose **Genuine** when DMARC passes. |

**Checking an IP address (row E).** Search the web for the address and the service's list of sending addresses.

- If the service owns it, choose **Genuine** and ask the service why those emails fail.
- If it doesn't, choose **Not ours**. If they were the client's emails and a recipient's mail filter changed them, you can't fix that in the client's DNS. Tell the client that this recipient may send them to junk.

This is the same list once it has been marked:

![The same list with A, B and C marked Genuine, and D and E marked Not ours](guide-images/reports-3-marked.png)

If you aren't sure, leave the sender unmarked and ask. You can change a mark at any time.

## Asking the client

Ask about any sender you don't recognise. You can copy this and change the details:

> Hi [name],
>
> We're checking which services send email from northgate.example, so that we can block fakes without blocking your real email. Please could you tell us:
>
> 1. Do you use Ledgerly? It sent 114 emails from your domain between 1 and 20 June.
> 2. If you do, who can sign in to it? We may need them to change a setting.
> 3. Does anything else send email as you? For example newsletters, invoices, bookings, website forms, printers or scanners.
>
> Please check with accounts, marketing and whoever runs your website. There's nothing to change yet.

| If they say | Do this |
|---|---|
| "Yes, we use it" | Choose **Genuine**. If DMARC fails, fix it using the next section. |
| "We used to" | Ask them to turn it off, then choose **Not ours**. |
| "We don't know it" | Ask them to check with accounts, marketing and their web company. If nobody knows it, choose **Not ours**. |
| No reply | Leave it unmarked. Open the domain and choose **Stay another month**. |

## When a genuine sender fails

This is row C: the client uses the service, but its email fails DMARC. Don't move to a stricter policy until it is fixed, or the client's real email will go to junk or be refused.

1. Ask whoever runs the service to open its email settings. Look for **domain authentication**, **verify your domain** or **DKIM**.
2. Add the client's domain there. The service gives you one or more DNS records.
3. Publish those records in the client's DNS, then choose **Verify** in the service.
4. Ask the client to send you a test email from the service. In its headers, look for `dkim=pass` with the client's domain after `header.d=`.
5. Add new reports over the next two weeks. The service appears as a new row without "(not matching)". Choose **Genuine** for that row too.

The app looks at the last 14 days of reports, so the old failures stop counting after about two weeks.

**Don't just add the service to SPF.** Many services use their own return address, so SPF would still not match.

**If the service can't use DKIM for the client's domain,** ask if it can send from its own address instead. If not, stay at this stage or move the client to a service that can.

## The five checks before moving on

![The checks panel at Monitor, with three checks still to pass](guide-images/reports-4-not-ready.png)

| Check | If it doesn't pass |
|---|---|
| At least 30 days at this stage | Wait. If you have older reports, add them, because they can count towards the 30 days. |
| Reports cover 25 of the last 30 days | Find the missing reports in the mailbox and add them. If the domain sends very little email, some days will never have a report. Once you have at least two months of reports and know every sender, use **Override with a reason**. |
| Every sender is marked | Mark the senders it lists. |
| Each genuine sender passed on at least 98% | Fix the sender it names. See **When a genuine sender fails**. |
| SPF, DKIM and DMARC pass today | Choose **Open domain**, then **Check DNS now**. Fix anything that fails. |

**Few emails.** If there were fewer than 100 genuine emails, the app asks you to confirm before moving on. Check with the client that nothing is missing, such as a yearly mailing. Then open the domain, tick the box and choose **Prepare next record**.

You can change these numbers in **Settings**. **Override with a reason** skips the checks and keeps your reason in the domain's history. Only use it if you know who sends for the domain, because genuine email can end up in junk or be refused.

## Publishing the next record

When every check passes, the panel says the domain is ready. Choose **See the new record**.

![The checks panel with every check passed and the See the new record button](guide-images/reports-5-ready.png)

| Stage now | Publish next | Example |
|---|---|---|
| Fix records | Monitor | `v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example` |
| Monitor | Quarantine | `v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example` |
| Quarantine | Reject | `v=DMARC1; p=reject; sp=reject; np=reject; rua=mailto:quarantine@northgate.example` |
| Reject | Nothing | You're done. Keep adding reports each month, and mark any new senders. |

These are only examples. Always copy the record from the app, because it is made for that domain.

![The next record, with the copy, check DNS and calendar buttons numbered](guide-images/domain-6-next-record.png)

1. **Tell the client first.** Then choose **Copy host** and **Copy value**, or choose **Copy DNS request** to copy a ready-to-paste `Record Type` / `Host` (with the short auto-fill hint) / `Points to address` block for a client email or DNS-host ticket. Change the existing DMARC record in their DNS — don't add a second one, because a domain can only have one.
2. Choose **I've published it, check DNS**. The domain moves to its new stage and the 30 days start again.
3. Choose **Add review to calendar**, so you remember to come back in a month.

If it says **Not confirmed yet**, compare the two boxes. The new record may not have spread yet, so try again later. If it still doesn't match, check for a typing mistake or the wrong host name.

![A Not confirmed yet message comparing live DNS with the expected record](guide-images/domain-7-not-found-yet.png)

**In the first week,** ask the client if anyone has missed an email, and add new reports. If real email is going missing, go back.

## Going back a stage

If real email goes to junk or is refused after a change:

1. Open the domain and choose **Go back one stage**. Type a reason, then choose **Show rollback record**.
2. Publish that record and check DNS, as before.
3. On **Reports**, find the genuine sender that is failing and fix it.

![The Go back one stage box with a reason typed in](guide-images/domain-8-go-back.png)

## Where reports go

The usual address is `quarantine@` the domain itself. If reports go to a different domain, that domain must publish a record that accepts them. RecordReport checks for it and gives you the record if it is missing.

You may be asked to confirm that the other domain belongs to the same client. DNS can show that reports are accepted, but not who owns the domain.

## Clients and domains

**Estate** lists every domain under its client. Domains with no client are at the top.

- Choose **New client** to add a client's name, **DNS Host**, notes and optional initial domains in one step. When **DNS Host** is filled in, it appears as **Provider** next to **Last checked** on the client's page and can be searched from **Estate**.
- Choose **Import file** to bulk-import domains from a `.csv` or `.txt` file. Choose **Download template (.csv)** for a ready-made spreadsheet (`domain,client,dns_host,notes`) that automatically creates clients with their DNS host and notes and assigns each domain to them.
- Use the **Stages** dropdown (which shows live domain counts for **All stages**, **Fix records**, **Monitor**, **Quarantine**, **Reject**, and **Missing RUA**) alongside the client filter and search bar to focus on domains that need attention.
- At the bottom of **Estate**, choose **Export CSV** or **Export PDF** to export companies, domains, stages, and granular SPF, DKIM and DMARC statuses (`Pass`, `Monitor`, `No RUA`, `Warning`, `Review`, `Fail`, `Not needed`). If any filter is active, RecordReport asks whether to export only the filtered list or the full estate.
- Choose a client to see its provider and notes, check all its domains, jump to **View reports**, add more domains, or use **Export client summary** (**Copy summary** / **Export CSV**) at the bottom of the client page. Returning to **Estate** brings you back to where you scrolled.
- Choose a domain to see its records, next step and history.
- To move a domain to another client, open it and choose **Manage**. If you add or import a domain that already belongs to another client, it stays there and RecordReport offers **Move it here**.

## If something isn't right

**Email has gone missing after a change.** See **Going back a stage**.

**It says "Couldn't check".** DNS didn't answer. This is not a fail, and the last good result is kept. Check your connection and try again.

**DKIM isn't found, but the client says it is set up.** They may use a different selector. Look at the headers of an email they sent: the selector is after `s=` in the `DKIM-Signature` line. Add it under **Manage** and choose **Save changes** to check DNS.

**You published a record, but it isn't found.** DNS changes can take a few hours. Check the host name too, because some DNS providers add the domain for you.

## Your data

Everything is stored on this computer. RecordReport only goes online for two things:

- **DNS lookups** for the domains you check (and reverse DNS for source IPs in imported reports). If direct DNS is blocked, it uses Cloudflare or Google DNS instead, and they can see which names it looks up.
- **Signed update checks** (on by default, at most once a day, or when you click **Check now** in **Settings**). RecordReport checks GitHub Releases sending only `User-Agent: RecordReport` with no user, client, domain or PC data. Every update is cryptographically signed and checked against keys built into the app before anything is downloaded or installed, and nothing is downloaded or installed without your click. You can turn off daily checks in **Settings → Updates**.

Use **Back up** in **Settings** to save a copy. You can also switch between **Light**, **Dark** and **Match system** there, and use **Report housekeeping** to prune older raw DMARC report rows (keeping the last 90, 180 or 365 days) after an automatic safety backup — stage history, sender names, **Genuine** / **Not ours** decisions, reviews and confirmed destinations are always kept. The backup contains client names and report data, so store it somewhere safe.
