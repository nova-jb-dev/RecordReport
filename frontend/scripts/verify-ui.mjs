import { createServer } from 'node:http';
import { mkdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import { chromium } from 'playwright';

const FRONTEND_DIR = resolve(import.meta.dirname, '..');
const DIST_DIR = join(FRONTEND_DIR, 'dist');
const SCREENSHOTS_DIR = resolve(FRONTEND_DIR, '..', 'docs', 'screenshots');
mkdirSync(SCREENSHOTS_DIR, { recursive: true });

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
};

function startStaticServer() {
  return new Promise((resolvePromise) => {
    const server = createServer((req, res) => {
      const reqPath = (req.url || '/').split('?')[0];
      if (reqPath === '/favicon.ico') {
        res.writeHead(204);
        res.end();
        return;
      }
      if (reqPath === '/wails/custom.js') {
        res.writeHead(200, {
          'Content-Type': MIME['.js'],
          'Content-Security-Policy': STRICT_CSP,
        });
        res.end('// Wails runtime stub for static CSP verification\n');
        return;
      }
      const rel = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
      const fullPath = resolve(DIST_DIR, rel);
      if (!fullPath.startsWith(DIST_DIR)) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
      }
      try {
        const st = statSync(fullPath);
        if (!st.isFile()) throw new Error('not file');
        const ext = extname(fullPath);
        res.writeHead(200, {
          'Content-Type': MIME[ext] || 'application/octet-stream',
          'Content-Security-Policy': STRICT_CSP,
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
        });
        res.end(readFileSync(fullPath));
      } catch {
        console.error('404 for:', reqPath);
        res.writeHead(404);
        res.end('Not found');
      }
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolvePromise({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function buildMockPayload(xssMode) {
  const xssDomain = xssMode ? '<img src=x onerror="window.__xss=1">xss.example' : 'northgate.example';
  const xssClient = xssMode ? '<script>window.__xss=2</script>Evil Client' : 'Northgate Motors';
  const xssText = xssMode ? '<img src=x onerror="window.__xss=3">hostile note' : 'Policy is p=none, so failing mail is still delivered.';

  const clients = [
    { id: 1, name: 'Unassigned', notes: '', isSystem: true, domainCount: 0 },
    { id: 2, name: xssClient, notes: xssMode ? '<img src=x onerror="window.__xss=9">Line 1\nLine 2' : 'Web agency runs their DNS.\nAllow two working days.', isSystem: false, domainCount: 3 },
    { id: 3, name: 'Harbour Dental', notes: 'We manage their DNS.', isSystem: false, domainCount: 2 },
    { id: 4, name: 'Fernhill School', notes: 'Only make changes in the school holidays.', isSystem: false, domainCount: 1 },
  ];

  const domains = [
    {
      id: 1,
      clientId: 2,
      clientName: xssClient,
      fqdn: xssDomain,
      displayName: xssDomain,
      targetPolicy: 'reject',
      isParked: false,
      currentStage: 'monitor',
      stageLabel: 'Monitor',
      stageSince: '2026-11-23',
      regressionFlagged: false,
      overallStatus: 'pass_with_notes',
      spfStatus: 'ok',
      dkimStatus: 'ok',
      dmarcStatus: 'mon',
      missingRua: false,
      nextReviewDue: '2026-12-23',
      reviewStatus: 'overdue',
      daysUntilDue: -1,
      nextAction: 'Review overdue',
      nextRoute: 'reports',
    },
    {
      id: 2,
      clientId: 2,
      clientName: xssClient,
      fqdn: 'northgate-vans.example',
      displayName: 'northgate-vans.example',
      targetPolicy: 'reject',
      isParked: false,
      currentStage: 'monitor',
      stageLabel: 'Monitor',
      regressionFlagged: false,
      overallStatus: 'pass_with_notes',
      spfStatus: 'ok',
      dkimStatus: 'ok',
      dmarcStatus: 'rev',
      nextReviewDue: '2027-01-04',
      reviewStatus: 'upcoming',
      daysUntilDue: 11,
      nextAction: 'Confirm where reports go',
      nextRoute: 'domain',
    },
    {
      id: 3,
      clientId: 2,
      clientName: xssClient,
      fqdn: 'northgate-parts.example',
      displayName: 'northgate-parts.example',
      targetPolicy: 'reject',
      isParked: false,
      currentStage: 'monitor',
      stageLabel: 'Monitor',
      regressionFlagged: false,
      overallStatus: 'pass_with_notes',
      spfStatus: 'ok',
      dkimStatus: 'ok',
      dmarcStatus: 'warn',
      nextReviewDue: '2027-01-04',
      reviewStatus: 'upcoming',
      daysUntilDue: 11,
      nextAction: 'Authorise its reports',
      nextRoute: 'domain',
    },
    {
      id: 4,
      clientId: 3,
      clientName: 'Harbour Dental',
      fqdn: 'harbourdental.example',
      displayName: 'harbourdental.example',
      targetPolicy: 'reject',
      isParked: false,
      currentStage: 'quarantine',
      stageLabel: 'Quarantine',
      regressionFlagged: false,
      overallStatus: 'pass',
      spfStatus: 'ok',
      dkimStatus: 'ok',
      dmarcStatus: 'ok',
      nextReviewDue: '28 Dec 2026',
      reviewStatus: 'due_soon',
      daysUntilDue: 4,
      nextAction: 'Review in 4 days',
      nextRoute: 'domain',
    },
    {
      id: 5,
      clientId: 3,
      clientName: 'Harbour Dental',
      fqdn: 'harbour-smiles.example',
      displayName: 'harbour-smiles.example',
      targetPolicy: 'reject',
      isParked: false,
      currentStage: 'fix_records',
      stageLabel: 'Fix records',
      regressionFlagged: false,
      overallStatus: 'fail',
      spfStatus: 'ok',
      dkimStatus: 'fail',
      dmarcStatus: 'norua',
      missingRua: true,
      nextAction: 'Publish DKIM',
      nextRoute: 'domain',
    },
    {
      id: 6,
      clientId: 4,
      clientName: 'Fernhill School',
      fqdn: 'fernhill.example',
      displayName: 'fernhill.example',
      targetPolicy: 'reject',
      isParked: false,
      currentStage: 'fix_records',
      stageLabel: 'Fix records',
      regressionFlagged: false,
      overallStatus: 'fail',
      spfStatus: 'fail',
      dkimStatus: 'ok',
      dmarcStatus: 'ok',
      nextAction: 'Fix SPF record',
      nextRoute: 'domain',
    },
  ];

  const dashboard = {
    clients,
    domains,
    stageCounts: { fixRecords: 2, monitor: 3, quarantine: 1, reject: 0, total: 6 },
    overdueCount: 1,
    dueSoonCount: 1,
    fixCount: 2,
    emptyFirstRun: false,
  };

  const checkSummary = {
    checkedAt: '2026-12-24T16:12:00Z',
    total: 3,
    passCount: 1,
    notesCount: 1,
    failCount: 1,
    errorCount: 0,
    updatingCount: 0,
    dnsRoute: 'direct',
    cachedWarning: false,
    cancelled: false,
    results: [
      {
        domainId: 6,
        fqdn: 'fernhill.example',
        clientName: 'Fernhill School',
        overallStatus: 'fail',
        spfStatus: 'fail',
        dkimStatus: 'ok',
        dmarcStatus: 'ok',
        currentStage: 'fix_records',
        stageLabel: 'Fix records',
        dnsRoute: 'direct',
        cachedWarning: false,
        findings: [
          {
            Level: 'fail',
            Message: xssMode ? '<img src=x onerror="window.__xss=4">Two SPF records found.' : 'Two SPF records found. Only one is allowed, so receivers treat SPF as broken.',
            ActionHint: 'Merge both SPF records into a single TXT record.',
          },
        ],
      },
      {
        domainId: 1,
        fqdn: xssDomain,
        clientName: xssClient,
        overallStatus: 'pass_with_notes',
        spfStatus: 'ok',
        dkimStatus: 'ok',
        dmarcStatus: 'ok',
        currentStage: 'monitor',
        stageLabel: 'Monitor',
        dnsRoute: 'direct',
        cachedWarning: false,
        findings: [{ Level: 'warn', Message: xssText, ActionHint: '' }],
      },
      {
        domainId: 4,
        fqdn: 'harbourdental.example',
        clientName: 'Harbour Dental',
        overallStatus: 'pass',
        spfStatus: 'ok',
        dkimStatus: 'ok',
        dmarcStatus: 'ok',
        currentStage: 'quarantine',
        stageLabel: 'Quarantine',
        dnsRoute: 'direct',
        cachedWarning: false,
        findings: [],
      },
    ],
  };

  const gate = {
    applicable: true,
    currentStage: 'monitor',
    nextStage: 'quarantine',
    parkedFastPath: false,
    allPassed: true,
    canMoveForward: true,
    daysAtStage: 31,
    coveredDaysIn30: 28,
    genuineMessages30d: 6146,
    lowVolumeWarning: false,
    rules: [
      { number: 1, title: 'At least 30 days at Monitor', passed: true, summary: '31 of 30 days completed.' },
      { number: 2, title: 'Reports cover at least 25 of the last 30 days', passed: true, summary: '28 of 30 days covered (UTC).' },
      { number: 3, title: 'Every sender seen in the last 30 days is marked', passed: true, summary: 'All active sending sources are marked.' },
      { number: 4, title: 'Each genuine sender passed DMARC on at least 98.0%', passed: true, summary: 'Every active genuine sender meets the pass rate.' },
      { number: 5, title: 'SPF, DKIM and DMARC pass on a check made today, and reports are authorised', passed: true, summary: 'Live DNS passed today and report destinations are authorised.' },
    ],
    quietSenderNotes: ['ledgerly.example: Not seen since 12 Nov'],
  };

  const domainDetail = {
    id: 1,
    clientId: 2,
    clientName: xssClient,
    fqdn: xssDomain,
    displayName: xssDomain,
    targetPolicy: 'reject',
    isParked: false,
    m365Effective: true,
    m365Detected: true,
    currentStage: 'monitor',
    stageLabel: 'Monitor',
    stageSince: '2026-11-23',
    stageSinceSource: 'dns',
    regressionFlagged: false,
    overallStatus: 'pass_with_notes',
    spfStatus: 'ok',
    dkimStatus: 'ok',
    dmarcStatus: 'ok',
    dnsRoute: 'direct',
    cachedWarning: false,
    spfRecords: ['v=spf1 include:spf.protection.outlook.com -all'],
    spfLookupCount: 2,
    spfVoidCount: 0,
    spfTree: {
      domain: xssDomain,
      lookups: 2,
      children: [{ domain: 'spf.protection.outlook.com', lookups: 2, children: [] }],
    },
    spfPolicyNote:
      'Microsoft recommends ending SPF with -all, while RFC 9989 section 7.1 notes that -all can cause mail servers to reject forwarded mail before DKIM and DMARC are checked; both ~all and -all are accepted here.',
    dkimDisclaimer: 'DNS shows DKIM is published, not that mail is being signed. Reports show that.',
    dkimSelectors: [
      {
        selector: 'selector1',
        source: 'default',
        found: true,
        validKey: true,
        keyBits: 2048,
        cnames: [`selector1-northgate-example._domainkey.northgate.onmicrosoft.com`],
        m365Match: true,
      },
      {
        selector: 'selector2',
        source: 'default',
        found: true,
        validKey: true,
        keyBits: 2048,
        cnames: [`selector2-northgate-example._domainkey.northgate.onmicrosoft.com`],
        m365Match: true,
      },
    ],
    dmarcRecords: [`v=DMARC1; p=none; sp=none; rua=mailto:quarantine@${xssDomain}`],
    gate,
    savedSuggestion: {
      host: `_dmarc.${xssDomain}`,
      value: `v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@${xssDomain}`,
      targetStage: 'quarantine',
      targetPolicy: 'quarantine',
      parts: [
        { tag: 'v', value: 'DMARC1', raw: 'v=DMARC1', changed: false },
        { tag: 'p', value: 'quarantine', raw: 'p=quarantine', changed: true },
        { tag: 'sp', value: 'quarantine', raw: 'sp=quarantine', changed: true },
        { tag: 'rua', value: `mailto:quarantine@${xssDomain}`, raw: `rua=mailto:quarantine@${xssDomain}`, changed: false },
      ],
    },
    canRollback: false,
    openReview: {
      id: 1,
      dueDate: '2026-12-23',
      cadenceMonths: 1,
      icsSequence: 0,
      statusLabel: 'Overdue by 1 day',
      reviewStatus: 'overdue',
      daysUntilDue: -1,
    },
    findings: [{ Level: 'warn', Message: xssText, ActionHint: 'Upload 30 days of reports before moving to quarantine.' }],
    history: [
      { id: 1, occurredAt: '23 Nov 2026', eventType: 'stage_confirmed', summary: 'p=none found live in DNS. Monitoring started.' },
      { id: 2, occurredAt: '20 Nov 2026', eventType: 'initial_stage', summary: 'First check: DMARC record missing.' },
    ],
  };

  const days = Array.from({ length: 30 }, (_, i) => ({
    date: `2026-12-${String((i % 28) + 1).padStart(2, '0')}`,
    label: `${i + 1}`,
    covered: i !== 18 && i !== 19,
  }));

  const reports = {
    domainId: 1,
    domainFqdn: xssDomain,
    currentStage: 'monitor',
    stageLabel: 'Monitor',
    reportCount: 39,
    windowDays: 30,
    coveredDaysCount: 28,
    missingSummary: '12 Dec and 13 Dec missing',
    windowStartLabel: '24 Nov',
    windowEndLabel: '23 Dec',
    days,
    gate,
    rdnsInProgress: false,
    pendingIps: [],
    senders: [
      {
        id: 1,
        displayName: 'Microsoft 365',
        detailText: '192.0.2.10 and 41 others',
        isCustomName: false,
        isMatching: true,
        isForwardedGroup: false,
        isMicrosoft365: true,
        classification: 'genuine',
        emailsTotal: 4812,
        emails30d: 4812,
        spfStatus: 'matches',
        dkimStatus: 'matches',
        dmarcPass: true,
        lastSeenDay: '2026-12-23',
      },
      {
        id: 2,
        displayName: 'Microsoft 365 (not matching)',
        detailText: '192.0.2.99',
        isCustomName: false,
        isMatching: false,
        isForwardedGroup: false,
        isMicrosoft365: true,
        classification: 'not_ours',
        emailsTotal: 19,
        emails30d: 19,
        spfStatus: 'mismatch',
        dkimStatus: 'mismatch',
        dmarcPass: false,
        lastSeenDay: '2026-12-22',
        nonMatchingHint: 'These may be from another Microsoft 365 customer.',
        siblingUnmatchedCount: 19,
        siblingUnmatchedNote: '19 email(s) from Microsoft 365 did not match. These may be from another Microsoft 365 customer.',
      },
      {
        id: 3,
        displayName: xssMode ? '<img src=x onerror="window.__xss=5">postwing.example' : 'postwing.example',
        detailText: '203.0.113.40, newsletters',
        isCustomName: false,
        isMatching: true,
        isForwardedGroup: false,
        isMicrosoft365: false,
        classification: 'genuine',
        emailsTotal: 1120,
        emails30d: 1120,
        spfStatus: 'mismatch',
        dkimStatus: 'matches',
        dmarcPass: true,
        lastSeenDay: '2026-12-23',
      },
      {
        id: 4,
        displayName: 'Forwarded copies',
        detailText: 'Forwarded copies (198.51.100.5)',
        isCustomName: false,
        isMatching: true,
        isForwardedGroup: true,
        isMicrosoft365: false,
        classification: '',
        emailsTotal: 63,
        emails30d: 63,
        spfStatus: 'fails',
        dkimStatus: 'matches',
        dmarcPass: true,
        exemptForwarded: true,
        lastSeenDay: '2026-12-21',
      },
    ],
  };

  const settings = {
    appearance: 'system',
    stageDays: 30,
    reportDaysNeeded: 25,
    reportWindowDays: 30,
    passRatePct: 98,
    lowVolumeMin: 100,
    reviewMonthsChange: 1,
    reviewMonthsTarget: 3,
    usualMailboxes: ['quarantine', 'dmarcreports'],
    dnsConcurrency: 20,
    activeDnsRoute: 'direct',
    confirmedDestinations: [
      {
        ID: 1,
        SourceOrgDomain: 'northgate-vans.example',
        ReceivingAddress: 'quarantine@northgate.example',
        ReceivingDomain: 'northgate.example',
        Kind: 'shared_client',
      },
    ],
    dbPath: 'C:\\Users\\demo\\AppData\\Local\\RecordReport\\recordreport.db',
    appName: 'RecordReport',
    appVersion: '0.2.0',
    publisher: 'Brackley Dev',
    appFooter: 'RecordReport 0.2.0, Brackley Dev',
  };

  return { dashboard, checkSummary, domainDetail, reports, settings };
}

async function setupPageWithMock(browser, { colorScheme, xssMode, viewport }) {
  const context = await browser.newContext({
    viewport,
    colorScheme,
  });
  const page = await context.newPage();

  const cspErrors = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      cspErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(String(err));
  });

  const payload = buildMockPayload(xssMode);
  await page.addInitScript((mockData) => {
    const eventHandlers = {};
    const emitMock = (name, data) => {
      for (const h of eventHandlers[name] || []) h(data);
    };
    window.__MOCK_EMIT__ = emitMock;

    let currentSettings = structuredClone(mockData.settings);
    try {
      const savedTheme = localStorage.getItem('recordreport.appearance');
      if (savedTheme === 'light' || savedTheme === 'dark' || savedTheme === 'system') {
        currentSettings.appearance = savedTheme;
      }
    } catch {}
    let confirmedDests = structuredClone(mockData.settings.confirmedDestinations);
    let currentDomain = structuredClone(mockData.domainDetail);
    let currentClients = structuredClone(mockData.dashboard.clients);
    let currentDomains = structuredClone(mockData.dashboard.domains);

    const buildEstate = () => {
      const byClient = new Map();
      const fixByClient = new Map();
      for (const d of currentDomains) {
        const arr = byClient.get(d.clientId) || [];
        arr.push({
          id: d.id,
          clientId: d.clientId,
          clientName: d.clientName,
          fqdn: d.fqdn,
          isParked: d.isParked,
          managedByParent: d.managedByParent,
          currentStage: d.currentStage,
          stageLabel: d.stageLabel,
          regressionFlagged: d.regressionFlagged,
          overallStatus: d.overallStatus,
          spfStatus: d.spfStatus,
          dkimStatus: d.dkimStatus,
          dmarcStatus: d.dmarcStatus,
          lastCheckedAt: d.lastCheckedAt,
          nextReviewDue: d.nextReviewDue,
          reviewStatus: d.reviewStatus,
          daysUntilDue: d.daysUntilDue,
        });
        byClient.set(d.clientId, arr);
        if (d.currentStage === 'fix_records') {
          fixByClient.set(d.clientId, (fixByClient.get(d.clientId) || 0) + 1);
        }
      }
      const un = [];
      const cust = [];
      for (const c of currentClients) {
        const doms = byClient.get(c.id) || [];
        const grp = {
          id: c.id,
          name: c.name,
          notes: c.notes,
          isSystem: c.isSystem,
          domainCount: doms.length,
          fixCount: fixByClient.get(c.id) || 0,
          domains: doms,
        };
        if (c.isSystem) {
          if (doms.length > 0) un.push(grp);
        } else {
          cust.push(grp);
        }
      }
      cust.sort((a, b) => a.name.localeCompare(b.name));
      return {
        clients: currentClients,
        groups: [...un, ...cust],
        stageCounts: mockData.dashboard.stageCounts,
        totalClients: cust.length,
        totalDomains: currentDomains.length,
        fixCount: mockData.dashboard.fixCount,
        overdueCount: mockData.dashboard.overdueCount,
        missingRuaCount: currentDomains.filter((d) => d.missingRua).length,
      };
    };

    const buildClient = (clientId) => {
      const c = currentClients.find((x) => x.id === clientId) || currentClients[1];
      const doms = currentDomains
        .filter((d) => d.clientId === c.id)
        .map((d) => ({
          domainId: d.id,
          fqdn: d.fqdn,
          isParked: d.isParked,
          managedByParent: d.managedByParent,
          currentStage: d.currentStage,
          stageLabel: d.stageLabel,
          overallStatus: d.overallStatus,
          spfStatus: d.spfStatus,
          dkimStatus: d.dkimStatus,
          dmarcStatus: d.dmarcStatus,
          checkedAt: '2026-12-24T16:12:00Z',
          findings:
            d.overallStatus === 'fail'
              ? [{ Level: 'fail', Protocol: 'spf', Code: 'multiple_spf', Message: 'Two SPF records found.', ActionHint: 'Merge both SPF records into a single TXT record.' }]
              : [],
        }));
      return {
        id: c.id,
        name: c.name,
        notes: c.notes,
        isSystem: c.isSystem,
        domainCount: doms.length,
        fixCount: doms.filter((x) => x.currentStage === 'fix_records').length,
        lastCheckedAt: '2026-12-24T16:12:00Z',
        domains: doms,
      };
    };

    window.__RECORDREPORT_MOCK_API__ = {
      getDashboard: async () => ({
        ...mockData.dashboard,
        clients: currentClients,
        domains: currentDomains,
      }),
      getEstate: async () => buildEstate(),
      getClient: async (clientId) => buildClient(clientId),
      createClient: async (name, notes) => {
        const next = { id: 100 + currentClients.length, name, notes, isSystem: false, domainCount: 0 };
        currentClients.push(next);
        return next;
      },
      updateClient: async (id, name, notes) => {
        currentClients = currentClients.map((c) => (c.id === id ? { ...c, name, notes } : c));
        return currentClients.find((c) => c.id === id);
      },
      deleteClient: async () => {},
      deleteClientKeepDomains: async () => {},
      exportEstateCSV: async () => 'C:\\Users\\demo\\Documents\\recordreport-estate.csv',
      exportEstatePDF: async () => 'C:\\Users\\demo\\Documents\\recordreport-estate.pdf',
      getClientSummaryText: async () => 'Client: Northgate Motors',
      exportClientSummaryCSV: async () => 'C:\\Users\\demo\\Documents\\recordreport-client.csv',
      formatDNSRequest: async (_id, rt, host, val) => `Record Type: ${rt}\nHost: ${host}\nPoints to address: ${val}`,
      getDomainReportsWindow: async (domId, winDays) => {
        const matched = currentDomains.find((d) => d.id === domId);
        const base = matched ? { ...mockData.reports, domainId: matched.id, domainFqdn: matched.fqdn } : mockData.reports;
        return { ...base, windowDays: winDays, viewWindowDays: winDays };
      },
      exportDomainReportCSVWindow: async (_id, detailed) =>
        detailed ? '/tmp/dmarc-report-northgate-example-detailed.csv' : '/tmp/dmarc-report-northgate-example-standard.csv',
      getDomainReportTextSummaryWindow: async (_id, detailed) =>
        detailed
          ? 'DMARC Report Summary - northgate.example (detailed)'
          : 'DMARC Report Summary - northgate.example (standard)',
      previewPruneOldReports: async (keepDays) => ({
        keepDays,
        cutoffDate: '25 Sep 2026',
        reportsToDelete: 0,
        rowsToDelete: 0,
        remainingReports: 39,
      }),
      pruneOldReports: async (keepDays) => ({
        keepDays,
        cutoffDate: '25 Sep 2026',
        deletedReports: 0,
        deletedRows: 0,
        remainingReports: 39,
        backupPath: '',
      }),
      parseDomainInput: async () => ({ accepted: ['northgate.example'], rejected: [] }),
      openDomainListFile: async () => ({ accepted: [], rejected: [] }),
      startBulkCheck: async () => mockData.checkSummary,
      recheckFailed: async () => mockData.checkSummary,
      checkClientDomains: async () => mockData.checkSummary,
      moveDomainsToClient: async (clientId, domainIds) => {
        const target = currentClients.find((c) => c.id === clientId);
        currentDomains = currentDomains.map((d) =>
          domainIds.includes(d.id) ? { ...d, clientId, clientName: target ? target.name : d.clientName } : d,
        );
      },
      cancelCheck: async () => true,
      getLatestCheckSummary: async () => mockData.checkSummary,
      listDomains: async () => currentDomains,
      getDomain: async (domId) => {
        const matched = currentDomains.find((d) => d.id === domId);
        if (!matched || matched.id === currentDomain.id) return currentDomain;
        return {
          ...currentDomain,
          id: matched.id,
          fqdn: matched.fqdn,
          displayName: matched.displayName || matched.fqdn,
          clientId: matched.clientId,
          clientName: matched.clientName,
        };
      },
      addParentDomain: async () => currentDomain,
      checkDomainNow: async () => currentDomain,
      suggestNextStage: async () => ({ suggestion: currentDomain.savedSuggestion, gate: currentDomain.gate }),
      confirmPublishedRecord: async () => ({ confirmed: true, status: 'confirmed', domain: currentDomain }),
      prepareRollbackRecord: async () => currentDomain.savedSuggestion,
      confirmRollbackRecord: async () => ({ confirmed: true, status: 'confirmed', domain: currentDomain }),
      stayAtStageOneMonth: async () => currentDomain,
      confirmReportDestination: async () => currentDomain,
      updateDomainSettings: async (req) => {
        if (req.syncCustomSelectors) {
          currentDomain = {
            ...currentDomain,
            customSelectors: (req.customSelectors || []).map((s, idx) => ({ ID: idx + 1, Selector: s, Source: 'manual' })),
          };
        }
        return currentDomain;
      },
      addCustomSelector: async () => currentDomain,
      removeCustomSelector: async () => currentDomain,
      deleteDomain: async () => {},
      exportReviewICS: async () => '',
      getDomainReports: async (domId) => {
        const matched = currentDomains.find((d) => d.id === domId);
        if (!matched) return mockData.reports;
        return { ...mockData.reports, domainId: matched.id, domainFqdn: matched.fqdn };
      },
      pickAndImportReports: async () => ({ filesRead: 0, newReports: 0, duplicates: 0, failedCount: 0, cancelled: false, rdnsInProgress: false, pendingRdnsCount: 0 }),
      cancelImport: async () => true,
      getUploadState: async () => ({ inProgress: false, summaries: [] }),
      dismissUploadSummary: async () => {},
      getPendingUnknownDomains: async () => [],
      retryReverseDNS: async () => ({}),
      resolveUnknownReportDomain: async () => 1,
      classifySender: async () => mockData.reports,
      renameSender: async () => mockData.reports,
      mergeSenders: async () => mockData.reports,
      splitSender: async () => mockData.reports,
      exportDomainReportCSV: async (_id, detailed) =>
        detailed ? '/tmp/dmarc-report-northgate-example-detailed.csv' : '/tmp/dmarc-report-northgate-example-standard.csv',
      getDomainReportTextSummary: async (_id, detailed) =>
        detailed
          ? 'DMARC Report Summary - northgate.example (detailed)'
          : 'DMARC Report Summary - northgate.example (standard)',
      getSettings: async () => ({ ...currentSettings, confirmedDestinations: [...confirmedDests] }),
      setAppearance: async (mode) => {
        currentSettings = { ...currentSettings, appearance: mode };
        return { ...currentSettings, confirmedDestinations: [...confirmedDests] };
      },
      saveSettings: async (req) => {
        currentSettings = { ...currentSettings, ...req };
        return { ...currentSettings, confirmedDestinations: [...confirmedDests] };
      },
      restoreDefaultSettings: async () => ({ ...mockData.settings }),
      testDNSRoute: async () => ({ ok: true, route: 'direct', routeLabel: 'Direct authoritative DNS (port 53)', cachedWarning: false, detail: 'Direct port-53 queries to authoritative nameservers are working.' }),
      removeConfirmedDestination: async (id) => {
        confirmedDests = confirmedDests.filter((d) => d.ID !== id);
        return { ...currentSettings, confirmedDestinations: [...confirmedDests] };
      },
      restoreConfirmedDestination: async (dest) => {
        if (!confirmedDests.some((d) => d.SourceOrgDomain === dest.SourceOrgDomain && d.ReceivingAddress === dest.ReceivingAddress)) {
          confirmedDests.push({ ...dest });
        }
        return { ...currentSettings, confirmedDestinations: [...confirmedDests] };
      },
      backupDatabase: async () => '',
      restoreDatabase: async () => true,
      exportCSV: async () => '',
      getThirdPartyNotices: async () => 'MIT License\nApache License',
      setHasUnsavedChanges: async (dirty) => {
        window.__MOCK_DIRTY__ = dirty;
      },
      confirmCloseApp: async () => {
        window.__MOCK_CONFIRMED_CLOSE__ = true;
      },
      onEvent: (name, handler) => {
        eventHandlers[name] = eventHandlers[name] || [];
        eventHandlers[name].push(handler);
        return () => {
          eventHandlers[name] = (eventHandlers[name] || []).filter((h) => h !== handler);
        };
      },
    };
  }, payload);

  return { context, page, cspErrors, pageErrors };
}

async function main() {
  const { server, url } = await startStaticServer();
  const browser = await chromium.launch({ headless: true });
  try {
    // 1. XSS + Strict CSP + 720px responsiveness check across all 5 screens.
    const xssRun = await setupPageWithMock(browser, {
      colorScheme: 'light',
      xssMode: true,
      viewport: { width: 720, height: 800 },
    });
    const screens = [
      { hash: 'dashboard', expectText: '<img src=x onerror="window.__xss=1">xss.example' },
      { hash: 'estate', expectText: '<img src=x onerror="window.__xss=9">Line 1' },
      { hash: 'domain', expectText: '<img src=x onerror="window.__xss=3">hostile note' },
      { hash: 'reports', expectText: '<img src=x onerror="window.__xss=5">postwing.example' },
      { hash: 'settings', expectText: 'RecordReport 0.2.0, Brackley Dev' },
      { hash: 'guide', expectText: 'Saving many emails at once.' },
    ];
    for (const sc of screens) {
      await xssRun.page.goto(`${url}/#${sc.hash}`, { waitUntil: 'networkidle' });
      await xssRun.page.waitForTimeout(150);
      const bodyText = await xssRun.page.locator('body').innerText();
      if (!bodyText.includes(sc.expectText)) {
        throw new Error(`Screen #${sc.hash} missing expected plain-text payload ${sc.expectText}`);
      }
      const xssFlag = await xssRun.page.evaluate(() => (window).__xss);
      if (xssFlag !== undefined) {
        throw new Error(`XSS executed on #${sc.hash}: window.__xss = ${xssFlag}`);
      }
      const domAudit = await xssRun.page.evaluate((hash) => {
        const badOther = document.querySelectorAll('iframe, [style]').length;
        const imgs = Array.from(document.querySelectorAll('img'));
        if (hash !== 'guide') {
          return { badCount: badOther + imgs.length, reason: 'unexpected img/iframe/[style]' };
        }
        const guideImgs = Array.from(document.querySelectorAll('.g article img'));
        const badImgs = imgs.filter(
          (i) =>
            !guideImgs.includes(i) ||
            !i.src.startsWith(`${window.location.origin}/assets/`) ||
            !i.complete ||
            i.naturalWidth <= 0,
        );
        return {
          badCount: badOther + badImgs.length + (guideImgs.length !== 8 ? 1 : 0),
          reason: `guideImgs=${guideImgs.length} badImgs=${badImgs.length} badOther=${badOther}`,
        };
      }, sc.hash);
      if (domAudit.badCount > 0) {
        throw new Error(`Found disallowed img/iframe/[style] elements (${domAudit.reason}) on #${sc.hash}`);
      }
      if (sc.hash === 'dashboard') {
        // Verify .due and .tri remain visible at 720px!
        const dueVisible = await xssRun.page.locator('.due').first().isVisible();
        const triVisible = await xssRun.page.locator('.tri').first().isVisible();
        if (!dueVisible || !triVisible) {
          throw new Error(`720px layout check failed: due=${dueVisible}, tri=${triVisible}`);
        }
        const overflow = await xssRun.page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
        if (overflow) {
          throw new Error('720px layout check failed: horizontal overflow detected');
        }
      }
    }
    if (xssRun.cspErrors.length > 0 || xssRun.pageErrors.length > 0) {
      throw new Error(`CSP/Page errors during XSS check: ${JSON.stringify([...xssRun.cspErrors, ...xssRun.pageErrors])}`);
    }
    await xssRun.context.close();

    // 2. Capture clean sample-data screenshots of all 7 screens in light AND dark mode.
    if (process.env.SKIP_SCREENSHOTS !== '1') {
      const views = [
        { hash: 'dashboard', file: '01-dashboard' },
        { hash: 'estate', file: '03-estate' },
        { hash: 'client', file: '04-client' },
        { hash: 'domain', file: '05-domain' },
        { hash: 'reports', file: '06-reports' },
        { hash: 'settings', file: '07-settings' },
        { hash: 'guide', file: '08-guide' },
      ];
      for (const theme of ['light', 'dark']) {
        const run = await setupPageWithMock(browser, {
          colorScheme: theme,
          xssMode: false,
          viewport: { width: 1180, height: 760 },
        });
        for (const v of views) {
          if (v.hash === 'client') {
            await run.page.goto(`${url}/#estate`, { waitUntil: 'networkidle' });
            await run.page.getByRole('link', { name: /Northgate Motors/ }).click();
            await run.page.getByRole('heading', { name: 'Northgate Motors' }).waitFor();
          } else {
            await run.page.goto(`${url}/#${v.hash}`, { waitUntil: 'networkidle' });
          }
          await run.page.evaluate((t) => document.documentElement.setAttribute('data-theme', t), theme);
          await run.page.waitForTimeout(150);
          await run.page.screenshot({
            path: join(SCREENSHOTS_DIR, `${v.file}-${theme}.png`),
            fullPage: false,
          });
        }
        if (run.cspErrors.length > 0 || run.pageErrors.length > 0) {
          throw new Error(`CSP/Page errors in ${theme} mode: ${JSON.stringify([...run.cspErrors, ...run.pageErrors])}`);
        }
        await run.context.close();
      }
    }

    // 3. J2 screen test: low-volume domain override requires ticking the low-volume box inside the modal.
    {
      const j2Context = await browser.newContext({ viewport: { width: 1180, height: 760 } });
      const j2Page = await j2Context.newPage();
      await j2Page.addInitScript(() => {
        window.__J2_CALLS__ = [];
        let prepared = false;
        const baseDomain = {
          id: 55,
          clientId: 1,
          clientName: 'Northgate',
          fqdn: 'zero-reports.example',
          displayName: 'zero-reports.example',
          targetPolicy: 'reject',
          isParked: false,
          currentStage: 'monitor',
          stageLabel: 'Monitor',
          overallStatus: 'pass',
          spfStatus: 'ok',
          dkimStatus: 'ok',
          dmarcStatus: 'ok',
          findings: [],
          dmarcRecords: ['v=DMARC1; p=none; rua=mailto:quarantine@zero-reports.example'],
          gate: {
            applicable: true,
            currentStage: 'monitor',
            nextStage: 'quarantine',
            allPassed: false,
            canMoveForward: false,
            lowVolumeWarning: true,
            genuineMessages30d: 0,
            lowVolumeMessage: 'Only 0 genuine emails were seen in the last 30 days (fewer than 100). Confirm you want to move on with limited data.',
            rules: [],
          },
          history: [],
        };
        window.__RECORDREPORT_MOCK_API__ = {
          getDashboard: async () => ({
            clients: [{ id: 1, name: 'Northgate', notes: '', isSystem: false, domainCount: 1 }],
            domains: [{ id: 55, clientId: 1, clientName: 'Northgate', fqdn: 'zero-reports.example', displayName: 'zero-reports.example', targetPolicy: 'reject', currentStage: 'monitor', stageLabel: 'Monitor', overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', daysUntilDue: 0, nextAction: 'Monitor', nextRoute: 'domain' }],
            stageCounts: { fixRecords: 0, monitor: 1, quarantine: 0, reject: 0, total: 1 },
            overdueCount: 0, dueSoonCount: 0, fixCount: 0, emptyFirstRun: false,
          }),
          listDomains: async () => [{ id: 55, fqdn: 'zero-reports.example' }],
          getDomain: async () => ({
            ...baseDomain,
            savedSuggestion: prepared
              ? { host: '_dmarc.zero-reports.example', value: 'v=DMARC1; p=quarantine; rua=mailto:quarantine@zero-reports.example', targetStage: 'quarantine', targetPolicy: 'quarantine', parts: [] }
              : undefined,
          }),
          suggestNextStage: async (req) => {
            window.__J2_CALLS__.push(req);
            if (!req.lowVolumeAck) throw new Error('low-volume confirmation checkbox must be ticked before moving forward');
            prepared = true;
            return { suggestion: { host: '_dmarc.zero-reports.example', value: 'v=DMARC1; p=quarantine', targetStage: 'quarantine', targetPolicy: 'quarantine' }, gate: baseDomain.gate };
          },
          getSettings: async () => ({ stageDays: 30, reportDaysNeeded: 25, passRatePct: 98, lowVolumeMin: 100, reviewMonthsChange: 1, reviewMonthsTarget: 3, usualMailboxes: ['quarantine'], dnsConcurrency: 20, activeDnsRoute: 'direct', confirmedDestinations: [], dbPath: '/tmp/test.db', appName: 'RecordReport', appVersion: '0.2.0', publisher: 'Brackley Dev', appFooter: 'RecordReport 0.2.0, Brackley Dev' }),
          onEvent: () => () => {},
        };
      });
      await j2Page.goto(`${url}/#domain`, { waitUntil: 'networkidle' });
      await j2Page.getByRole('button', { name: 'Override with a reason' }).click();
      const prepBtn = j2Page.getByRole('button', { name: 'Prepare override record' });
      if (!(await prepBtn.isDisabled())) throw new Error('J2: Prepare override record must start disabled');
      await j2Page.getByRole('textbox', { name: 'Reason (saved in history)' }).fill('Emergency cutover');
      if (!(await prepBtn.isDisabled())) throw new Error('J2: Prepare override record must stay disabled before low-volume checkbox is ticked');
      await j2Page.getByText('I confirm there is enough data to move forward with limited email volume.').click();
      if (await prepBtn.isDisabled()) throw new Error('J2: Prepare override record should enable once reason and low-volume box are ticked');
      await prepBtn.click();
      await j2Page.getByText('Publish this record next (quarantine)').waitFor();
      const calls = await j2Page.evaluate(() => window.__J2_CALLS__);
      if (!calls || calls.length !== 1 || !calls[0].override || !calls[0].lowVolumeAck) {
        throw new Error(`J2: unexpected suggestNextStage calls: ${JSON.stringify(calls)}`);
      }
      await j2Context.close();
    }

    // 4. J9 screen test: delayed reports:progress event for a finished upload ID is ignored.
    {
      const j9Context = await browser.newContext({ viewport: { width: 1180, height: 760 } });
      const j9Page = await j9Context.newPage();
      await j9Page.addInitScript(() => {
        const listeners = {};
        window.__emitEvent = (name, payload) => {
          for (const cb of listeners[name] || []) cb(payload);
        };
        window.__RECORDREPORT_MOCK_API__ = {
          getDashboard: async () => ({
            clients: [{ id: 1, name: 'Northgate', notes: '', isSystem: false, domainCount: 1 }],
            domains: [{ id: 1, clientId: 1, clientName: 'Northgate', fqdn: 'northgate.example', displayName: 'northgate.example', targetPolicy: 'reject', currentStage: 'monitor', stageLabel: 'Monitor', overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', daysUntilDue: 0, nextAction: 'Monitor', nextRoute: 'domain' }],
            stageCounts: { fixRecords: 0, monitor: 1, quarantine: 0, reject: 0, total: 1 },
            overdueCount: 0, dueSoonCount: 0, fixCount: 0, emptyFirstRun: false,
          }),
          listDomains: async () => [{ id: 1, fqdn: 'northgate.example' }],
          getDomainReports: async () => ({
            domainId: 1, domainFqdn: 'northgate.example', currentStage: 'monitor', stageLabel: 'Monitor',
            reportCount: 1, windowDays: 30, coveredDaysCount: 1, missingSummary: '29 missing',
            windowStartLabel: '1 Jun', windowEndLabel: '30 Jun', days: [], senders: [],
            gate: { applicable: true, currentStage: 'monitor', nextStage: 'quarantine', canMoveForward: false, rules: [] },
            rdnsInProgress: false,
          }),
          pickAndImportReports: async () => {
            window.__emitEvent('reports:progress', { uploadId: 77, processedFiles: 1, totalFiles: 2, currentFile: 'rep-1.xml' });
            return { uploadId: 77, filesRead: 2, unreadFiles: 0, newReports: 2, duplicates: 0, failedCount: 0, cancelled: false, rdnsInProgress: false };
          },
          getSettings: async () => ({ stageDays: 30, reportDaysNeeded: 25, passRatePct: 98, lowVolumeMin: 100, reviewMonthsChange: 1, reviewMonthsTarget: 3, usualMailboxes: ['quarantine'], dnsConcurrency: 20, activeDnsRoute: 'direct', confirmedDestinations: [], dbPath: '/tmp/test.db', appName: 'RecordReport', appVersion: '0.2.0', publisher: 'Brackley Dev', appFooter: 'RecordReport 0.2.0, Brackley Dev' }),
          onEvent: (name, cb) => {
            (listeners[name] ||= []).push(cb);
            return () => {};
          },
        };
      });
      await j9Page.goto(`${url}/#reports`, { waitUntil: 'networkidle' });
      await j9Page.getByRole('button', { name: 'Add report files' }).click();
      await j9Page.getByText('2 file(s) read:').waitFor();
      // Inject delayed progress event 160ms AFTER upload 77 finished.
      await j9Page.waitForTimeout(160);
      await j9Page.evaluate(() => {
        window.__emitEvent('reports:progress', { uploadId: 77, processedFiles: 1, totalFiles: 2, currentFile: 'late.xml' });
      });
      await j9Page.waitForTimeout(40);
      const addBtn = j9Page.getByRole('button', { name: 'Add report files' });
      if (!(await addBtn.isVisible()) || (await addBtn.isDisabled())) {
        throw new Error('J9: Add report files button got stuck on Importing after late progress message');
      }
      await j9Context.close();
    }

    // 5. J10 screen test: unknown policy domains survive navigating to another screen & a second upload.
    {
      const j10Context = await browser.newContext({ viewport: { width: 1180, height: 760 } });
      const j10Page = await j10Context.newPage();
      await j10Page.addInitScript(() => {
        let uploadSeq = 0;
        let pending = [];
        window.__RECORDREPORT_MOCK_API__ = {
          getDashboard: async () => ({
            clients: [{ id: 1, name: 'Unassigned', notes: '', isSystem: true, domainCount: 1 }],
            domains: [{ id: 1, clientId: 1, clientName: 'Unassigned', fqdn: 'northgate.example', displayName: 'northgate.example', targetPolicy: 'reject', currentStage: 'monitor', stageLabel: 'Monitor', overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', daysUntilDue: 0, nextAction: 'Monitor', nextRoute: 'domain' }],
            stageCounts: { fixRecords: 0, monitor: 1, quarantine: 0, reject: 0, total: 1 },
            overdueCount: 0, dueSoonCount: 0, fixCount: 0, emptyFirstRun: false,
          }),
          listDomains: async () => [{ id: 1, fqdn: 'northgate.example' }],
          getDomainReports: async () => ({
            domainId: 1, domainFqdn: 'northgate.example', currentStage: 'monitor', stageLabel: 'Monitor',
            reportCount: 1, windowDays: 30, coveredDaysCount: 1, missingSummary: '29 missing',
            windowStartLabel: '1 Jun', windowEndLabel: '30 Jun', days: [], senders: [],
            gate: { applicable: true, currentStage: 'monitor', nextStage: 'quarantine', canMoveForward: false, rules: [] },
            rdnsInProgress: false,
            pendingUnknownDomains: [...pending],
          }),
          getPendingUnknownDomains: async () => [...pending],
          pickAndImportReports: async () => {
            uploadSeq += 1;
            const pd = uploadSeq === 1 ? 'stray-one.example' : 'stray-two.example';
            pending.push({ policyDomain: pd, reportCount: 1 });
            return { uploadId: uploadSeq, filesRead: 1, unreadFiles: 0, newReports: 0, duplicates: 0, failedCount: 0, cancelled: false, unknownDomains: [{ policyDomain: pd, reportCount: 1 }], rdnsInProgress: false };
          },
          resolveUnknownReportDomain: async (pd) => {
            pending = pending.filter((x) => x.policyDomain !== pd);
            return 0;
          },
          getSettings: async () => ({ stageDays: 30, reportDaysNeeded: 25, passRatePct: 98, lowVolumeMin: 100, reviewMonthsChange: 1, reviewMonthsTarget: 3, usualMailboxes: ['quarantine'], dnsConcurrency: 20, activeDnsRoute: 'direct', confirmedDestinations: [], dbPath: '/tmp/test.db', appName: 'RecordReport', appVersion: '0.2.0', publisher: 'Brackley Dev', appFooter: 'RecordReport 0.2.0, Brackley Dev' }),
          onEvent: () => () => {},
        };
      });
      await j10Page.goto(`${url}/#reports`, { waitUntil: 'networkidle' });
      await j10Page.getByRole('button', { name: 'Add report files' }).click();
      await j10Page.getByText('stray-one.example').first().waitFor();
      await j10Page.getByText('Closing the app drops unsaved reports for unknown domains.').waitFor();
      await j10Page.getByRole('link', { name: 'Settings' }).click();
      await j10Page.getByText('RecordReport 0.2.0, Brackley Dev').waitFor();
      await j10Page.getByRole('link', { name: 'Reports' }).click();
      await j10Page.getByText('stray-one.example').first().waitFor();
      await j10Page.getByRole('button', { name: 'Add report files' }).click();
      await j10Page.getByText('stray-two.example').first().waitFor();
      await j10Page.getByText('stray-one.example').first().waitFor();
      await j10Context.close();
    }

    // 5b. K4 screen test: running upload & finished upload summaries (with failures) survive switching to Dashboard and back until dismissed.
    {
      const k4Context = await browser.newContext({ viewport: { width: 1180, height: 760 } });
      const k4Page = await k4Context.newPage();
      await k4Page.addInitScript(() => {
        let inProgress = true;
        let summaries = [];
        window.__k4CompleteUpload = () => {
          inProgress = false;
          summaries = [{
            uploadId: 42,
            filesRead: 2,
            unreadFiles: 0,
            newReports: 1,
            duplicates: 0,
            failedCount: 1,
            cancelled: false,
            failures: [{ fileName: 'corrupt.xml', reason: 'malformed XML' }],
            rdnsInProgress: false,
            pendingRdnsCount: 0,
          }];
        };
        window.__RECORDREPORT_MOCK_API__ = {
          getDashboard: async () => ({
            clients: [{ id: 1, name: 'Unassigned', notes: '', isSystem: true, domainCount: 1 }],
            domains: [{ id: 1, clientId: 1, clientName: 'Unassigned', fqdn: 'northgate.example', displayName: 'northgate.example', targetPolicy: 'reject', currentStage: 'monitor', stageLabel: 'Monitor', overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', daysUntilDue: 0, nextAction: 'Open domain', nextRoute: 'domain' }],
            stageCounts: { fixRecords: 0, monitor: 1, quarantine: 0, reject: 0, total: 1 },
            overdueCount: 0, dueSoonCount: 0, fixCount: 0, emptyFirstRun: false,
          }),
          listDomains: async () => [{ id: 1, fqdn: 'northgate.example' }],
          getDomainReports: async () => ({
            domainId: 1, domainFqdn: 'northgate.example', currentStage: 'monitor', stageLabel: 'Monitor',
            reportCount: 1, windowDays: 30, coveredDaysCount: 1, missingSummary: '29 missing',
            windowStartLabel: '1 Jun', windowEndLabel: '30 Jun', days: [], senders: [],
            gate: { applicable: true, currentStage: 'monitor', nextStage: 'quarantine', canMoveForward: false, rules: [] },
            rdnsInProgress: false,
            pendingUnknownDomains: [],
          }),
          getPendingUnknownDomains: async () => [],
          getUploadState: async () => ({
            inProgress,
            progress: inProgress ? { uploadId: 42, processedFiles: 1, totalFiles: 2, currentFile: 'second.xml' } : null,
            summaries: [...summaries],
          }),
          dismissUploadSummary: async (id) => {
            summaries = summaries.filter((s) => s.uploadId !== id);
          },
          onEvent: () => () => {},
        };
      });
      await k4Page.goto(`${url}/#reports`, { waitUntil: 'networkidle' });
      await k4Page.getByText('1 of 2: second.xml').waitFor();
      await k4Page.getByRole('link', { name: 'Dashboard' }).click();
      await k4Page.getByRole('heading', { name: 'What needs doing' }).waitFor();
      await k4Page.evaluate(() => window.__k4CompleteUpload());
      await k4Page.getByRole('link', { name: 'Reports' }).click();
      await k4Page.getByText('Failed files (1)').waitFor();
      await k4Page.getByRole('button', { name: 'Dismiss' }).click();
      await k4Page.waitForTimeout(50);
      await k4Page.getByRole('link', { name: 'Dashboard' }).click();
      await k4Page.getByRole('link', { name: 'Reports' }).click();
      const stillVisible = await k4Page.getByText('Failed files (1)').count();
      if (stillVisible !== 0) {
        throw new Error(`K4 dismissed summary reappeared after navigation: count=${stillVisible}`);
      }
      await k4Context.close();
    }

    // 5c. D1 screen test: Settings cogwheel button in .foot (44x44, 22px icon, after menu in keyboard order, top-right at <=960px).
    {
      const d1Run = await setupPageWithMock(browser, {
        colorScheme: 'dark',
        xssMode: false,
        viewport: { width: 1180, height: 760 },
      });
      await d1Run.page.goto(`${url}/#dashboard`, { waitUntil: 'networkidle' });
      const navLinks = await d1Run.page.locator('nav a').allInnerTexts();
      if (navLinks.length !== 3 || navLinks.some((t) => t.includes('Settings') || t.trim() === 'Check')) {
        throw new Error(`D1 expected 3 nav items (Dashboard, Estate, Reports), got: ${JSON.stringify(navLinks)}`);
      }
      const settingsBtn = d1Run.page.locator('.foot .foot-settings');
      await settingsBtn.waitFor();
      const metrics = await d1Run.page.evaluate(() => {
        const btn = document.querySelector('.foot .foot-settings');
        const svg = btn?.querySelector('svg');
        const br = btn?.getBoundingClientRect();
        const sr = svg?.getBoundingClientRect();
        return {
          bw: br?.width ?? 0,
          bh: br?.height ?? 0,
          sw: sr?.width ?? 0,
          sh: sr?.height ?? 0,
          label: btn?.getAttribute('aria-label'),
          title: btn?.getAttribute('title'),
          text: btn?.textContent?.trim() ?? '',
        };
      });
      if (metrics.bw !== 44 || metrics.bh !== 44 || metrics.sw !== 22 || metrics.sh !== 22 || metrics.label !== 'Settings' || metrics.title !== 'Settings' || metrics.text !== '') {
        throw new Error(`D1 cogwheel metrics mismatch: ${JSON.stringify(metrics)}`);
      }
      await d1Run.page.locator('nav a').last().focus();
      await d1Run.page.keyboard.press('Tab');
      const isFocused = await d1Run.page.evaluate(() => document.activeElement?.classList.contains('foot-settings'));
      if (!isFocused) {
        throw new Error('D1: Settings button is not immediately after the menu in keyboard order');
      }
      await settingsBtn.click();
      await d1Run.page.getByRole('heading', { name: 'Settings' }).waitFor();
      const ariaCur = await settingsBtn.getAttribute('aria-current');
      if (ariaCur !== 'page') {
        throw new Error(`D1: expected aria-current="page" on active Settings button, got ${ariaCur}`);
      }
      await d1Run.page.setViewportSize({ width: 900, height: 760 });
      const topBarPos = await d1Run.page.evaluate(() => {
        const logo = document.querySelector('.logo')?.getBoundingClientRect();
        const btn = document.querySelector('.foot .foot-settings')?.getBoundingClientRect();
        return { logo, btn };
      });
      if (!topBarPos.logo || !topBarPos.btn || topBarPos.btn.left <= topBarPos.logo.right || Math.abs(topBarPos.btn.top - topBarPos.logo.top) > 20) {
        throw new Error(`D1: at <=960px Settings cog should be at right-hand end of top bar inline with logo: ${JSON.stringify(topBarPos)}`);
      }
      await d1Run.context.close();
    }

    // 5d. M5 screen test: open a domain, remove it, check again, then choose Domain/Reports -> no "record not found".
    {
      const m5Context = await browser.newContext({ viewport: { width: 1180, height: 760 } });
      const m5Page = await m5Context.newPage();
      await m5Page.addInitScript(() => {
        let nextId = 2;
        let doms = [{ id: 1, fqdn: 'northgate.example', clientId: 1 }];
        const detailFor = (d) => ({
          id: d.id, clientId: d.clientId, clientName: 'Unassigned', fqdn: d.fqdn, displayName: d.fqdn,
          targetPolicy: 'reject', isParked: false, m365Effective: false, m365Detected: false,
          currentStage: 'monitor', stageLabel: 'Monitor', overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok',
          gate: { applicable: true, currentStage: 'monitor', nextStage: 'quarantine', canMoveForward: false, rules: [] },
        });
        window.__RECORDREPORT_MOCK_API__ = {
          getDashboard: async () => ({
            clients: [{ id: 1, name: 'Unassigned', notes: '', isSystem: true, domainCount: doms.length }],
            domains: doms.map((d) => ({ id: d.id, clientId: 1, clientName: 'Unassigned', fqdn: d.fqdn, displayName: d.fqdn, targetPolicy: 'reject', currentStage: 'monitor', stageLabel: 'Monitor', overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', daysUntilDue: 0, nextAction: 'Open domain', nextRoute: 'domain' })),
            stageCounts: { fixRecords: 0, monitor: doms.length, quarantine: 0, reject: 0, total: doms.length },
            overdueCount: 0, dueSoonCount: 0, fixCount: 0, emptyFirstRun: doms.length === 0,
          }),
          listDomains: async () => doms.map((d) => ({ id: d.id, fqdn: d.fqdn })),
          getDomain: async (id) => {
            const d = doms.find((x) => x.id === id);
            if (!d) throw new Error('record not found');
            return detailFor(d);
          },
          getDomainReports: async (id) => {
            const d = doms.find((x) => x.id === id);
            if (!d) throw new Error('record not found');
            return {
              domainId: d.id, domainFqdn: d.fqdn, currentStage: 'monitor', stageLabel: 'Monitor',
              reportCount: 0, windowDays: 30, coveredDaysCount: 0, missingSummary: '30 missing',
              windowStartLabel: '1 Jun', windowEndLabel: '30 Jun', days: [], senders: [],
              gate: { applicable: true, currentStage: 'monitor', nextStage: 'quarantine', canMoveForward: false, rules: [] },
              rdnsInProgress: false, pendingUnknownDomains: [],
            };
          },
          getUploadState: async () => ({ inProgress: false, summaries: [] }),
          getPendingUnknownDomains: async () => [],
          deleteDomain: async (id) => {
            doms = doms.filter((x) => x.id !== id);
          },
          startBulkCheck: async () => {
            const added = { id: nextId++, fqdn: 'northgate.example', clientId: 1 };
            doms.push(added);
            return { total: 1, passCount: 1, notesCount: 0, failCount: 0, errorCount: 0, updatingCount: 0, dnsRoute: 'direct', cachedWarning: false, cancelled: false, results: [{ domainId: added.id, fqdn: added.fqdn, overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', findings: [] }] };
          },
          onEvent: () => () => {},
        };
      });
      await m5Page.goto(`${url}/#estate`, { waitUntil: 'networkidle' });
      await m5Page.getByRole('link', { name: /northgate\.example/ }).click();
      await m5Page.getByRole('heading', { name: 'northgate.example' }).waitFor();
      await m5Page.getByRole('button', { name: 'Manage' }).click();
      await m5Page.getByRole('button', { name: 'Remove northgate.example' }).click();
      await m5Page.getByRole('button', { name: 'Confirm remove' }).click();
      await m5Page.getByRole('heading', { name: 'Estate', exact: true }).waitFor();
      await m5Page.getByText('Removed northgate.example').waitFor();
      await m5Page.getByRole('button', { name: 'Add domains' }).click();
      await m5Page.locator('#add-domains-form textarea').fill('northgate.example');
      await m5Page.getByRole('button', { name: 'Add and check' }).click();
      await m5Page.getByRole('link', { name: /northgate\.example/ }).click();
      await m5Page.getByRole('heading', { name: 'northgate.example' }).waitFor();
      await m5Page.getByRole('link', { name: 'Reports' }).click();
      await m5Page.getByRole('heading', { name: 'Reports for northgate.example' }).waitFor();
      // Delete again via deleteDomain while still selected on Domain/Reports -> redirects to Estate with message.
      await m5Page.getByRole('link', { name: 'Estate' }).click();
      await m5Page.getByRole('link', { name: /northgate\.example/ }).click();
      await m5Page.getByRole('heading', { name: 'northgate.example' }).waitFor();
      await m5Page.evaluate(() => window.__RECORDREPORT_MOCK_API__.deleteDomain(2));
      await m5Page.getByRole('link', { name: 'Reports' }).click();
      await m5Page.getByRole('heading', { name: 'Estate', exact: true }).waitFor();
      await m5Page.getByText('That domain has been removed.').waitFor();
      const bodyText = await m5Page.locator('body').innerText();
      if (bodyText.toLowerCase().includes('record not found')) {
        throw new Error(`M5: raw "record not found" appeared on screen: ${bodyText}`);
      }
      await m5Context.close();
    }

    // 5e. M6 screen test: at 1920px, native <dialog> ::backdrop covers sidebar and both edges (0..1920px), and backdrop click does not dismiss.
    {
      const m6Run = await setupPageWithMock(browser, {
        colorScheme: 'dark',
        xssMode: false,
        viewport: { width: 1920, height: 1080 },
      });
      await m6Run.page.goto(`${url}/#estate`, { waitUntil: 'networkidle' });
      await m6Run.page.getByRole('button', { name: 'New client' }).click();
      const dlg = m6Run.page.locator('dialog[open]');
      await dlg.waitFor();
      const coverage = await m6Run.page.evaluate(() => {
        const d = document.querySelector('dialog[open]');
        const bg = d ? getComputedStyle(d, '::backdrop').backgroundColor : '';
        const leftEdge = document.elementFromPoint(10, 500)?.tagName ?? '';
        const sidebarArea = document.elementFromPoint(100, 500)?.tagName ?? '';
        const rightEdge = document.elementFromPoint(1910, 500)?.tagName ?? '';
        return { bg, leftEdge, sidebarArea, rightEdge };
      });
      if (!coverage.bg || coverage.bg === 'rgba(0, 0, 0, 0)' || coverage.leftEdge !== 'DIALOG' || coverage.sidebarArea !== 'DIALOG' || coverage.rightEdge !== 'DIALOG') {
        throw new Error(`M6 backdrop does not cover full 1920px window: ${JSON.stringify(coverage)}`);
      }
      await m6Run.page.mouse.click(10, 500);
      if ((await dlg.count()) !== 1) {
        throw new Error('M6: clicking backdrop closed dialog unexpectedly');
      }
      await m6Run.context.close();
    }

    // 6. Smaller Point 1 + J8 screen test: modal moves focus in, traps Tab, closes on Escape, restores focus, and Settings Licences shows full notice text.
    {
      const mRun = await setupPageWithMock(browser, {
        colorScheme: 'light',
        xssMode: false,
        viewport: { width: 1180, height: 760 },
      });
      await mRun.page.addInitScript(() => {
        const prev = window.__RECORDREPORT_MOCK_API__;
        prev.getThirdPartyNotices = async () => 'Copyright (c) 2026 Jake Brackley\nMIT License\nApache License';
      });
      await mRun.page.goto(`${url}/#settings`, { waitUntil: 'networkidle' });
      const licBtn = mRun.page.getByRole('button', { name: 'Licences' });
      await licBtn.focus();
      await licBtn.click();
      const dlg = mRun.page.getByRole('dialog');
      await dlg.waitFor();
      await mRun.page.getByText('Apache License').waitFor();
      await mRun.page.waitForTimeout(50);
      for (let t = 0; t < 4; t++) {
        const inside = await mRun.page.evaluate(() => {
          const d = document.querySelector('dialog[open]');
          return !!d && d.contains(document.activeElement);
        });
        if (!inside) throw new Error(`Modal focus escaped dialog after Tab #${t}`);
        await mRun.page.keyboard.press('Tab');
      }
      await mRun.page.keyboard.press('Escape');
      await mRun.page.waitForTimeout(50);
      if ((await mRun.page.locator('dialog[open]').count()) !== 0) {
        throw new Error('Escape did not close Licences modal');
      }
      const restored = await mRun.page.evaluate(() => document.activeElement?.textContent?.trim());
      if (restored !== 'Licences') {
        throw new Error(`Expected focus restored to Licences button, got ${restored}`);
      }
      await mRun.context.close();
    }

    // 7. Estate update screen tests (N1-N11) at 1920, 1180, and 720 px in light and dark modes.
    for (const vp of [
      { width: 1920, height: 1080 },
      { width: 1180, height: 760 },
      { width: 720, height: 800 },
    ]) {
      for (const theme of ['light', 'dark']) {
        const run = await setupPageWithMock(browser, {
          colorScheme: theme,
          xssMode: false,
          viewport: vp,
        });
        await run.page.goto(`${url}/#dashboard`, { waitUntil: 'networkidle' });

        // N1: 4 nav links with Estate instead of Domain; Estate active on Estate, Client, and Domain; search & filters + scroll persist.
        const navTexts = await run.page.locator('nav a').allInnerTexts();
        const hasEstate = navTexts.some((t) => t.includes('Estate')) && !navTexts.some((t) => t.trim() === 'Domain');
        if (!hasEstate) throw new Error(`N1 nav wrong at ${vp.width}x${theme}: ${JSON.stringify(navTexts)}`);

        // N5: Dashboard "What needs doing", idle summary link, clickable stage chevron -> Estate filtered.
        await run.page.getByRole('heading', { name: 'What needs doing' }).waitFor();
        await run.page.locator('.pipe button').filter({ hasText: 'Fix records' }).click();
        await run.page.getByRole('heading', { name: 'Estate', exact: true }).waitFor();
        if ((await run.page.getByLabel('Stage').inputValue()) !== 'fix_records') {
          throw new Error('N5 clicking Fix records chevron did not filter Estate to fix_records');
        }
        await run.page.getByLabel('Stage').selectOption('');

        // N1 filter by note + scroll persistence across Domain round-trip.
        await run.page.getByLabel('Search clients, domains, DNS hosts or notes').fill('school holidays');
        await run.page.getByText('fernhill.example').waitFor();
        if ((await run.page.getByText('harbourdental.example').count()) !== 0) {
          throw new Error('N1/N7 client note search failed to narrow results');
        }
        await run.page.getByLabel('Search clients, domains, DNS hosts or notes').fill('');
        await run.page.getByRole('link', { name: /Northgate Motors/ }).click();

        // N2: Client page trail + failing-first open + Estate stays highlighted.
        await run.page.getByRole('heading', { name: 'Northgate Motors' }).waitFor();
        const estateActiveOnClient = await run.page.getByRole('link', { name: 'Estate' }).getAttribute('aria-current');
        if (estateActiveOnClient !== 'page') {
          throw new Error(`Estate nav link not active on Client page: ${estateActiveOnClient}`);
        }

        // N2 / N3: expand first collapsed domain row on Client page -> open Domain -> breadcrumb trail Estate / Client / Domain + Reports button.
        await run.page.locator('details.res summary').first().click();
        await run.page.getByRole('button', { name: 'Open domain' }).first().click();
        await run.page.getByRole('heading', { name: 'northgate.example' }).waitFor();
        const estateActiveOnDomain = await run.page.getByRole('link', { name: 'Estate' }).getAttribute('aria-current');
        if (estateActiveOnDomain !== 'page') {
          throw new Error(`Estate nav link not active on Domain page: ${estateActiveOnDomain}`);
        }
        await run.page.locator('nav.crumb a', { hasText: 'Northgate Motors' }).waitFor();
        if (vp.width >= 1180) {
          const domHeadTops = await run.page.evaluate(() => {
            const acts = document.querySelector('.head .acts');
            if (!acts) return [];
            const cb = acts.querySelector('.cb')?.getBoundingClientRect();
            const btns = Array.from(acts.querySelectorAll('button')).map((b) => b.getBoundingClientRect().top);
            return cb ? [cb.top, ...btns] : btns;
          });
          if (domHeadTops.length < 4 || Math.max(...domHeadTops) - Math.min(...domHeadTops) > 4) {
            throw new Error(`Domain header controls wrapped at ${vp.width}px: ${JSON.stringify(domHeadTops)}`);
          }
        }

        // N6: Manage deferred DKIM selectors + Escape dirty prompt + red Remove link.
        await run.page.getByRole('button', { name: 'Manage' }).click();
        const removeColors = await run.page.getByRole('button', { name: /Remove northgate/ }).evaluate((el) => {
          const rootStyle = getComputedStyle(document.documentElement);
          return {
            actual: getComputedStyle(el).color,
            expected: (() => {
              const probe = document.createElement('span');
              probe.style.color = rootStyle.getPropertyValue('--bad').trim();
              document.body.appendChild(probe);
              const c = getComputedStyle(probe).color;
              probe.remove();
              return c;
            })(),
          };
        });
        if (removeColors.actual !== removeColors.expected) {
          throw new Error(`Manage Remove button not red: actual=${removeColors.actual} want=${removeColors.expected}`);
        }
        await run.page.getByLabel('Selector to add').fill('custom1');
        await run.page.getByLabel('Selector to add').press('Enter');
        await run.page.getByLabel('Remove custom1').waitFor();
        await run.page.keyboard.press('Escape');
        await run.page.getByText('You have unsaved changes.').waitFor();
        await run.page.getByRole('button', { name: 'Discard changes' }).click();
        if ((await run.page.locator('dialog[open]').count()) !== 0) {
          throw new Error('N6 Discard changes did not close Manage modal');
        }
        await run.page.getByRole('button', { name: 'Manage' }).click();
        if ((await run.page.getByLabel('Remove custom1').count()) !== 0) {
          throw new Error('N6 discarded selector persisted on reopen');
        }
        await run.page.getByLabel('Selector to add').fill('s1');
        await run.page.getByRole('button', { name: 'Add', exact: true }).click();
        await run.page.getByRole('button', { name: 'Save changes' }).click();
        await run.page.getByText('Changes saved').waitFor();

        // R1 + N4: DomainSwitcher ARIA combobox on Domain & Reports.
        const verifySwitcher = async (headingPrefix) => {
          const box = run.page.getByRole('combobox', { name: 'Switch domain' });
          const assertExpanded = async (want, label) => {
            const got = await box.getAttribute('aria-expanded');
            if (got !== want) {
              throw new Error(`R1 (${headingPrefix}, ${label}) expected aria-expanded=${want}, got ${got}`);
            }
          };
          // 1. Click, choose, click: list opens cleanly on second click.
          await box.click();
          await assertExpanded('true', 'initial click');
          await run.page.locator('[role="listbox"] [role="option"]').first().click();
          await assertExpanded('false', 'after mouse pick');
          const stillFocused = await box.evaluate((el) => document.activeElement === el);
          if (stillFocused) {
            throw new Error(`R1 (${headingPrefix}) input stayed focused after mouse pick`);
          }
          await box.click();
          await assertExpanded('true', 'click immediately after mouse pick');

          // 2. Click, Escape, click: Escape closes, next click opens while focused.
          await box.press('Escape');
          await assertExpanded('false', 'after Escape');
          await box.click();
          await assertExpanded('true', 'click after Escape');

          // 3. Arrow key + Enter blurs and next click opens.
          await box.press('ArrowDown');
          await box.press('Enter');
          await assertExpanded('false', 'after Enter pick');
          const focusedAfterEnter = await box.evaluate((el) => document.activeElement === el);
          if (focusedAfterEnter) {
            throw new Error(`R1 (${headingPrefix}) input stayed focused after Enter pick`);
          }
          await box.click();
          await assertExpanded('true', 'click immediately after Enter pick');

          // 4. Choose 3 different domains in a row without clicking elsewhere.
          for (const targetFqdn of ['fernhill.example', 'harbourdental.example', 'northgate.example']) {
            await box.click();
            await assertExpanded('true', `open before ${targetFqdn}`);
            await box.fill(targetFqdn.split('.')[0]);
            await run.page.locator('[role="listbox"] [role="option"]', { hasText: targetFqdn }).first().click();
            await run.page.getByRole('heading', { name: `${headingPrefix}${targetFqdn}` }).waitFor();
          }
        };

        await verifySwitcher('');
        await run.page.getByRole('button', { name: 'Reports', exact: true }).click();
        await run.page.getByRole('heading', { name: /Reports for/ }).waitFor();
        await verifySwitcher('Reports for ');

        // Stage 3: Verify Reports bottom supplier export pill switch (Standard/Detailed + persistence + CSV + Copy summary).
        const detailSwitch = run.page.getByRole('switch', { name: 'Detailed export (split by source IP)' });
        if ((await detailSwitch.getAttribute('aria-checked')) !== 'false') {
          throw new Error('Supplier export switch should default to Standard (false)');
        }
        await detailSwitch.click();
        await run.page.getByText('Detailed: broken down by every source IP').waitFor();
        await run.page.reload({ waitUntil: 'networkidle' });
        if ((await run.page.getByRole('switch', { name: 'Detailed export (split by source IP)' }).getAttribute('aria-checked')) !== 'true') {
          throw new Error('Supplier export switch did not persist Detailed across reload');
        }
        await run.page.getByRole('switch', { name: 'Detailed export (split by source IP)' }).click();
        await run.page.getByRole('button', { name: 'Export report (CSV)' }).click();
        await run.page.getByText('Report exported').waitFor();
        await run.page.getByRole('button', { name: 'Copy summary' }).waitFor();

        // N8: Appearance switches immediately & persists across reload before first paint + titlebar note.
        await run.page.getByRole('link', { name: 'Settings' }).click();
        await run.page.getByText('The window title bar updates on next start.').waitFor();
        const altTheme = theme === 'dark' ? 'light' : 'dark';
        await run.page.getByRole('button', { name: altTheme === 'dark' ? 'Dark' : 'Light', exact: true }).click();
        const appliedTheme = await run.page.evaluate(() => document.documentElement.dataset.theme);
        if (appliedTheme !== altTheme) {
          throw new Error(`N8 expected data-theme=${altTheme}, got ${appliedTheme}`);
        }
        await run.page.reload({ waitUntil: 'networkidle' });
        const prePaintTheme = await run.page.evaluate(() => document.documentElement.dataset.theme);
        if (prePaintTheme !== altTheme) {
          throw new Error(`N8 theme did not persist across reload: ${prePaintTheme}`);
        }

        // N9: Remove confirmed destination -> "Destination removed" + Undo reachable, restores destination.
        await run.page.getByRole('button', { name: 'Remove' }).first().click();
        await run.page.getByText('Destination removed').waitFor();
        const undoBtn = run.page.locator('#toast button', { hasText: 'Undo' });
        await undoBtn.focus();
        await run.page.waitForTimeout(200);
        await undoBtn.click();
        await run.page.getByText('northgate-vans.example').waitFor();

        // N6 Settings leave guard + N10 User guide.
        await run.page.locator('#s-stage-days').fill('45');
        await run.page.getByRole('link', { name: 'User guide' }).click();
        await run.page.getByText('You have unsaved changes.').waitFor();
        await run.page.getByRole('button', { name: 'Discard changes' }).click();
        await run.page.getByRole('heading', { name: 'User guide' }).waitFor();
        await run.page.waitForFunction(() => {
          const imgs = Array.from(document.querySelectorAll('.g article img'));
          return imgs.length === 8 && imgs.every((i) => i.complete && i.naturalWidth > 0);
        });

        // R4 + scroll highlight: verify all 8 annotated PNGs loaded under strict CSP, TOC highlights on scroll, no horizontal overflow.
        const guideCheck = await run.page.evaluate(() => {
          const imgs = Array.from(document.querySelectorAll('.g article img'));
          return {
            count: imgs.length,
            broken: imgs.filter((i) => !i.complete || i.naturalWidth <= 0).map((i) => i.getAttribute('alt')),
            activeFirst: document.querySelector('.g nav a[aria-current="location"]')?.textContent?.trim() ?? '',
          };
        });
        if (guideCheck.count !== 8 || guideCheck.broken.length > 0) {
          throw new Error(`R4 guide images check failed at ${vp.width} (${theme}): ${JSON.stringify(guideCheck)}`);
        }
        if (guideCheck.activeFirst !== 'Quick start') {
          throw new Error(`Guide scroll highlight initial section = ${guideCheck.activeFirst}, want Quick start`);
        }
        await run.page.evaluate(() => {
          const scroller = document.getElementById('main');
          const g1 = document.getElementById('g1');
          if (scroller && g1) {
            scroller.scrollTop += g1.getBoundingClientRect().top - scroller.getBoundingClientRect().top + 10;
          }
        });
        await run.page.waitForFunction(
          () => document.querySelector('.g nav a[aria-current="location"]')?.textContent?.trim() === 'SPF, DKIM and DMARC',
        );
        await run.page.getByRole('link', { name: 'Getting the reports' }).click();
        await run.page.waitForFunction(
          () => document.querySelector('.g nav a[aria-current="location"]')?.textContent?.trim() === 'Getting the reports',
        );

        // Verify no horizontal overflow and top-right footer buttons at <=960px (720px).
        const layoutOk = await run.page.evaluate(() => {
          const mainEl = document.getElementById('main');
          const overflow =
            document.documentElement.scrollWidth > window.innerWidth ||
            (mainEl ? mainEl.scrollWidth > mainEl.clientWidth + 1 : false);
          const cog = document.querySelector('.foot-settings')?.getBoundingClientRect();
          const guide = document.querySelector('.foot-guide')?.getBoundingClientRect();
          return { overflow, cog, guide };
        });
        if (layoutOk.overflow) {
          throw new Error(`Horizontal overflow at ${vp.width} (${theme})`);
        }
        if (vp.width <= 960 && (!layoutOk.cog || !layoutOk.guide || layoutOk.cog.top > 80 || layoutOk.guide.right < vp.width - 100)) {
          throw new Error(`N10 at ${vp.width}px expected Settings & User guide at top right: ${JSON.stringify(layoutOk)}`);
        }

        // N6 window close guard event.
        await run.page.getByRole('link', { name: 'Settings' }).click();
        await run.page.locator('#s-stage-days').fill('50');
        await run.page.evaluate(() => window.__MOCK_EMIT__('app:confirm-close', true));
        await run.page.getByRole('button', { name: 'Discard changes' }).click();
        const closedConfirmed = await run.page.evaluate(() => window.__MOCK_CONFIRMED_CLOSE__);
        if (!closedConfirmed) {
          throw new Error('N6 window close guard did not call confirmCloseApp on Discard changes');
        }

        if (run.cspErrors.length > 0 || run.pageErrors.length > 0) {
          throw new Error(`Errors at ${vp.width}/${theme}: ${JSON.stringify([...run.cspErrors, ...run.pageErrors])}`);
        }
        await run.context.close();
      }
    }

    // 8. N11 Multi-domain Upload & Unknown "Add all" + N2 "Move it here" screen tests.
    {
      const ctx = await browser.newContext({ viewport: { width: 1180, height: 760 } });
      const page = await ctx.newPage();
      await page.addInitScript(() => {
        const c1 = { id: 1, name: 'Unassigned', dnsHost: '', notes: '', isSystem: true, domainCount: 1 };
        const c2 = { id: 2, name: 'Northgate Motors', dnsHost: 'Cloudflare', notes: '', isSystem: false, domainCount: 1 };
        const c3 = { id: 3, name: 'Harbour Dental', dnsHost: '', notes: '', isSystem: false, domainCount: 0 };
        const clientList = [c1, c2, c3];
        let nextClientId = 4;
        let doms = [{ id: 10, clientId: 2, clientName: 'Northgate Motors', fqdn: 'northgate.example' }];
        let unknown = [
          { policyDomain: 'new-one.example', reportCount: 2 },
          { policyDomain: 'new-two.example', reportCount: 3 },
        ];
        let summaries = [];
        window.__RECORDREPORT_MOCK_API__ = {
          getDashboard: async () => ({
            clients: [...clientList], domains: [], needsDoing: [],
            stageCounts: { fixRecords: 0, monitor: doms.length, quarantine: 0, reject: 0, total: doms.length },
            overdueCount: 0, dueSoonCount: 0, fixCount: 0, needsDoingCount: 0, idleCount: doms.length, emptyFirstRun: false,
          }),
          getEstate: async () => ({
            clients: [...clientList],
            groups: clientList.filter((c) => !c.isSystem).map((c) => ({
              id: c.id, name: c.name, dnsHost: c.dnsHost || '', notes: c.notes || '', isSystem: false,
              domainCount: doms.filter((d) => d.clientId === c.id).length, fixCount: 0,
              domains: doms.filter((d) => d.clientId === c.id).map((d) => ({
                id: d.id, clientId: d.clientId, clientName: c.name, fqdn: d.fqdn,
                currentStage: 'monitor', stageLabel: 'Monitor', overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', daysUntilDue: 0,
              })),
            })),
            stageCounts: { fixRecords: 0, monitor: doms.length, quarantine: 0, reject: 0, total: doms.length },
            totalClients: clientList.filter((c) => !c.isSystem).length, totalDomains: doms.length, fixCount: 0, overdueCount: 0,
          }),
          getClient: async (id) => {
            const c = clientList.find((x) => x.id === id) || c3;
            return {
              id: c.id, name: c.name, dnsHost: c.dnsHost || '', notes: c.notes || '', isSystem: c.isSystem,
              domainCount: doms.filter((d) => d.clientId === c.id).length, fixCount: 0,
              domains: doms.filter((d) => d.clientId === c.id).map((d) => ({
                domainId: d.id, fqdn: d.fqdn, currentStage: 'monitor', stageLabel: 'Monitor',
                overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', findings: [],
              })),
            };
          },
          createClient: async (name, notes, dnsHost = '') => {
            const nc = { id: nextClientId++, name, notes, dnsHost, isSystem: false, domainCount: 0 };
            clientList.push(nc);
            return nc;
          },
          updateClient: async (id, name, notes, dnsHost = '') => {
            const c = clientList.find((x) => x.id === id);
            if (c) {
              c.name = name;
              c.notes = notes;
              c.dnsHost = dnsHost;
            }
            return c;
          },
          saveDomainImportTemplate: async () => '/tmp/recordreport-domains-template.csv',
          openDomainImportFile: async () => ({
            fileName: 'bulk.csv',
            structured: true,
            rows: [
              { fqdn: 'imported-a.example', clientName: 'Imported Logistics', dnsHost: 'Route 53', notes: 'Friday window' },
              { fqdn: 'imported-b.example', clientName: '', dnsHost: '', notes: '' },
            ],
            newClients: [
              { name: 'Imported Logistics', dnsHost: 'Route 53', notes: 'Friday window', domainCount: 1, isNew: true },
            ],
            existingClients: [],
            unassignedCount: 1,
            duplicatesCount: 0,
            rejected: [],
          }),
          importDomainsFromFile: async (req) => {
            window.__importFileReqs = window.__importFileReqs || [];
            window.__importFileReqs.push(req);
            const nc = { id: nextClientId++, name: 'Imported Logistics', dnsHost: 'Route 53', notes: 'Friday window', isSystem: false, domainCount: 1 };
            clientList.push(nc);
            doms.push({ id: 90, clientId: nc.id, clientName: nc.name, fqdn: 'imported-a.example' });
            return {
              total: req.rows.length, passCount: req.rows.length, notesCount: 0, failCount: 0, errorCount: 0, updatingCount: 0,
              dnsRoute: 'direct', cachedWarning: false, cancelled: false,
              results: req.rows.map((r, i) => ({
                domainId: 90 + i, fqdn: r.fqdn, clientId: nc.id, clientName: nc.name,
                overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', currentStage: 'monitor', stageLabel: 'Monitor', findings: [],
              })),
            };
          },
          startBulkCheck: async (req) => {
            window.__bulkCheckReqs = window.__bulkCheckReqs || [];
            window.__bulkCheckReqs.push(req);
            const isNorthgateConflict = String(req.rawInput || '').includes('northgate.example') && req.clientId > 1 && req.clientId !== 2;
            return {
              total: 1, passCount: 1, notesCount: 0, failCount: 0, errorCount: 0, updatingCount: 0, dnsRoute: 'direct', cachedWarning: false, cancelled: false,
              results: [{
                domainId: 10, fqdn: isNorthgateConflict ? 'northgate.example' : String(req.rawInput || 'alpha.example').split(/\s+/)[0],
                clientId: isNorthgateConflict ? 2 : req.clientId, clientName: isNorthgateConflict ? 'Northgate Motors' : '',
                alreadyInOtherClient: isNorthgateConflict,
                overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', currentStage: 'monitor', stageLabel: 'Monitor', findings: [],
              }],
            };
          },
          moveDomainsToClient: async (cid, dids) => {
            const target = [c1, c2, c3].find((c) => c.id === cid);
            doms = doms.map((d) => (dids.includes(d.id) ? { ...d, clientId: cid, clientName: target.name } : d));
          },
          pickAndImportReports: async () => {
            const nextUploadId = summaries.length + 1;
            const sum = {
              uploadId: nextUploadId, filesRead: 2, unreadFiles: 0, newReports: 4, duplicates: 0, skippedCount: 0, failedCount: 0, cancelled: false,
              filedByDomain: [
                { domainId: 10, domainFqdn: 'northgate.example', newCount: 2, dupCount: 0 },
                { domainId: 11, domainFqdn: 'northgate-vans.example', newCount: 2, dupCount: 0 },
              ],
              unknownDomains: [...unknown],
              rdnsInProgress: false, pendingRdnsCount: 0,
            };
            summaries.push(sum);
            return sum;
          },
          dismissUploadSummary: async (uid) => {
            summaries = summaries.filter((s) => s.uploadId !== uid);
          },
          getUploadState: async () => ({ inProgress: false, summaries: [...summaries] }),
          getPendingUnknownDomains: async () => [...unknown],
          resolveUnknownReportDomain: async (pd, cid, act) => {
            const matched = unknown.find((u) => u.policyDomain === pd);
            unknown = unknown.filter((u) => u.policyDomain !== pd);
            for (const s of summaries) {
              s.unknownDomains = (s.unknownDomains || []).filter((u) => u.policyDomain !== pd);
            }
            if (act === 'add') {
              const id = 50 + doms.length;
              const c = [c1, c2, c3].find((x) => x.id === cid);
              doms.push({ id, clientId: cid, clientName: c ? c.name : 'Unassigned', fqdn: pd });
              const cnt = matched ? matched.reportCount : 1;
              for (const s of summaries) {
                s.newReports += cnt;
                s.filedByDomain.push({ domainId: id, domainFqdn: pd, newCount: cnt, dupCount: 0 });
              }
              return id;
            }
            return 0;
          },
          listDomains: async () => doms.map((d) => ({ ...d, clientName: d.clientName })),
          getDomainReports: async (id) => {
            const d = doms.find((x) => x.id === id) || doms[0];
            return {
              domainId: d.id, domainFqdn: d.fqdn, currentStage: 'monitor', stageLabel: 'Monitor',
              reportCount: 0, windowDays: 30, coveredDaysCount: 0, missingSummary: '30 missing',
              windowStartLabel: '1 Jun', windowEndLabel: '30 Jun', days: [], senders: [],
              gate: { applicable: true, currentStage: 'monitor', nextStage: 'quarantine', canMoveForward: false, rules: [] },
              rdnsInProgress: false, pendingUnknownDomains: [...unknown],
            };
          },
          getSettings: async () => ({ appearance: 'system', stageDays: 30, reportDaysNeeded: 25, reportWindowDays: 30, passRatePct: 98, lowVolumeMin: 100, reviewMonthsChange: 1, reviewMonthsTarget: 3, usualMailboxes: ['quarantine'], dnsConcurrency: 20, activeDnsRoute: 'direct', confirmedDestinations: [], dbPath: '', appName: 'RecordReport', appVersion: '0.2.0', publisher: 'Brackley Dev', appFooter: 'RecordReport 0.2.0, Brackley Dev' }),
          getLatestCheckSummary: async () => ({ total: 0, results: [] }),
          setHasUnsavedChanges: async () => {},
          onEvent: () => () => {},
        };
      });
      await page.goto(`${url}/#estate`, { waitUntil: 'networkidle' });
      // Add domains modal: typing domains and changing client preserves input and client selection.
      await page.getByRole('button', { name: 'Add domains' }).click();
      await page.locator('#add-domains-form textarea').fill('alpha.example\nbeta.example');
      await page.locator('#add-domains-form select').selectOption('2');
      if ((await page.locator('#add-domains-form textarea').inputValue()) !== 'alpha.example\nbeta.example') {
        throw new Error('Add domains cleared textarea after swapping client');
      }
      if ((await page.locator('#add-domains-form select').inputValue()) !== '2') {
        throw new Error('Add domains snapped client dropdown back to Unassigned');
      }
      await page.getByRole('button', { name: 'Add and check' }).click();
      const bulkReqs = await page.evaluate(() => window.__bulkCheckReqs || []);
      if (bulkReqs.length === 0 || bulkReqs[0].clientId !== 2) {
        throw new Error(`Add domains submitted wrong clientId: ${JSON.stringify(bulkReqs)}`);
      }

      // Navigation checks: Check tab removed, Dashboard Check domains -> Estate, View reports -> Reports.
      const navLinks = await page.locator('aside nav a').allInnerTexts();
      if (navLinks.some((t) => t.trim() === 'Check')) {
        throw new Error(`Check tab should be removed from sidebar, found: ${JSON.stringify(navLinks)}`);
      }
      await page.goto(`${url}/#dashboard`, { waitUntil: 'networkidle' });
      await page.getByRole('button', { name: 'Check domains' }).click();
      await page.getByRole('heading', { name: 'Estate', exact: true }).waitFor();

      await page.goto(`${url}/#dashboard`, { waitUntil: 'networkidle' });
      await page.getByRole('button', { name: 'View reports' }).click();
      await page.getByRole('heading', { name: /Reports for/ }).waitFor();

      // Upload reports twice on Reports -> summaries appear on Reports, NOT on Estate or Client.
      await page.getByRole('button', { name: 'Add report files' }).click();
      await page.getByText('northgate-vans.example: 2 new, 0 duplicate(s)').waitFor();
      await page.getByRole('button', { name: 'Add report files' }).click();
      await page.getByRole('button', { name: 'Dismiss all' }).waitFor();
      const cardTop = await page.evaluate(() => {
        const top = document.querySelector('.panel .card-top');
        if (!top) return null;
        const h = top.querySelector('h2')?.getBoundingClientRect();
        const b = top.querySelector('button')?.getBoundingClientRect();
        return h && b ? { hTop: h.top, hRight: h.right, bTop: b.top, bLeft: b.left } : null;
      });
      if (!cardTop || Math.abs(cardTop.hTop - cardTop.bTop) > 10 || cardTop.bLeft <= cardTop.hRight) {
        throw new Error(`Upload summary Dismiss not aligned right on heading row: ${JSON.stringify(cardTop)}`);
      }

      // Swap back to Estate and Client: upload summaries must NOT appear there.
      await page.getByRole('link', { name: 'Estate' }).click();
      await page.getByRole('heading', { name: 'Estate', exact: true }).waitFor();
      if ((await page.getByText(/Upload summary/).count()) > 0) {
        throw new Error('Upload summaries leaked onto Estate screen');
      }
      await page.getByRole('link', { name: /Harbour Dental/ }).click();
      await page.getByRole('heading', { name: 'Harbour Dental' }).waitFor();
      if ((await page.getByText(/Upload summary/).count()) > 0) {
        throw new Error('Upload summaries leaked onto Client screen');
      }
      // Client View reports button routes back to Reports, where summaries are still available and Dismiss all works.
      await page.getByRole('button', { name: 'View reports' }).click();
      await page.getByRole('heading', { name: /Reports for/ }).waitFor();
      await page.getByRole('button', { name: 'Add all (2)' }).click();
      await page.getByText('new-one.example: 2 new, 0 duplicate(s)').first().waitFor();
      await page.getByText('new-two.example: 3 new, 0 duplicate(s)').first().waitFor();
      await page.getByRole('button', { name: 'Dismiss all' }).click();
      if ((await page.getByText(/Upload summary/).count()) > 0) {
        throw new Error('Dismiss all did not clear upload summaries');
      }

      // Add domains modal "Move it here" when domain belongs to another client.
      await page.getByRole('link', { name: 'Estate' }).click();
      await page.getByRole('button', { name: 'Add domains' }).click();
      await page.locator('#add-domains-form select').selectOption('3');
      await page.locator('#add-domains-form textarea').fill('northgate.example');
      await page.getByRole('button', { name: 'Add and check' }).click();
      await page.getByRole('button', { name: /Move it here/ }).click();
      await page.getByText('Moved northgate.example to Harbour Dental').waitFor();
      await page.getByRole('button', { name: 'Cancel' }).click();

      // Stage 2: New client modal with DNS Host + Notes + optional Domains in one step, then verify Provider on Client page.
      await page.getByRole('button', { name: 'New client' }).click();
      const newClientForm = page.locator('#estate-new-client-form');
      await newClientForm.locator('input[required]').fill('Apex Joinery');
      await newClientForm.getByLabel('DNS Host').fill('Fasthosts');
      await newClientForm.getByLabel('Notes').fill('Main office DNS');
      await newClientForm.getByLabel('Domains (optional)').fill('apex.example');
      await page.getByRole('button', { name: 'Create & check domains' }).click();
      await page.getByRole('link', { name: /Apex Joinery/ }).waitFor();
      await page.getByText('Provider: Fasthosts').waitFor();
      await page.getByRole('link', { name: /Apex Joinery/ }).click();
      await page.getByRole('heading', { name: 'Apex Joinery' }).waitFor();
      await page.getByText('Provider: Fasthosts').waitFor();

      // Stage 2: Estate Import file modal (Download template + Choose file + Preview + Import and check).
      await page.getByRole('button', { name: 'Estate' }).click();
      await page.getByRole('button', { name: 'Import file' }).click();
      await page.getByRole('button', { name: 'Download template (.csv)' }).click();
      await page.getByText('Template saved').waitFor();
      await page.getByRole('button', { name: 'Choose file (.csv or .txt)' }).click();
      await page.getByText('New clients to create (1):').waitFor();
      await page.getByText('Provider: Route 53').waitFor();
      await page.getByRole('button', { name: 'Import and check' }).click();
      await page.getByRole('link', { name: /Imported Logistics/ }).waitFor();
      await ctx.close();
    }

    // 9. Scale + HTML + 0-domain Client test in Chromium (200 clients, 2,000 domains).
    {
      const ctx = await browser.newContext({ viewport: { width: 1180, height: 760 } });
      const page = await ctx.newPage();
      await page.addInitScript(() => {
        const clients = [
          { id: 1, name: 'Unassigned', notes: '', isSystem: true, domainCount: 0 },
          { id: 2, name: 'HTML <script>window.__xss=99</script> Client', notes: 'Line A <img src=x onerror="window.__xss=98">\nLine B', isSystem: false, domainCount: 10 },
          { id: 3, name: 'Zero Domains Co', notes: '', isSystem: false, domainCount: 0 },
        ];
        for (let i = 4; i <= 201; i++) {
          clients.push({ id: i, name: `Client ${String(i).padStart(3, '0')}`, notes: '', isSystem: false, domainCount: 10 });
        }
        const groups = clients.filter((c) => !c.isSystem).map((c) => {
          const count = c.id === 3 ? 0 : 10;
          const domains = [];
          for (let j = 0; j < count; j++) {
            domains.push({
              id: c.id * 100 + j, clientId: c.id, clientName: c.name,
              fqdn: `d-${c.id}-${j}.example`, isParked: false, currentStage: 'monitor', stageLabel: 'Monitor',
              overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', daysUntilDue: 10,
            });
          }
          return { id: c.id, name: c.name, notes: c.notes, isSystem: false, domainCount: count, fixCount: 0, domains };
        });
        window.__RECORDREPORT_MOCK_API__ = {
          getDashboard: async () => ({
            clients, domains: [], needsDoing: [],
            stageCounts: { fixRecords: 0, monitor: 2000, quarantine: 0, reject: 0, total: 2000 },
            overdueCount: 0, dueSoonCount: 0, fixCount: 0, needsDoingCount: 0, idleCount: 2000, emptyFirstRun: false,
          }),
          getEstate: async () => {
            await new Promise((r) => setTimeout(r, 40));
            return {
              clients, groups, stageCounts: { fixRecords: 0, monitor: 2000, quarantine: 0, reject: 0, total: 2000 },
              totalClients: 200, totalDomains: 2000, fixCount: 0, overdueCount: 0,
            };
          },
          getClient: async (id) => {
            const grp = groups.find((g) => g.id === id) || groups[0];
            return {
              id: grp.id, name: grp.name, notes: grp.notes, isSystem: false,
              domainCount: grp.domainCount, fixCount: 0,
              domains: grp.domains.map((d) => ({
                domainId: d.id, fqdn: d.fqdn, currentStage: 'monitor', stageLabel: 'Monitor',
                overallStatus: 'pass', spfStatus: 'ok', dkimStatus: 'ok', dmarcStatus: 'ok', findings: [],
              })),
            };
          },
          getSettings: async () => ({ appearance: 'system', stageDays: 30, reportDaysNeeded: 25, reportWindowDays: 30, passRatePct: 98, lowVolumeMin: 100, reviewMonthsChange: 1, reviewMonthsTarget: 3, usualMailboxes: ['quarantine'], dnsConcurrency: 20, activeDnsRoute: 'direct', confirmedDestinations: [], dbPath: '', appName: 'RecordReport', appVersion: '0.2.0', publisher: 'Brackley Dev', appFooter: 'RecordReport 0.2.0, Brackley Dev' }),
          getLatestCheckSummary: async () => ({ total: 0, results: [] }),
          setHasUnsavedChanges: async () => {},
          onEvent: () => () => {},
        };
      });
      const t0 = Date.now();
      await page.goto(`${url}/#estate`, { waitUntil: 'networkidle' });
      await page.getByText('2000 domains across 200 clients.').waitFor();
      const renderMs = Date.now() - t0;
      const bodyText = await page.locator('body').innerText();
      if (!bodyText.includes('HTML <script>window.__xss=99</script> Client') || !bodyText.includes('Zero Domains Co')) {
        throw new Error('Scale test missing HTML client or 0-domain client');
      }
      const xss = await page.evaluate(() => window.__xss);
      if (xss !== undefined) throw new Error(`Scale XSS executed: ${xss}`);
      if (renderMs > 5000) throw new Error(`Estate 2000 domains render too slow: ${renderMs}ms`);

      // Scroll Estate down, open a Client, click back to Estate -> scroll position restores after async load.
      await page.evaluate(() => {
        const m = document.getElementById('main');
        if (m) m.scrollTop = 1200;
      });
      await page.getByRole('link', { name: /Client 020/ }).click();
      await page.getByRole('heading', { name: 'Client 020' }).waitFor();
      await page.getByRole('button', { name: 'Estate' }).click();
      await page.getByText('2000 domains across 200 clients.').waitFor();
      await page.waitForFunction(() => (document.getElementById('main')?.scrollTop ?? 0) >= 1100);
      await ctx.close();
    }

    // 10. Stage 4 Signed Self-Update banner + Settings recovery + portable vs installed flow.
    {
      for (const canSelfUpdate of [true, false]) {
        const ctx = await browser.newContext({ viewport: { width: 1180, height: 760 }, colorScheme: 'dark' });
        const page = await ctx.newPage();
        await page.addInitScript((installed) => {
          const listeners = {};
          let upd = {
            currentVersion: '0.2.0',
            availableVersion: '0.3.0',
            releasePageUrl: 'https://github.com/nova-jb-dev/RecordReport/releases/tag/v0.3.0',
            canSelfUpdate: installed,
            checkDaily: true,
            status: 'available',
            downloadPercent: 0,
            bannerDismissed: false,
            hasWaitingUpdate: true,
            lastCheckedAt: '2026-12-31T10:00:00Z',
            lastResult: 'Version 0.3.0 is available.',
            error: '',
          };
          const emit = (name, data) => {
            for (const fn of listeners[name] || []) fn(data);
          };
          window.__RECORDREPORT_MOCK_API__ = {
            getDashboard: async () => ({
              clients: [{ id: 1, name: 'Unassigned', notes: '', isSystem: true, domainCount: 0 }],
              domains: [], needsDoing: [],
              stageCounts: { fixRecords: 0, monitor: 0, quarantine: 0, reject: 0, total: 0 },
              overdueCount: 0, dueSoonCount: 0, fixCount: 0, needsDoingCount: 0, idleCount: 0, emptyFirstRun: true,
            }),
            getSettings: async () => ({
              appearance: 'dark', stageDays: 30, reportDaysNeeded: 25, reportWindowDays: 30,
              passRatePct: 98, lowVolumeMin: 100, reviewMonthsChange: 1, reviewMonthsTarget: 3,
              usualMailboxes: ['quarantine'], dnsConcurrency: 20, activeDnsRoute: 'direct',
              confirmedDestinations: [], dbPath: '', appName: 'RecordReport', appVersion: '0.2.0',
              publisher: 'Brackley Dev', appFooter: 'RecordReport 0.2.0, Brackley Dev',
            }),
            getUpdateState: async () => ({ ...upd }),
            setCheckUpdatesDaily: async (enabled) => {
              upd = { ...upd, checkDaily: enabled };
              emit('app:update-state', { ...upd });
              return { ...upd };
            },
            checkForUpdatesNow: async () => ({ ...upd }),
            dismissUpdateBanner: async () => {
              upd = { ...upd, bannerDismissed: true };
              emit('app:update-state', { ...upd });
              return { ...upd };
            },
            downloadUpdate: async () => {
              upd = { ...upd, status: 'ready', downloadPercent: 100, bannerDismissed: false };
              emit('app:update-state', { ...upd });
              return { ...upd };
            },
            installUpdate: async () => {
              window.__installedUpdate = true;
            },
            openUpdateReleasePage: async () => {
              window.__openedReleasePage = true;
            },
            setHasUnsavedChanges: async () => {},
            onEvent: (name, fn) => {
              listeners[name] = listeners[name] || [];
              listeners[name].push(fn);
              return () => {};
            },
          };
        }, canSelfUpdate);

        await page.goto(`${url}/#dashboard`, { waitUntil: 'networkidle' });
        await page.locator('.update-banner').getByText('Update available: Version 0.3.0').waitFor();
        if (canSelfUpdate) {
          await page.locator('.update-banner').getByRole('button', { name: 'Download update' }).waitFor();
          // Dismiss with Later -> banner hides, Settings still shows the waiting update so user can get back to it.
          await page.locator('.update-banner').getByRole('button', { name: 'Later' }).click();
          if ((await page.locator('.update-banner').count()) !== 0) {
            throw new Error('Update banner did not hide after clicking Later');
          }
          await page.getByRole('link', { name: 'Settings' }).click();
          await page.getByText('Version 0.3.0 is available.').first().waitFor();
          await page.getByRole('button', { name: 'Download update' }).click();
          await page.locator('.update-banner').getByText('Version 0.3.0 is ready. RecordReport will close, update and open again.').waitFor();
          await page.locator('.update-banner').getByRole('button', { name: 'Update and restart' }).click();
          const installed = await page.evaluate(() => window.__installedUpdate);
          if (!installed) throw new Error('Update and restart did not invoke installUpdate');
        } else {
          await page.locator('.update-banner').getByRole('button', { name: 'Go to download page' }).click();
          const opened = await page.evaluate(() => window.__openedReleasePage);
          if (!opened) throw new Error('Portable copy Go to download page did not invoke openUpdateReleasePage');
        }
        await ctx.close();
      }
    }

    console.log('Playwright XSS, strict CSP, N1-N11 across 1920/1180/720px light/dark, 200c/2000d scale, and screenshots verified.');
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
