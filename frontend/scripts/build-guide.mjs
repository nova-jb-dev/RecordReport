import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const FRONTEND_DIR = resolve(import.meta.dirname, '..');
const SOURCE_MD = resolve(FRONTEND_DIR, '..', 'docs', 'user-guide.md');
const OUT_SVELTE = resolve(FRONTEND_DIR, 'src', 'screens', 'Guide.svelte');

function escHtml(s) {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderInline(line) {
  let out = '';
  let i = 0;
  while (i < line.length) {
    if (line[i] === '`') {
      const end = line.indexOf('`', i + 1);
      if (end !== -1) {
        out += `<code>${escHtml(line.slice(i + 1, end))}</code>`;
        i = end + 1;
        continue;
      }
    }
    if (line[i] === '*' && line[i + 1] === '*') {
      const end = line.indexOf('**', i + 2);
      if (end !== -1) {
        out += `<strong>${renderInline(line.slice(i + 2, end))}</strong>`;
        i = end + 2;
        continue;
      }
    }
    out += escHtml(line[i]);
    i++;
  }
  return out;
}

function parseTableRow(line) {
  const trimmed = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  return trimmed.split('|').map((c) => c.trim());
}

const md = readFileSync(SOURCE_MD, 'utf8').replace(/\r\n/g, '\n');
const lines = md.split('\n');

const sections = [];
const articleParts = [];
const imageImports = [];
let idx = 0;

// Guide images are local PNGs taken at 2x. Reading the size here keeps text sharp and stops the page jumping.
function renderImage(alt, src) {
  if (!/^guide-images\/[a-z0-9-]+\.png$/.test(src)) {
    throw new Error(`Guide image must be guide-images/<name>.png: ${src}`);
  }
  if (!alt.trim()) throw new Error(`Guide image needs a description: ${src}`);
  const png = readFileSync(resolve(FRONTEND_DIR, '..', 'docs', src));
  if (png.toString('latin1', 1, 4) !== 'PNG') throw new Error(`Not a PNG: ${src}`);
  const name = `img${imageImports.length}`;
  imageImports.push(`  import ${name} from '../../../docs/${src}';`);
  const width = Math.round(png.readUInt32BE(16) / 2);
  const height = Math.round(png.readUInt32BE(20) / 2);
  return `<img src={${name}} alt="${escHtml(alt)}" width="${width}" height="${height}" />`;
}

while (idx < lines.length) {
  const line = lines[idx];
  const trimmed = line.trim();
  if (!trimmed) {
    idx++;
    continue;
  }
  if (trimmed.startsWith('# ') && !trimmed.startsWith('## ')) {
    // Top-level H1 is rendered in .head.
    idx++;
    continue;
  }
  if (trimmed.startsWith('## ')) {
    const title = trimmed.slice(3).trim();
    const id = `g${sections.length}`;
    sections.push({ id, title });
    articleParts.push(`<h2 id="${id}" tabindex="-1">${escHtml(title)}</h2>`);
    idx++;
    continue;
  }
  if (trimmed.startsWith('### ')) {
    const title = trimmed.slice(4).trim();
    articleParts.push(`<h3>${escHtml(title)}</h3>`);
    idx++;
    continue;
  }
  if (trimmed.startsWith('|')) {
    const tableLines = [];
    while (idx < lines.length && lines[idx].trim().startsWith('|')) {
      tableLines.push(lines[idx].trim());
      idx++;
    }
    if (tableLines.length >= 2) {
      const headers = parseTableRow(tableLines[0]);
      const startRow = /^\|?[\s:-]+(?:\|[\s:-]+)+\|?$/.test(tableLines[1]) ? 2 : 1;
      let html = '<table class="plain"><thead><tr>';
      for (const h of headers) {
        html += `<th>${renderInline(h)}</th>`;
      }
      html += '</tr></thead><tbody>';
      for (let r = startRow; r < tableLines.length; r++) {
        const cells = parseTableRow(tableLines[r]);
        html += '<tr>';
        for (const c of cells) {
          html += `<td>${renderInline(c)}</td>`;
        }
        html += '</tr>';
      }
      html += '</tbody></table>';
      articleParts.push(html);
    }
    continue;
  }
  if (/^\d+\.\s+/.test(trimmed)) {
    const items = [];
    while (idx < lines.length && /^\d+\.\s+/.test(lines[idx].trim())) {
      items.push(lines[idx].trim().replace(/^\d+\.\s+/, ''));
      idx++;
    }
    articleParts.push(`<ol>${items.map((it) => `<li>${renderInline(it)}</li>`).join('')}</ol>`);
    continue;
  }
  if (/^-\s+/.test(trimmed)) {
    const items = [];
    while (idx < lines.length && /^-\s+/.test(lines[idx].trim())) {
      items.push(lines[idx].trim().slice(2));
      idx++;
    }
    articleParts.push(`<ul>${items.map((it) => `<li>${renderInline(it)}</li>`).join('')}</ul>`);
    continue;
  }
  const image = /^!\[([^\]]*)\]\(([^)]+)\)$/.exec(trimmed);
  if (image) {
    articleParts.push(renderImage(image[1], image[2]));
    idx++;
    continue;
  }
  if (trimmed.startsWith('>')) {
    const quote = [];
    while (idx < lines.length && lines[idx].trim().startsWith('>')) {
      quote.push(lines[idx].trim().replace(/^>\s?/, ''));
      idx++;
    }
    let html = '';
    let list = [];
    const flush = () => {
      if (list.length > 0) html += `<ol>${list.map((it) => `<li>${renderInline(it)}</li>`).join('')}</ol>`;
      list = [];
    };
    for (const q of quote) {
      if (/^\d+\.\s+/.test(q)) {
        list.push(q.replace(/^\d+\.\s+/, ''));
        continue;
      }
      flush();
      if (q) html += `<p>${renderInline(q)}</p>`;
    }
    flush();
    articleParts.push(`<blockquote>${html}</blockquote>`);
    continue;
  }
  const paraLines = [];
  while (
    idx < lines.length &&
    lines[idx].trim() !== '' &&
    !lines[idx].trim().startsWith('#') &&
    !lines[idx].trim().startsWith('|') &&
    !/^\d+\.\s+/.test(lines[idx].trim()) &&
    !/^-\s+/.test(lines[idx].trim())
  ) {
    paraLines.push(lines[idx].trim());
    idx++;
  }
  if (paraLines.length === 0) {
    idx++;
    continue;
  }
  articleParts.push(`<p>${renderInline(paraLines.join(' '))}</p>`);
}

const svelteSource = `<!-- Auto-generated from docs/user-guide.md by scripts/build-guide.mjs at build time (static Svelte markup). -->
<script lang="ts">
${imageImports.join('\n')}

  const sectionIds = ${JSON.stringify(sections.map((s) => s.id))};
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
${sections
  .map(
    (s) => `    <a
      href="#guide"
      aria-current={activeId === '${s.id}' ? 'location' : undefined}
      onclick={(e) => {
        e.preventDefault();
        jumpToSection('${s.id}');
      }}
    >
      ${escHtml(s.title)}
    </a>`,
  )
  .join('\n')}
  </nav>
  <article>
${articleParts.map((part) => `    ${part}`).join('\n')}
  </article>
</div>
`;

writeFileSync(OUT_SVELTE, svelteSource, 'utf8');
console.log(`Generated ${OUT_SVELTE} (${sections.length} sections)`);
