(function () {
  'use strict';

  const SESSION_PW_KEY = 'subway_qc_session_pw_v2';
  const DEVICE_PW_KEY = 'subway_qc_device_pw_v2';
  const THEME_KEY = 'subway_qc_theme';
  const CHECKLIST_KEY = 'subway_qc_checklist_v2';

  const state = {
    core: null,
    guides: null,
    guidesLoading: false,
    activeTab: 'overview',
    activeRatio: '4up',
    activeDb: 'spots',
    activeDocId: 'master',
    docMode: 'rendered',
    drawerDocId: null,
    drawerMode: 'rendered',
    expandedRows: { spots: new Set(), assets: new Set(), seqs: new Set() },
    localDocs: []
  };

  /* ---------------- UTILITIES ---------------- */
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg || 'Copied';
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 1800);
  }

  function copyText(txt, msg) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(() => showToast(msg || 'Copied')).catch(() => showToast(msg || 'Copied'));
    } else {
      showToast(msg || 'Copied');
    }
  }

  function middleTruncate(str, maxLen) {
    const s = String(str || '');
    if (s.length <= maxLen) return s;
    const head = Math.ceil((maxLen - 3) * 0.55);
    const tail = maxLen - 3 - head;
    return s.slice(0, head) + '...' + s.slice(s.length - tail);
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  async function decryptVaultBundle(bundleUrl, password) {
    const res = await fetch(bundleUrl, { cache: 'no-store' });
    if (!res.ok) throw new Error('Unable to load encrypted bundle (' + res.status + ').');
    const pkg = await res.json();
    const normPw = String(password || '').trim().toLowerCase();
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(normPw),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: b64ToBytes(pkg.salt),
        iterations: pkg.iterations || 210000,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(pkg.iv) },
      aesKey,
      b64ToBytes(pkg.ciphertext)
    );
    let jsonText;
    if (pkg.compression === 'gzip') {
      if (typeof DecompressionStream === 'undefined') {
        throw new Error('This browser does not support DecompressionStream.');
      }
      const ds = new DecompressionStream('gzip');
      const stream = new Response(plainBuf).body.pipeThrough(ds);
      jsonText = await new Response(stream).text();
    } else {
      jsonText = new TextDecoder().decode(plainBuf);
    }
    return JSON.parse(jsonText);
  }

  /* ---------------- THEME ---------------- */
  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    try { localStorage.setItem(THEME_KEY, theme); } catch (e) {}
    const btn = document.getElementById('theme-toggle');
    if (btn) btn.textContent = theme === 'dark' ? '\u2600\uFE0F' : '\uD83C\uDF19';
  }

  /* ---------------- SMART LINK / DOC INTERCEPTION ---------------- */
  function findDocByNameOrPath(token) {
    const allDocs = getAllDocs();
    const clean = String(token || '').trim().replace(/^.*\//, '').toLowerCase();
    return allDocs.find(d =>
      d.filename.toLowerCase() === clean ||
      d.relPath.toLowerCase() === String(token || '').trim().toLowerCase() ||
      d.id.toLowerCase() === clean
    ) || null;
  }

  function findAssetInfo(token) {
    if (!state.core) return null;
    const t = String(token || '').trim();
    if (!t) return null;
    if (state.core.repoByRel[t]) return state.core.repoByRel[t];
    if (state.core.repoByName[t]) return state.core.repoByName[t];
    if (state.core.repoByAdId[t]) return state.core.repoByAdId[t];
    return null;
  }

  function renderSmartChip(rawToken, shortLabel) {
    const tok = String(rawToken || '').trim();
    if (!tok) return '<span style="color:var(--muted)">—</span>';

    const doc = findDocByNameOrPath(tok);
    if (doc) {
      return '<button type="button" class="chip-btn doc" data-open-doc="' + esc(doc.id) + '" title="Read ' + esc(doc.relPath) + ' in built-in viewer">&#128196; ' + esc(shortLabel || doc.filename) + '</button>';
    }

    const folderInfo = state.core && state.core.repoFolders[tok.replace(/\/+$/, '')];
    if (folderInfo) {
      return '<a class="chip-link folder" href="' + esc(folderInfo.frameUrl) + '" target="_blank" rel="noopener" title="Open ' + esc(tok) + ' on Frame.io">&#128193; ' + esc(shortLabel || tok) + ' &#8599;</a>';
    }

    const asset = findAssetInfo(tok);
    const display = shortLabel || middleTruncate(asset ? asset.filename : tok, 40);
    if (asset && asset.frameUrl) {
      return '<a class="chip-link" href="' + esc(asset.frameUrl) + '" target="_blank" rel="noopener" title="' + esc(asset.filename || tok) + ' (Frame.io)">' + esc(display) + ' &#8599;</a>';
    }
    return '<code title="' + esc(tok) + '">' + esc(display) + '</code>';
  }

  /* ---------------- MARKDOWN RENDERER (GFM) ---------------- */
  function slugify(txt) {
    return String(txt || '').toLowerCase().replace(/<[^>]+>/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'sec';
  }

  function renderInlineMd(raw) {
    let s = esc(raw);
    const codeSpans = [];
    s = s.replace(/`([^`]+)`/g, (_, code) => {
      const idx = codeSpans.length;
      const rawCode = code.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"');
      const cls = (rawCode.length > 26 || rawCode.includes('/') || rawCode.includes('_')) ? ' class="code-long"' : '';
      codeSpans.push('<code' + cls + '>' + code + '</code>');
      return '\u0000CODE' + idx + '\u0000';
    });
    s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, label, url) => {
      const cleanUrl = url.replace(/&amp;/g, '&');
      const docMatch = findDocByNameOrPath(cleanUrl) || findDocByNameOrPath(label);
      if (docMatch && !/^https?:\/\//i.test(cleanUrl)) {
        return '<a href="#doc-' + esc(docMatch.id) + '" data-open-doc="' + esc(docMatch.id) + '">' + label + '</a>';
      }
      if (/^https?:\/\//i.test(cleanUrl)) {
        return '<a href="' + esc(cleanUrl) + '" target="_blank" rel="noopener">' + label + ' &#8599;</a>';
      }
      return '<code>' + label + '</code>';
    });
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/(^|[^*])\*([^*]+)\*(?!\*)/g, '$1<em>$2</em>');
    s = s.replace(/\u0000CODE(\d+)\u0000/g, (_, idx) => codeSpans[Number(idx)]);
    return s;
  }

  function renderMarkdown(mdText) {
    const lines = String(mdText || '').replace(/\r\n/g, '\n').split('\n');
    const toc = [];
    const out = [];
    let i = 0;

    function isTableSep(line) {
      return /^\s*\|?(\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$/.test(line || '');
    }
    function splitPipeRow(line) {
      let trimmed = line.trim();
      if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
      if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
      return trimmed.split('|').map(c => c.trim());
    }

    while (i < lines.length) {
      const line = lines[i];

      if (/^\s*```/.test(line)) {
        const lang = line.trim().slice(3).trim();
        i++;
        const buf = [];
        while (i < lines.length && !/^\s*```/.test(lines[i])) {
          buf.push(lines[i]);
          i++;
        }
        i++;
        out.push('<pre><code class="lang-' + esc(lang) + '">' + esc(buf.join('\n')) + '</code></pre>');
        continue;
      }

      if (/^\s*---+\s*$/.test(line)) {
        out.push('<hr>');
        i++;
        continue;
      }

      const hMatch = line.match(/^(#{1,4})\s+(.+)$/);
      if (hMatch) {
        const level = hMatch[1].length;
        const rawText = hMatch[2].trim();
        const id = slugify(rawText) + '-' + toc.length;
        if (level >= 2 && level <= 3) {
          toc.push({ level, text: rawText.replace(/[`*]/g, ''), id });
        }
        out.push('<h' + level + ' id="' + esc(id) + '">' + renderInlineMd(rawText) + '</h' + level + '>');
        i++;
        continue;
      }

      if (line.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) {
        const headers = splitPipeRow(line);
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].includes('|') && lines[i].trim() !== '') {
          rows.push(splitPipeRow(lines[i]));
          i++;
        }
        let tbl = '<div class="md-table-wrap"><table><thead><tr>' + headers.map(h => '<th>' + renderInlineMd(h) + '</th>').join('') + '</tr></thead><tbody>';
        rows.forEach(r => {
          tbl += '<tr>' + headers.map((_, cIdx) => '<td>' + renderInlineMd(r[cIdx] || '') + '</td>').join('') + '</tr>';
        });
        tbl += '</tbody></table></div>';
        out.push(tbl);
        continue;
      }

      if (/^\s*>\s?/.test(line)) {
        const qLines = [];
        while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
          qLines.push(lines[i].replace(/^\s*>\s?/, ''));
          i++;
        }
        out.push('<blockquote>' + qLines.map(l => '<p>' + renderInlineMd(l) + '</p>').join('') + '</blockquote>');
        continue;
      }

      if (/^\s*[-*]\s+/.test(line) || /^\s*\d+\.\s+/.test(line)) {
        const isOrdered = /^\s*\d+\.\s+/.test(line);
        const tag = isOrdered ? 'ol' : 'ul';
        const items = [];
        while (i < lines.length && (/^\s*[-*]\s+/.test(lines[i]) || /^\s*\d+\.\s+/.test(lines[i]) || /^\s{2,}\S/.test(lines[i]))) {
          const cur = lines[i];
          if (/^\s*[-*]\s+/.test(cur) || /^\s*\d+\.\s+/.test(cur)) {
            items.push(cur.replace(/^\s*(?:[-*]|\d+\.)\s+/, ''));
          } else if (items.length) {
            items[items.length - 1] += ' ' + cur.trim();
          }
          i++;
        }
        out.push('<' + tag + '>' + items.map(it => '<li>' + renderInlineMd(it) + '</li>').join('') + '</' + tag + '>');
        continue;
      }

      if (line.trim() === '') {
        i++;
        continue;
      }

      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() !== '' &&
        !/^\s*(#{1,4}\s+|```|---+|>|[-*]\s+|\d+\.\s+)/.test(lines[i]) &&
        !(lines[i].includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1]))
      ) {
        pLines.push(lines[i].trim());
        i++;
      }
      out.push('<p>' + renderInlineMd(pLines.join(' ')) + '</p>');
    }

    return { html: out.join('\n'), toc };
  }

  /* ---------------- DOCS REGISTRY & DRAWER ---------------- */
  function getAllDocs() {
    const base = (state.core && state.core.docs) ? state.core.docs : [];
    return base.concat(state.localDocs);
  }

  function openDocDrawer(docId) {
    const doc = getAllDocs().find(d => d.id === docId);
    if (!doc) return;
    state.drawerDocId = docId;
    state.drawerMode = 'rendered';
    document.getElementById('drawer-doc-folder').textContent = doc.folder || 'LOCAL';
    document.getElementById('drawer-doc-title').textContent = doc.filename;
    const fio = document.getElementById('drawer-fio-link');
    if (doc.frameUrl) {
      fio.href = doc.frameUrl;
      fio.classList.remove('hidden');
    } else {
      fio.classList.add('hidden');
    }
    renderDrawerBody();
    document.getElementById('doc-drawer-backdrop').classList.remove('hidden');
  }

  function renderDrawerBody() {
    const doc = getAllDocs().find(d => d.id === state.drawerDocId);
    if (!doc) return;
    const body = document.getElementById('drawer-doc-body');
    const modeBtn = document.getElementById('drawer-mode-btn');
    modeBtn.textContent = state.drawerMode === 'rendered' ? 'Raw Source' : 'Rendered';
    if (state.drawerMode === 'raw' || doc.isPlainText) {
      body.innerHTML = '<pre class="md-raw">' + esc(doc.content) + '</pre>';
    } else {
      body.innerHTML = renderMarkdown(doc.content).html;
    }
  }

  function closeDocDrawer() {
    document.getElementById('doc-drawer-backdrop').classList.add('hidden');
  }

  /* ---------------- TAB 1: OVERVIEW ---------------- */
  function renderOverview() {
    const c = state.core;
    const el = document.getElementById('panel-overview');

    const rulesHtml = `
      <div class="section-head" style="margin-top:26px;">
        <div>
          <h2>Golden Rules — 30-Second Reference</h2>
          <p>The four specs checked on every Subway spot before export or upload.</p>
        </div>
      </div>
      <div class="grid-4" style="margin-bottom:8px;">
        <div class="rule-card">
          <span class="rule-kicker">1. Slating &amp; Routing</span>
          <div class="rule-value">YSHZ* Only &rarr; Extreme Reach</div>
          <div class="rule-desc"><strong>Only</strong> <code>YSHZ*</code> 16x9 Broadcast Linear masters get an Ad-ID slate (<code>528f</code>, <code>-24 LKFS</code>). Digital/Social <code>SUBWTD*</code> ship <strong>unslated</strong> (<code>360f</code>, <code>-14 LKFS</code>) + <code>GENERIC_*</code> <code>528f</code> NFA slates.</div>
        </div>
        <div class="rule-card gold">
          <span class="rule-kicker">2. Cross-Ratio Endcard Parity</span>
          <div class="rule-value">83.7% &bull; 77.6% &bull; 65.6%</div>
          <div class="rule-desc">Consistent across <strong>Flame &amp; Premiere</strong>: <code>withoutR</code> optical center at Pos <code>(0.500, 0.340)</code> (<code>&reg;</code> visible, excluded from centering math).</div>
          <div class="metric-row">
            <span class="pill-tag green">16x9: 83.7%</span>
            <span class="pill-tag green">4x5: 77.6%</span>
            <span class="pill-tag green">9x16: 77.6%</span>
            <span class="pill-tag green">1x1: 65.6%</span>
          </div>
        </div>
        <div class="rule-card">
          <span class="rule-kicker">3. Premiere Captions</span>
          <div class="rule-value">Proxima Nova Bold 64pt</div>
          <div class="rule-desc">White <code>#FFFFFF</code> + <strong>4.0px Outer Black</strong> stroke (Monotype). <code>16x9</code> sits at Lower-Third (<code>78.5% Y</code>); Social sits at <strong>Top 10% Y</strong>. Mute Caption track on Clean exports!</div>
        </div>
        <div class="rule-card gold">
          <span class="rule-kicker">4. Timecode &amp; Export Window</span>
          <div class="rule-value">Start 00:59:53:00 &bull; Pic 01:00:00:00</div>
          <div class="rule-desc">Slated timelines start at <code>00:59:53:00</code> (5s slate + 2-pop @ <code>00:59:58:00</code> + 2s black) so picture starts at <code>01:00:00:00</code>. Export unslated <code>360f</code> (:15) <code>01:00:00:00 &ndash; 01:00:15:00</code> (slated <code>528f</code>: <code>00:59:53:00 &ndash; 01:00:15:00</code>).</div>
        </div>
      </div>
    `;

    const portalsHtml = `
      <div class="section-head">
        <div>
          <h2>Campaign Portals &amp; Broadcast Ad-IDs</h2>
          <p>Quick-launch links, passwords, and Extreme Reach master IDs across all active waves.</p>
        </div>
      </div>
      <div class="grid-4" style="margin-bottom:24px;">
        ${c.portals.map(p => `
          <div class="portal-card">
            <div>
              <span class="pill-tag ${p.badgeClass || 'green'}">${esc(p.tag)}</span>
              <h3 style="margin-top:8px;">${esc(p.name)}</h3>
              <div class="portal-meta">${esc(p.jobCode)}</div>
              <div style="font-size:12.5px;margin-top:8px;color:var(--text-secondary);"><strong>Masters:</strong> ${esc(p.masters)}</div>
            </div>
            <div class="portal-foot">
              <button type="button" class="btn-ghost btn-sm" data-copy="${esc(p.password)}" data-copy-msg="Copied ${esc(p.name)} password">Copy PW: <code>${esc(p.password)}</code></button>
              <a class="btn-primary btn-sm" href="${esc(p.url)}" target="_blank" rel="noopener">Open &#8599;</a>
            </div>
          </div>
        `).join('')}
      </div>
    `;

    const foldersHtml = `
      <div class="card">
        <div class="section-head">
          <div>
            <h2>Repository Map (<code>00</code>&ndash;<code>09</code>)</h2>
            <p>Click any <code>.md</code> / <code>.txt</code> badge to read formatted SOPs right here, or open the Frame.io folder.</p>
          </div>
        </div>
        <div class="grid-2">
          ${c.folderCards.map(fc => `
            <div class="folder-card">
              <div class="folder-card-head">
                <span class="folder-card-title">${esc(fc.folder)}</span>
                ${fc.frameUrl ? `<a class="chip-link folder" href="${esc(fc.frameUrl)}" target="_blank" rel="noopener">Open Folder &#8599;</a>` : ''}
              </div>
              <div class="folder-card-desc">${esc(fc.purpose)}</div>
              <div class="folder-card-links">
                ${(fc.highlights || []).map(h => renderSmartChip(h.token, h.label)).join('')}
              </div>
            </div>
          `).join('')}
        </div>
      </div>
    `;

    const swatchesHtml = c.swatches.map(s => `
      <div class="swatch" data-copy="${esc(s.hex)}" data-copy-msg="Copied ${esc(s.hex)}">
        <div class="swatch-bar" style="background:${esc(s.hex)};"></div>
        <div class="swatch-meta">
          <strong>${esc(s.name)}</strong>
          <div><code>${esc(s.hex)}</code> &bull; ${esc(s.rgb)}</div>
          <div style="color:var(--muted);">${esc(s.note)}</div>
        </div>
      </div>
    `).join('');

    const legalHtml = c.legalTemplates.map(l => `
      <div class="copy-box">
        <div><strong>${esc(l.label)}:</strong> ${esc(l.text)}</div>
        <button type="button" class="btn-ghost btn-sm" data-copy="${esc(l.text)}" data-copy-msg="Copied ${esc(l.label)}">Copy</button>
      </div>
    `).join('');

    const animSheetsHtml = renderAnimContactSheets();

    el.innerHTML = `
      ${portalsHtml}
      ${foldersHtml}
      <details class="accordion">
        <summary>Official Subway Brand Color Palette (Click Any Swatch to Copy HEX)</summary>
        <div class="accordion-body"><div class="swatch-grid">${swatchesHtml}</div></div>
      </details>
      <details class="accordion">
        <summary>Verbatim Legal Copy Templates (One-Click Copy for GM &amp; HM)</summary>
        <div class="accordion-body">${legalHtml}</div>
      </details>
      <details class="accordion" id="acc-anim-sheets">
        <summary>Visual Index of All 38 ProRes 4444 Animations (Contact Sheets)</summary>
        <div class="accordion-body" id="anim-sheets-body">${animSheetsHtml}</div>
      </details>
      ${rulesHtml}
    `;
  }

  function renderAnimContactSheets() {
    if (!state.guides) {
      return '<p style="color:var(--muted);margin:0;">Loading visual contact sheets...</p>';
    }
    const g = state.guides.images;
    const fio1 = (state.core.repoByName['Animation_Library_Visual_Index_1.jpg'] || {}).frameUrl || '#';
    const fio2 = (state.core.repoByName['Animation_Library_Visual_Index_2.jpg'] || {}).frameUrl || '#';
    return `
      <div class="grid-2">
        <div class="guide-figure">
          <img src="${g.anim_index_1}" data-lightbox="anim_index_1" data-fio="${esc(fio1)}" data-cap="Animations 00–18: Endcards, FrontCard Wipes, HHN Supers, Breaded Chicken, 4U8, $7 Footlong" alt="Animation Index 1">
          <div class="guide-caption">
            <span><strong>Animations 00&ndash;18:</strong> Endcards, FrontCard Wipes, HHN, 4U8, $7</span>
            <a class="chip-link" href="${esc(fio1)}" target="_blank" rel="noopener">Frame.io &#8599;</a>
          </div>
        </div>
        <div class="guide-figure">
          <img src="${g.anim_index_2}" data-lightbox="anim_index_2" data-fio="${esc(fio2)}" data-cap="Animations 19–37: $6.99 Masters, BUILD_4for699, BOGO Builds, Chicken Enchilada, Protein Bugs" alt="Animation Index 2">
          <div class="guide-caption">
            <span><strong>Animations 19&ndash;37:</strong> $6.99, BOGO, FCE, Protein Bugs</span>
            <a class="chip-link" href="${esc(fio2)}" target="_blank" rel="noopener">Frame.io &#8599;</a>
          </div>
        </div>
      </div>
    `;
  }

  /* ---------------- TAB 2: RATIO PLACEMENT & GUIDES ---------------- */
  function renderRatios() {
    const el = document.getElementById('panel-ratios');
    const c = state.core;
    const rKey = state.activeRatio;
    const spec = c.ratioSpecs[rKey];

    const pills = [
      { id: '4up', label: 'Compare All (4-Up Boards)' },
      { id: '16x9', label: '16x9 Master (1920×1080)' },
      { id: '4x5', label: '4x5 Feed (1080×1350)' },
      { id: '9x16', label: '9x16 Vertical (1080×1920)' },
      { id: '1x1', label: '1x1 Square (1080×1080)' }
    ];

    let guidesHtml = '';
    if (!state.guides) {
      guidesHtml = '<div class="card" style="text-align:center;color:var(--muted);">Decrypting annotated placement boards...</div>';
    } else {
      const imgs = state.guides.images;
      const boards = c.ratioBoards[rKey] || [];
      const gridClass = boards.length >= 3 ? 'grid-3' : (boards.length === 2 ? 'grid-2' : 'grid-2');
      guidesHtml = '<div class="' + (rKey === '4up' ? 'grid-2' : gridClass) + '">' +
        boards.map(b => {
          const fio = (c.repoByName[b.filename] || {}).frameUrl || '#';
          return `
            <div class="guide-figure">
              <img src="${imgs[b.imgKey]}" data-lightbox="${esc(b.imgKey)}" data-fio="${esc(fio)}" data-cap="${esc(b.caption)}" alt="${esc(b.title)}">
              <div class="guide-caption">
                <span><strong>${esc(b.title)}</strong> &mdash; ${esc(b.caption)}</span>
                <a class="chip-link" href="${esc(fio)}" target="_blank" rel="noopener">Frame.io &#8599;</a>
              </div>
            </div>
          `;
        }).join('') +
        '</div>';
    }

    el.innerHTML = `
      <div class="card">
        <div class="section-head">
          <div>
            <h2>Ratio Placement &amp; Visual Guides</h2>
            <p>Universal visual landing targets across <strong>Autodesk Flame</strong> and <strong>Premiere Pro</strong> &mdash; whether social cutdowns (<code>4x5</code>, <code>9x16</code>, <code>1x1</code>) render from Flame or reframe in Premiere, verify identical frame proportions and safe zones.</p>
          </div>
          ${renderSmartChip('08_QC_PLACEMENT_GUIDES', '08_QC_PLACEMENT_GUIDES/')}
        </div>

        <div class="ratio-pills">
          ${pills.map(p => `<button type="button" class="ratio-pill ${p.id === rKey ? 'active' : ''}" data-ratio="${p.id}">${esc(p.label)}</button>`).join('')}
        </div>

        ${spec ? `
          <div class="spec-strip">
            <div class="spec-strip-item"><div class="lbl">Sequence Size</div><div class="val">${esc(spec.size)}</div><div class="sub">${esc(spec.role)}</div></div>
            <div class="spec-strip-item"><div class="lbl">Endcard Scale &amp; Pos</div><div class="val">${esc(spec.endcard)}</div><div class="sub">${esc(spec.endcardBox)}</div></div>
            <div class="spec-strip-item"><div class="lbl">Captions (64pt Bold)</div><div class="val">${esc(spec.captions)}</div><div class="sub">${esc(spec.captionsClearance)}</div></div>
            <div class="spec-strip-item"><div class="lbl">Offer Super Scale</div><div class="val">${esc(spec.offer)}</div><div class="sub">${esc(spec.offerNote)}</div></div>
            <div class="spec-strip-item"><div class="lbl">Legal Disclaimer Band</div><div class="val">${esc(spec.legal)}</div><div class="sub">${esc(spec.legalNote)}</div></div>
          </div>
        ` : ''}

        ${guidesHtml}
      </div>

      <div class="card">
        <div class="section-head">
          <div>
            <h2>Premiere Pro Coordinate &amp; Scaling Cheat Sheet</h2>
            <p>Side-by-side reference across all 4 delivery ratios.</p>
          </div>
        </div>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th>Ratio</th>
                <th>Size</th>
                <th>Endcard Scale &amp; Pos</th>
                <th>Captions (64pt Bold)</th>
                <th>Offer Animation Scale</th>
                <th>Legal Band</th>
              </tr>
            </thead>
            <tbody>
              ${['16x9', '4x5', '9x16', '1x1'].map(k => {
                const s = c.ratioSpecs[k];
                return `
                  <tr>
                    <td><strong>${esc(k)}</strong></td>
                    <td><code>${esc(s.size)}</code></td>
                    <td><strong>${esc(s.endcard)}</strong><br><span style="color:var(--muted);font-size:12px;">${esc(s.endcardBox)}</span></td>
                    <td>${esc(s.captions)}<br><span style="color:var(--muted);font-size:12px;">${esc(s.captionsClearance)}</span></td>
                    <td>${esc(s.offer)}<br><span style="color:var(--muted);font-size:12px;">${esc(s.offerNote)}</span></td>
                    <td>${esc(s.legal)}<br><span style="color:var(--muted);font-size:12px;">${esc(s.legalNote)}</span></td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  /* ---------------- TAB 3: FINISHING, SLATES & QC ---------------- */
  function loadChecklistState() {
    try {
      return JSON.parse(localStorage.getItem(CHECKLIST_KEY) || '{}');
    } catch (e) {
      return {};
    }
  }

  function saveChecklistState(obj) {
    try { localStorage.setItem(CHECKLIST_KEY, JSON.stringify(obj)); } catch (e) {}
  }

  function renderFinishing() {
    const el = document.getElementById('panel-finishing');
    const c = state.core;
    const saved = loadChecklistState();
    const total = c.checklist.length;
    const checkedCount = c.checklist.filter(item => !!saved[item.id]).length;
    const pct = total ? Math.round((checkedCount / total) * 100) : 0;

    const groups = [];
    const byGroup = {};
    c.checklist.forEach(item => {
      if (!byGroup[item.group]) {
        byGroup[item.group] = [];
        groups.push(item.group);
      }
      byGroup[item.group].push(item);
    });

    const boardImg = state.guides ? state.guides.images.finishing_slates_board : '';
    const boardFio = (c.repoByName['FINISHING_AND_SLATES_REFERENCE.png'] || {}).frameUrl || '#';

    const ratioKeys = ['16x9', '4x5', '9x16', '1x1'];
    el.innerHTML = `
      <div class="card">
        <div class="section-head">
          <div>
            <h2>End-to-End Finishing, Social Ratios &amp; Slating Pipeline</h2>
            <p>Social resizes (<code>4x5</code>, <code>9x16</code>, <code>1x1</code>) may come directly out of <strong>Autodesk Flame</strong> or <strong>Premiere Pro</strong> &mdash; the #1 QC priority is 1:1 visual &amp; technical consistency across every ratio.</p>
          </div>
        </div>
        <div class="grid-4" style="margin-bottom:20px;">
          <div class="rule-card">
            <span class="rule-kicker">Stage 1 &bull; Autodesk Flame</span>
            <div class="rule-value">16x9 + Full-Gate + Flame Socials</div>
            <div class="rule-desc">Flame outputs graded/cleaned <code>16x9</code> ProRes 422 HQ (<code>-24 LKFS</code>), full-gate source-res generics (<code>8192&times;5464</code> / <code>6144&times;4098</code>), <strong>and/or direct Flame-finished <code>4x5</code>, <code>9x16</code>, and <code>1x1</code> social resizes</strong>.</div>
          </div>
          <div class="rule-card gold">
            <span class="rule-kicker">Stage 2 &bull; Social Ratios (4x5 &bull; 9x16 &bull; 1x1)</span>
            <div class="rule-value">Flame &harr; Premiere Consistency</div>
            <div class="rule-desc">Whether cutdowns render from <strong>Flame or Premiere</strong>, every ratio must match 1:1: locked Endcard &amp; Offer frame proportions, <strong>Top 10%</strong> captions (<code>64pt</code> bold / <code>4px</code> stroke), <code>9x16</code> bottom <code>243px</code> UI clearance, and <code>-14 LKFS</code>.</div>
          </div>
          <div class="rule-card">
            <span class="rule-kicker">Stage 3 &bull; Broadcast Linear</span>
            <div class="rule-value">ONLY YSHZ* &rarr; Extreme Reach</div>
            <div class="rule-desc">Only <code>YSHZ*</code> <code>16x9</code> broadcast masters get an Ad-ID slate (no <code>NFA</code> badge, red Flame icon, <code>528f</code> @ TC <code>00:59:53:00</code> &rarr; <code>01:00:00:00</code> FFOP, <code>-24 LKFS</code>).</div>
          </div>
          <div class="rule-card gold">
            <span class="rule-kicker">Stage 4 &bull; Client Deliverables Portals</span>
            <div class="rule-value">Unslated 360f + NFA Generics</div>
            <div class="rule-desc">Digital/Social <code>SUBWTD*</code> ship <strong>unslated</strong> (<code>360f</code> picture <code>01:00:00:00&ndash;01:00:15:00</code>, <code>-14 LKFS</code>) alongside <code>528f</code> <strong>Slated Generics</strong> (<code>ID: GENERIC</code> + yellow <code>NFA</code> across all 4 ratios).</div>
          </div>
        </div>

        <div class="section-head" style="margin-top:8px;">
          <div>
            <h3 style="margin:0;font-size:16px;">Cross-Ratio Consistency Matrix (Flame &harr; Premiere Parity)</h3>
            <p>Check identical visual &amp; safe-zone targets across all 4 ratios regardless of whether a resize finished in Flame or Premiere.</p>
          </div>
          <button type="button" class="btn-ghost btn-sm" data-jump-tab="ratios">Open Annotated Visual Guides &rarr;</button>
        </div>
        <div class="table-scroll" style="margin-bottom:20px;">
          <table class="data-table">
            <thead>
              <tr>
                <th>Ratio</th>
                <th>Resolution</th>
                <th>Endcard Visual Target (withoutR)</th>
                <th>Offer Super Consistency</th>
                <th>Caption Anchor (64pt Bold)</th>
                <th>Legal &amp; Loudness</th>
              </tr>
            </thead>
            <tbody>
              ${ratioKeys.map(k => {
                const s = c.ratioSpecs[k];
                const audio = k === '16x9' ? 'Linear -24 / Digital -14 LKFS' : 'Digital/Social -14 LKFS';
                return `
                  <tr>
                    <td><strong>${esc(k)}</strong></td>
                    <td><code>${esc(s.size)}</code></td>
                    <td><strong>${esc(s.endcardBox)}</strong><br><span style="color:var(--muted);font-size:12px;">Premiere eq: ${esc(s.endcard)}</span></td>
                    <td><strong>${esc(s.offer)}</strong><br><span style="color:var(--muted);font-size:12px;">${esc(s.offerNote)}</span></td>
                    <td>${esc(s.captions)}<br><span style="color:var(--muted);font-size:12px;">${esc(s.captionsClearance)}</span></td>
                    <td>${esc(s.legal)}<br><span style="color:var(--muted);font-size:12px;">${esc(audio)}</span></td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
        ${boardImg ? `
          <div class="guide-figure">
            <img src="${boardImg}" data-lightbox="finishing_slates_board" data-fio="${esc(boardFio)}" data-cap="Verified Broadcast vs. NFA Generic Slates & Premiere Timeline Anatomy" alt="Finishing and Slates Reference Board">
            <div class="guide-caption">
              <span><strong>Verified SuperJoy Broadcast vs. NFA Generic Slates</strong> (click to zoom full 2400&times;1580 board)</span>
              <a class="chip-link" href="${esc(boardFio)}" target="_blank" rel="noopener">Frame.io &#8599;</a>
            </div>
          </div>
        ` : ''}
      </div>

      <div class="card">
        <div class="section-head">
          <div>
            <h2>Interactive Pre-Ship QC Checklist</h2>
            <p><strong id="qc-counter">${checkedCount} of ${total} Verified</strong> (${pct}%) &mdash; Saved automatically in this browser.</p>
          </div>
          <button type="button" id="qc-reset-btn" class="btn-ghost btn-sm">Reset Checklist</button>
        </div>
        <div class="qc-progress-bar"><div class="qc-progress-fill" style="width:${pct}%"></div></div>
        ${groups.map(g => `
          <div class="qc-group-title">${esc(g)}</div>
          ${byGroup[g].map(item => `
            <label class="qc-item ${saved[item.id] ? 'checked' : ''}">
              <input type="checkbox" data-qc-id="${esc(item.id)}" ${saved[item.id] ? 'checked' : ''}>
              <span><strong>${esc(item.title)}:</strong> ${esc(item.detail)}</span>
            </label>
          `).join('')}
        `).join('')}
      </div>

      <div class="card">
        <div class="section-head">
          <div>
            <h2>Photoshop Stop-Motion Sub-Masking (v3.1 Zero-Admin Suite)</h2>
            <p>Unified <code>StopMotionSubjectTracker.jsx</code> &amp; <code>SelectSubjectAllFrames.jsx</code> &mdash; runs directly via <code>File &gt; Scripts &gt; Browse...</code> with no Terminal or admin rights.</p>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button type="button" class="btn-primary btn-sm" data-open-doc="photoshop">Read v3.1 SOP</button>
            <button type="button" class="btn-ghost btn-sm" data-open-doc="howtouse">Read Quick-Start Card</button>
            ${renderSmartChip('07_PHOTOSHOP_SUB_MASKING/StopMotion_Subject_Tracker.zip', 'Download .zip (Frame.io)')}
          </div>
        </div>
        <div class="grid-3">
          <div class="portal-card">
            <div><span class="pill-tag green">Mode 1</span><h3 style="margin-top:6px;">Folder of Images</h3><div class="portal-meta">Batches single folders or parent folders with shot subfolders into <code>PNG_Masked/*.png</code> &amp; 32-bit RLE <code>TGA_Mattes/*_matte.tga</code>.</div></div>
          </div>
          <div class="portal-card">
            <div><span class="pill-tag green">Mode 2</span><h3 style="margin-top:6px;">All Open Files in Photoshop</h3><div class="portal-meta">Non-destructively masks every open document tab (keeping original tabs open in RGB) with optional PNG/TGA export.</div></div>
          </div>
          <div class="portal-card">
            <div><span class="pill-tag green">Mode 3</span><h3 style="margin-top:6px;">Active Layered PSD</h3><div class="portal-meta">Solos &amp; masks every unlocked layer in a Frame Animation PSD (preserving timeline visibility) with optional PNG/TGA export.</div></div>
          </div>
        </div>
      </div>
    `;
  }

  /* ---------------- TAB 4: DOCS & SOPS (MARKDOWN VIEWER) ---------------- */
  function renderDocsTab() {
    const el = document.getElementById('panel-docs');
    const docs = getAllDocs();
    const doc = docs.find(d => d.id === state.activeDocId) || docs[0];
    if (!doc) return;

    const rendered = doc.isPlainText
      ? { html: '<pre class="md-raw">' + esc(doc.content) + '</pre>', toc: [] }
      : renderMarkdown(doc.content);

    el.innerHTML = `
      <div class="docs-layout">
        <aside class="docs-sidebar">
          <div style="font-size:11px;font-weight:800;text-transform:uppercase;letter-spacing:0.6px;color:var(--muted);margin-bottom:10px;">
            Repository Docs (${docs.length})
          </div>
          ${docs.map(d => `
            <button type="button" class="doc-nav-item ${d.id === doc.id ? 'active' : ''}" data-select-doc="${esc(d.id)}">
              <span class="doc-nav-title">&#128196; ${esc(d.filename)}</span>
              <span class="doc-nav-meta">${esc(d.folder || 'Local File')} &bull; ${esc(d.summary)}</span>
            </button>
          `).join('')}

          <div id="md-drop-zone" class="drop-zone" tabindex="0">
            <strong>+ Open or Drop Local .md / .txt</strong><br>
            <span>Render any downloaded Frame.io Markdown file here</span>
            <input type="file" id="md-file-input" accept=".md,.markdown,.txt" class="hidden">
          </div>
        </aside>

        <section class="docs-reader">
          <div class="docs-toolbar">
            <div>
              <span class="pill-tag green">${esc(doc.folder || 'LOCAL')}</span>
              <strong style="margin-left:8px;font-size:15px;">${esc(doc.filename)}</strong>
            </div>
            <div class="docs-toolbar-actions">
              ${!doc.isPlainText ? `<button type="button" id="doc-mode-toggle" class="btn-ghost btn-sm">${state.docMode === 'rendered' ? 'Raw Source' : 'Rendered'}</button>` : ''}
              <button type="button" id="doc-copy-md" class="btn-ghost btn-sm">Copy Markdown</button>
              <button type="button" id="doc-print" class="btn-ghost btn-sm">Print / PDF</button>
              ${doc.frameUrl ? `<a class="btn-ghost btn-sm" href="${esc(doc.frameUrl)}" target="_blank" rel="noopener">Frame.io &#8599;</a>` : ''}
            </div>
          </div>

          <div class="docs-body-wrap">
            ${(rendered.toc.length && state.docMode === 'rendered') ? `
              <nav class="docs-toc-bar" aria-label="On this page">
                <strong>Jump to:</strong>
                ${rendered.toc.map(h => `<a href="#${esc(h.id)}" data-scroll-id="${esc(h.id)}">${esc(h.text)}</a>`).join('')}
              </nav>
            ` : ''}
            <article class="md-prose">
              ${(state.docMode === 'raw' && !doc.isPlainText)
                ? '<pre class="md-raw">' + esc(doc.content) + '</pre>'
                : rendered.html}
            </article>
          </div>
        </section>
      </div>
    `;

    const dz = document.getElementById('md-drop-zone');
    const fi = document.getElementById('md-file-input');
    if (dz && fi) {
      dz.addEventListener('click', () => fi.click());
      dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('dragover'); });
      dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
      dz.addEventListener('drop', e => {
        e.preventDefault();
        dz.classList.remove('dragover');
        if (e.dataTransfer && e.dataTransfer.files[0]) loadLocalDocFile(e.dataTransfer.files[0]);
      });
      fi.addEventListener('change', e => {
        if (e.target.files && e.target.files[0]) loadLocalDocFile(e.target.files[0]);
      });
    }
  }

  function loadLocalDocFile(file) {
    const reader = new FileReader();
    reader.onload = () => {
      const id = 'local-' + Date.now();
      state.localDocs.push({
        id,
        filename: file.name,
        relPath: file.name,
        folder: 'LOCAL UPLOAD',
        summary: Math.round(file.size / 1024) + ' KB local file',
        isPlainText: /\.txt$/i.test(file.name),
        content: String(reader.result || '')
      });
      state.activeDocId = id;
      state.docMode = 'rendered';
      renderDocsTab();
      showToast('Loaded ' + file.name);
    };
    reader.readAsText(file);
  }

  /* ---------------- TAB 5: DATABASES ---------------- */
  function renderDatabases() {
    const el = document.getElementById('panel-databases');
    const c = state.core;
    const db = state.activeDb;

    el.innerHTML = `
      <div class="card">
        <div class="subtab-bar">
          <div class="segmented" role="tablist">
            <button type="button" class="${db === 'spots' ? 'active' : ''}" data-db="spots">Shipped Spots (${c.relData.length})</button>
            <button type="button" class="${db === 'assets' ? 'active' : ''}" data-db="assets">Master Asset Catalog (${c.catData.length})</button>
            <button type="button" class="${db === 'seqs' ? 'active' : ''}" data-db="seqs">Premiere Timelines (${c.seqData.length})</button>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button type="button" id="db-toggle-all" class="btn-ghost btn-sm">Expand / Collapse Visible</button>
            <button type="button" id="db-export-csv" class="btn-ghost btn-sm">Export Filtered CSV</button>
          </div>
        </div>
        <div id="db-filters" class="filter-bar"></div>
        <div id="db-table-container" class="table-scroll"></div>
      </div>
    `;
    renderDbFiltersAndRows();
  }

  function getFilteredDbRows() {
    const c = state.core;
    const q = (document.getElementById('db-q')?.value || '').trim().toLowerCase();
    const f1 = document.getElementById('db-f1')?.value || '';
    const f2 = document.getElementById('db-f2')?.value || '';
    const f3 = document.getElementById('db-f3')?.value || '';

    if (state.activeDb === 'spots') {
      return c.relData.filter(r => {
        if (f1 && r.Campaign !== f1) return false;
        if (f2 && r.Aspect_Ratio !== f2) return false;
        if (f3 && r.Market !== f3) return false;
        if (q && !JSON.stringify(r).toLowerCase().includes(q)) return false;
        return true;
      });
    }
    if (state.activeDb === 'assets') {
      return c.catData.filter(r => {
        if (f1 && r.Category !== f1) return false;
        if (f2 && r.Extension !== f2) return false;
        if (q && !JSON.stringify(r).toLowerCase().includes(q)) return false;
        return true;
      });
    }
    return c.seqData.filter(r => {
      if (f1 && r.Campaign !== f1) return false;
      if (f2 && !r.Sequence_Category.includes(f2)) return false;
      if (f3 && r.Aspect_Ratio !== f3) return false;
      if (q && !JSON.stringify(r).toLowerCase().includes(q)) return false;
      return true;
    });
  }

  function renderDbFiltersAndRows() {
    const fEl = document.getElementById('db-filters');
    if (!fEl) return;

    if (state.activeDb === 'spots') {
      fEl.innerHTML = `
        <input type="search" id="db-q" placeholder="Filter by Ad-ID, filename, graphic MOV, channel...">
        <select id="db-f1"><option value="">All Campaigns (3)</option><option value="4for699">4for699</option><option value="BOGO">BOGO</option><option value="Chicken Enchilada">Chicken Enchilada</option></select>
        <select id="db-f2"><option value="">All Ratios</option><option value="16x9">16x9</option><option value="4x5">4x5</option><option value="9x16">9x16</option><option value="1x1">1x1</option></select>
        <select id="db-f3"><option value="">GM + HM</option><option value="GM">GM (English)</option><option value="HM">HM (Spanish)</option></select>
      `;
    } else if (state.activeDb === 'assets') {
      const folders = [...new Set(state.core.catData.map(r => r.Category))];
      const exts = [...new Set(state.core.catData.map(r => r.Extension))];
      fEl.innerHTML = `
        <input type="search" id="db-q" placeholder="Filter by filename, codec, alpha bbox, upstream source...">
        <select id="db-f1"><option value="">All Folders (00–09)</option>${folders.map(f => `<option value="${esc(f)}">${esc(f)}</option>`).join('')}</select>
        <select id="db-f2"><option value="">All File Types</option>${exts.map(x => `<option value="${esc(x)}">${esc(x)}</option>`).join('')}</select>
      `;
    } else {
      fEl.innerHTML = `
        <input type="search" id="db-q" placeholder="Filter by sequence name, Ad-ID, Flame source, legal PSD...">
        <select id="db-f1"><option value="">All Campaigns</option><option value="4for699">4for699</option><option value="BOGO">BOGO</option><option value="Chicken Enchilada">Chicken Enchilada</option><option value="Shared Utility">Shared Utility</option></select>
        <select id="db-f2"><option value="">All Roles</option><option value="Paid Social">Paid Social</option><option value="Slated Generic">Slated Generics (NFA)</option><option value="V2 Revision">YouTube OLV V2</option><option value="Linear 16x9">Linear 16x9</option><option value="Nested">Full-Gate Nests</option></select>
        <select id="db-f3"><option value="">All Ratios</option><option value="16x9">16x9</option><option value="4x5">4x5</option><option value="9x16">9x16</option><option value="1x1">1x1</option><option value="3x2 Full-Gate">Full-Gate</option></select>
      `;
    }

    fEl.querySelectorAll('input, select').forEach(ctrl => {
      ctrl.addEventListener('input', renderDbTableOnly);
      ctrl.addEventListener('change', renderDbTableOnly);
    });
    renderDbTableOnly();
  }

  function renderDbTableOnly() {
    const container = document.getElementById('db-table-container');
    if (!container) return;
    const rows = getFilteredDbRows();
    const expSet = state.expandedRows[state.activeDb];

    if (state.activeDb === 'spots') {
      container.innerHTML = `
        <table class="data-table">
          <thead>
            <tr><th>Ad-ID (Frame.io)</th><th>Campaign</th><th>Ratio</th><th>Market / Version</th><th>Channel &amp; Loudness</th><th>Details</th></tr>
          </thead>
          <tbody>
            ${rows.map((r, i) => {
              const key = r.Ad_ID + '-' + i;
              const isOpen = expSet.has(key);
              return `
                <tr>
                  <td>${renderSmartChip(r.Relative_Path, r.Ad_ID)}</td>
                  <td><strong>${esc(r.Campaign)}</strong></td>
                  <td><code>${esc(r.Aspect_Ratio)}</code> <span style="color:var(--muted);font-size:12px;">${esc(r.Resolution)}</span></td>
                  <td><span class="pill-tag ${r.Market === 'GM' ? 'blue' : 'yellow'}">${esc(r.Market)}</span> ${esc(r.Version_Type)}</td>
                  <td>${esc(r.Delivery_Channel)}<br><span style="color:var(--muted);font-size:12px;">${esc(r.Audio_Loudness_Spec)}</span></td>
                  <td><button type="button" class="btn-ghost btn-sm" data-expand-key="${esc(key)}">${isOpen ? 'Hide &#9652;' : 'Details &#9662;'}</button></td>
                </tr>
                ${isOpen ? `
                  <tr class="detail-row"><td colspan="6"><div class="detail-grid">
                    <div class="detail-kv"><div class="dk">Broadcast Master</div><div class="dv">${renderSmartChip(r.Broadcast_Master_Ad_ID)}</div></div>
                    <div class="detail-kv"><div class="dk">16x9 Ref / Pair</div><div class="dv">${renderSmartChip(r.Master_16x9_Ad_ID)} &bull; ${renderSmartChip(r.Clean_Subtitle_Pair_Ad_ID)}</div></div>
                    <div class="detail-kv"><div class="dk">.prproj Sequence</div><div class="dv"><code>${esc(r.Correlated_Prproj_Sequence)}</code></div></div>
                    <div class="detail-kv"><div class="dk">Offer MOV &amp; Scale</div><div class="dv">${renderSmartChip(r.Offer_Super_MOV)}<br><span style="color:var(--muted);">${esc(r.Offer_Super_Scale)}</span></div></div>
                    <div class="detail-kv"><div class="dk">Endcard MOV &amp; Scale</div><div class="dv">${renderSmartChip(r.Endcard_MOV)}<br><span style="color:var(--muted);">${esc(r.Endcard_Scale)}</span></div></div>
                    <div class="detail-kv"><div class="dk">Deliverables Portal</div><div class="dv"><a class="chip-link" href="${esc(r.Deliverables_Portal_URL)}" target="_blank" rel="noopener">${esc(r.Deliverables_Portal_Package)} &#8599;</a></div></div>
                  </div></td></tr>
                ` : ''}
              `;
            }).join('')}
          </tbody>
        </table>
      `;
    } else if (state.activeDb === 'assets') {
      container.innerHTML = `
        <table class="data-table">
          <thead>
            <tr><th>Asset (Smart Open)</th><th>Folder</th><th>Campaign</th><th>Spec / Size</th><th>Details</th></tr>
          </thead>
          <tbody>
            ${rows.map((r, i) => {
              const key = r.Relative_Path + '-' + i;
              const isOpen = expSet.has(key);
              return `
                <tr>
                  <td>${renderSmartChip(r.Relative_Path, middleTruncate(r.Filename, 44))}</td>
                  <td>${renderSmartChip(r.Category, r.Category)}</td>
                  <td>${esc(r.Campaign_Family)}</td>
                  <td><code>${esc(r.Aspect_Ratio || r.Extension)}</code> ${r.Resolution ? esc(r.Resolution) + ' ' : ''}<span style="color:var(--muted);">(${esc(r.Size_MB)} MB)</span></td>
                  <td><button type="button" class="btn-ghost btn-sm" data-expand-key="${esc(key)}">${isOpen ? 'Hide &#9652;' : 'Details &#9662;'}</button></td>
                </tr>
                ${isOpen ? `
                  <tr class="detail-row"><td colspan="5"><div class="detail-grid">
                    <div class="detail-kv"><div class="dk">Full Relative Path</div><div class="dv"><code>${esc(r.Relative_Path)}</code></div></div>
                    <div class="detail-kv"><div class="dk">Codec / Alpha / FPS</div><div class="dv">${esc(r.Codec_Profile || '—')} ${r.Pixel_Format_Alpha ? '• ' + esc(r.Pixel_Format_Alpha) : ''} ${r.FPS ? '• ' + esc(r.FPS) + ' fps' : ''}</div></div>
                    <div class="detail-kv"><div class="dk">Alpha Content BBox</div><div class="dv">${esc(r.Alpha_Content_BBox || '—')}</div></div>
                    <div class="detail-kv"><div class="dk">Upstream Source</div><div class="dv">${esc(r.Upstream_Source || '—')}</div></div>
                    <div class="detail-kv"><div class="dk">Downstream Relations</div><div class="dv">${esc(r.Downstream_Relations || '—')}</div></div>
                  </div></td></tr>
                ` : ''}
              `;
            }).join('')}
          </tbody>
        </table>
      `;
    } else {
      container.innerHTML = `
        <table class="data-table">
          <thead>
            <tr><th># / Sequence Name</th><th>Campaign &amp; Role</th><th>Ratio &amp; Duration</th><th>Captions &amp; Audio</th><th>Details</th></tr>
          </thead>
          <tbody>
            ${rows.map((r, i) => {
              const key = 'seq-' + r.Seq_Index + '-' + i;
              const isOpen = expSet.has(key);
              return `
                <tr>
                  <td><strong>#${esc(r.Seq_Index)}</strong> <code title="${esc(r.Sequence_Name)}">${esc(middleTruncate(r.Sequence_Name, 40))}</code></td>
                  <td><strong>${esc(r.Campaign)}</strong><br><span style="color:var(--muted);font-size:12px;">${esc(r.Sequence_Category)}</span></td>
                  <td><code>${esc(r.Aspect_Ratio)}</code> (${esc(r.Resolution)})<br><span style="color:var(--muted);font-size:12px;">${esc(r.Timeline_Frames)}f (${esc(r.Timeline_Duration_Sec)}s)</span></td>
                  <td>${esc(r.Premiere_Caption_Items)} captions<br><span style="color:var(--muted);font-size:12px;">${esc(middleTruncate(r.Audio_Mix_and_Target_LKFS, 46))}</span></td>
                  <td><button type="button" class="btn-ghost btn-sm" data-expand-key="${esc(key)}">${isOpen ? 'Hide &#9652;' : 'Details &#9662;'}</button></td>
                </tr>
                ${isOpen ? `
                  <tr class="detail-row"><td colspan="5"><div class="detail-grid">
                    <div class="detail-kv"><div class="dk">Flame Source / Master</div><div class="dv">${esc(r.Flame_Source_or_Broadcast_Master)}</div></div>
                    <div class="detail-kv"><div class="dk">Offer / Endcard / Legal</div><div class="dv"><strong>Offer:</strong> ${esc(r.Offer_Animation_Layer)}<br><strong>Endcard:</strong> ${esc(r.Endcard_Layer_and_Premiere_Transform)}<br><strong>Legal:</strong> ${esc(r.Legal_Layer)}</div></div>
                    <div class="detail-kv"><div class="dk">Export Window</div><div class="dv"><code>${esc(r.Export_Window)}</code></div></div>
                    <div class="detail-kv"><div class="dk">Correlated Shipped MP4</div><div class="dv">${renderSmartChip(r.Matched_QC_Bible_Shipped_MP4)}</div></div>
                  </div></td></tr>
                ` : ''}
              `;
            }).join('')}
          </tbody>
        </table>
      `;
    }
  }

  function exportFilteredCsv() {
    const rows = getFilteredDbRows();
    if (!rows.length) return showToast('No rows to export');
    const cols = Object.keys(rows[0]);
    const csvLines = [cols.join(',')].concat(rows.map(r =>
      cols.map(k => '"' + String(r[k] == null ? '' : r[k]).replace(/"/g, '""') + '"').join(',')
    ));
    const blob = new Blob([csvLines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'subway_qc_' + state.activeDb + '.csv';
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported ' + rows.length + ' rows');
  }

  /* ---------------- GLOBAL QUICK SEARCH ---------------- */
  function handleGlobalSearch(qRaw) {
    const dd = document.getElementById('global-search-results');
    const q = String(qRaw || '').trim().toLowerCase();
    if (!q || !state.core) {
      dd.classList.add('hidden');
      return;
    }
    const hits = [];
    getAllDocs().forEach(d => {
      if ((d.filename + ' ' + d.content).toLowerCase().includes(q)) {
        hits.push({ title: d.filename, sub: 'Markdown SOP / Doc', action: () => openDocDrawer(d.id) });
      }
    });
    state.core.relData.forEach(r => {
      if ((r.Ad_ID + ' ' + r.Campaign + ' ' + r.Aspect_Ratio + ' ' + r.Delivery_Channel).toLowerCase().includes(q)) {
        hits.push({
          title: r.Ad_ID + ' (' + r.Campaign + ' ' + r.Aspect_Ratio + ')',
          sub: 'Shipped Spot • ' + r.Market + ' ' + r.Version_Type,
          action: () => { switchTab('databases'); state.activeDb = 'spots'; renderDatabases(); document.getElementById('db-q').value = r.Ad_ID; renderDbTableOnly(); }
        });
      }
    });
    state.core.catData.forEach(r => {
      if ((r.Filename + ' ' + r.Category).toLowerCase().includes(q)) {
        hits.push({
          title: r.Filename,
          sub: 'Asset • ' + r.Category,
          action: () => {
            const doc = findDocByNameOrPath(r.Relative_Path);
            if (doc) return openDocDrawer(doc.id);
            switchTab('databases'); state.activeDb = 'assets'; renderDatabases(); document.getElementById('db-q').value = r.Filename; renderDbTableOnly();
          }
        });
      }
    });

    if (!hits.length) {
      dd.innerHTML = '<div style="padding:12px;font-size:13px;color:var(--muted);">No matches found.</div>';
    } else {
      dd.innerHTML = hits.slice(0, 10).map((h, i) => `
        <button type="button" class="search-item" data-search-idx="${i}">
          <div class="search-item-top"><span>${esc(middleTruncate(h.title, 48))}</span></div>
          <div class="search-item-sub">${esc(h.sub)}</div>
        </button>
      `).join('');
      dd._hits = hits;
    }
    dd.classList.remove('hidden');
  }

  /* ---------------- TAB SWITCHING & INIT ---------------- */
  function switchTab(tabId) {
    state.activeTab = tabId;
    document.querySelectorAll('.nav-tab').forEach(b => b.classList.toggle('active', b.dataset.tab === tabId));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === 'panel-' + tabId));
    if (tabId === 'ratios') renderRatios();
    if (tabId === 'finishing') renderFinishing();
    if (tabId === 'docs') renderDocsTab();
    if (tabId === 'databases') renderDatabases();
  }

  async function mountApp(coreData, guidesDataOrPromise) {
    state.core = coreData;
    document.getElementById('lock-screen').classList.add('hidden');
    document.getElementById('app-shell').classList.remove('hidden');

    const logoEl = document.getElementById('brand-logo');
    if (coreData.logoDataUri) {
      logoEl.src = coreData.logoDataUri;
      logoEl.classList.remove('hidden');
    }
    const hdrLink = document.getElementById('header-primary-link');
    if (hdrLink && coreData.masterShareUrl) hdrLink.href = coreData.masterShareUrl;

    const totalEl = document.getElementById('db-total-pill');
    if (totalEl) totalEl.textContent = String(coreData.relData.length + coreData.catData.length + coreData.seqData.length);

    renderOverview();
    switchTab('overview');

    if (guidesDataOrPromise && typeof guidesDataOrPromise.then === 'function') {
      guidesDataOrPromise.then(g => {
        state.guides = g;
        const animBody = document.getElementById('anim-sheets-body');
        if (animBody) animBody.innerHTML = renderAnimContactSheets();
        if (state.activeTab === 'ratios') renderRatios();
        if (state.activeTab === 'finishing') renderFinishing();
      }).catch(() => {});
    } else if (guidesDataOrPromise) {
      state.guides = guidesDataOrPromise;
      const animBody = document.getElementById('anim-sheets-body');
      if (animBody) animBody.innerHTML = renderAnimContactSheets();
    }
  }

  async function attemptUnlock(password, rememberDevice) {
    const status = document.getElementById('unlock-status');
    const submitBtn = document.getElementById('unlock-submit');
    status.className = 'lock-status info';
    status.textContent = 'Decrypting QC Bible locally...';
    submitBtn.disabled = true;

    try {
      const core = await decryptVaultBundle('assets/vault-core.enc.json', password);
      const norm = String(password).trim().toLowerCase();
      try { sessionStorage.setItem(SESSION_PW_KEY, norm); } catch (e) {}
      if (rememberDevice) {
        try { localStorage.setItem(DEVICE_PW_KEY, norm); } catch (e) {}
      } else {
        try { localStorage.removeItem(DEVICE_PW_KEY); } catch (e) {}
      }
      const guidesPromise = decryptVaultBundle('assets/vault-guides.enc.json', password);
      await mountApp(core, guidesPromise);
    } catch (err) {
      status.className = 'lock-status error';
      status.textContent = 'Incorrect password or failed to decrypt vault.';
      try { sessionStorage.removeItem(SESSION_PW_KEY); localStorage.removeItem(DEVICE_PW_KEY); } catch (e) {}
    } finally {
      submitBtn.disabled = false;
    }
  }

  function wireGlobalEvents() {
    document.getElementById('theme-toggle').addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme') || 'light';
      applyTheme(cur === 'dark' ? 'light' : 'dark');
    });

    const lockBtn = document.getElementById('lock-btn');
    if (window.__STANDALONE_BIBLE__) {
      lockBtn.classList.add('hidden');
    } else {
      lockBtn.addEventListener('click', () => {
        try { sessionStorage.removeItem(SESSION_PW_KEY); localStorage.removeItem(DEVICE_PW_KEY); } catch (e) {}
        location.reload();
      });
    }

    document.querySelectorAll('.nav-tab').forEach(btn => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    const gSearch = document.getElementById('global-search');
    const gDD = document.getElementById('global-search-results');
    gSearch.addEventListener('input', e => handleGlobalSearch(e.target.value));
    gDD.addEventListener('click', e => {
      const item = e.target.closest('[data-search-idx]');
      if (!item || !gDD._hits) return;
      const hit = gDD._hits[Number(item.dataset.searchIdx)];
      gDD.classList.add('hidden');
      gSearch.value = '';
      if (hit) hit.action();
    });

    document.addEventListener('keydown', e => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        gSearch.focus();
      } else if (e.key === 'Escape') {
        closeDocDrawer();
        document.getElementById('lightbox').classList.add('hidden');
        gDD.classList.add('hidden');
      }
    });

    document.addEventListener('click', e => {
      const copyEl = e.target.closest('[data-copy]');
      if (copyEl) {
        copyText(copyEl.dataset.copy, copyEl.dataset.copyMsg || 'Copied');
        return;
      }
      const docTrigger = e.target.closest('[data-open-doc]');
      if (docTrigger) {
        e.preventDefault();
        openDocDrawer(docTrigger.dataset.openDoc);
        return;
      }
      const selectDoc = e.target.closest('[data-select-doc]');
      if (selectDoc) {
        state.activeDocId = selectDoc.dataset.selectDoc;
        state.docMode = 'rendered';
        renderDocsTab();
        return;
      }
      if (e.target.id === 'doc-mode-toggle') {
        state.docMode = state.docMode === 'rendered' ? 'raw' : 'rendered';
        renderDocsTab();
        return;
      }
      if (e.target.id === 'doc-copy-md') {
        const doc = getAllDocs().find(d => d.id === state.activeDocId);
        if (doc) copyText(doc.content, 'Copied ' + doc.filename);
        return;
      }
      if (e.target.id === 'doc-print') {
        window.print();
        return;
      }
      const tocLink = e.target.closest('[data-scroll-id]');
      if (tocLink) {
        e.preventDefault();
        const target = document.getElementById(tocLink.dataset.scrollId);
        if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
        return;
      }
      const ratioBtn = e.target.closest('[data-ratio]');
      if (ratioBtn) {
        state.activeRatio = ratioBtn.dataset.ratio;
        renderRatios();
        return;
      }
      const jumpBtn = e.target.closest('[data-jump-tab]');
      if (jumpBtn) {
        switchTab(jumpBtn.dataset.jumpTab);
        window.scrollTo({ top: 0, behavior: 'smooth' });
        return;
      }
      const dbBtn = e.target.closest('[data-db]');
      if (dbBtn) {
        state.activeDb = dbBtn.dataset.db;
        renderDatabases();
        return;
      }
      const expBtn = e.target.closest('[data-expand-key]');
      if (expBtn) {
        const s = state.expandedRows[state.activeDb];
        const k = expBtn.dataset.expandKey;
        if (s.has(k)) s.delete(k); else s.add(k);
        renderDbTableOnly();
        return;
      }
      if (e.target.id === 'db-toggle-all') {
        const rows = getFilteredDbRows();
        const s = state.expandedRows[state.activeDb];
        if (s.size > 0) {
          s.clear();
        } else {
          rows.forEach((r, i) => {
            const k = state.activeDb === 'spots' ? r.Ad_ID + '-' + i : (state.activeDb === 'assets' ? r.Relative_Path + '-' + i : 'seq-' + r.Seq_Index + '-' + i);
            s.add(k);
          });
        }
        renderDbTableOnly();
        return;
      }
      if (e.target.id === 'db-export-csv') {
        exportFilteredCsv();
        return;
      }
      if (e.target.id === 'qc-reset-btn') {
        saveChecklistState({});
        renderFinishing();
        showToast('Checklist reset');
        return;
      }
      const imgEl = e.target.closest('img[data-lightbox]');
      if (imgEl) {
        document.getElementById('lightbox-img').src = imgEl.src;
        document.getElementById('lightbox-caption').textContent = imgEl.dataset.cap || '';
        const lf = document.getElementById('lightbox-fio-link');
        if (imgEl.dataset.fio && imgEl.dataset.fio !== '#') {
          lf.href = imgEl.dataset.fio;
          lf.classList.remove('hidden');
        } else {
          lf.classList.add('hidden');
        }
        document.getElementById('lightbox').classList.remove('hidden');
        return;
      }
    });

    document.addEventListener('change', e => {
      if (e.target.matches('input[data-qc-id]')) {
        const saved = loadChecklistState();
        saved[e.target.dataset.qcId] = e.target.checked;
        saveChecklistState(saved);
        renderFinishing();
      }
    });

    document.getElementById('drawer-close-btn').addEventListener('click', closeDocDrawer);
    document.getElementById('doc-drawer-backdrop').addEventListener('click', e => {
      if (e.target.id === 'doc-drawer-backdrop') closeDocDrawer();
    });
    document.getElementById('drawer-mode-btn').addEventListener('click', () => {
      state.drawerMode = state.drawerMode === 'rendered' ? 'raw' : 'rendered';
      renderDrawerBody();
    });
    document.getElementById('drawer-copy-btn').addEventListener('click', () => {
      const doc = getAllDocs().find(d => d.id === state.drawerDocId);
      if (doc) copyText(doc.content, 'Copied ' + doc.filename);
    });
    document.getElementById('drawer-fulltab-btn').addEventListener('click', () => {
      state.activeDocId = state.drawerDocId;
      closeDocDrawer();
      switchTab('docs');
    });

    document.getElementById('lightbox-close').addEventListener('click', () => {
      document.getElementById('lightbox').classList.add('hidden');
    });
    document.getElementById('lightbox').addEventListener('click', e => {
      if (e.target.id === 'lightbox') document.getElementById('lightbox').classList.add('hidden');
    });

    const pwInput = document.getElementById('unlock-password');
    const eyeBtn = document.getElementById('toggle-pw-vis');
    eyeBtn.addEventListener('click', () => {
      const isPw = pwInput.type === 'password';
      pwInput.type = isPw ? 'text' : 'password';
      eyeBtn.textContent = isPw ? 'Hide' : 'Show';
    });

    document.getElementById('unlock-form').addEventListener('submit', e => {
      e.preventDefault();
      attemptUnlock(pwInput.value, document.getElementById('remember-device').checked);
    });
  }

  async function init() {
    applyTheme(document.documentElement.getAttribute('data-theme') || 'light');
    wireGlobalEvents();

    if (window.__STANDALONE_BIBLE__) {
      await mountApp(window.__STANDALONE_BIBLE__.core, window.__STANDALONE_BIBLE__.guides);
      return;
    }

    let savedPw = null;
    try {
      savedPw = sessionStorage.getItem(SESSION_PW_KEY) || localStorage.getItem(DEVICE_PW_KEY);
    } catch (e) {}

    if (savedPw) {
      attemptUnlock(savedPw, !!localStorage.getItem(DEVICE_PW_KEY));
    }
  }

  init();
})();
