/* Painel no celular: baixa os dados criptografados, abre com a senha e monta o mesmo painel, só para leitura.
   dados.bin = "PCE1" | iterações (uint32) | sal (16) | iv (16) | HMAC-SHA256 (32) | conteúdo AES-256-CBC de um gzip */
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const CAB = 40, MAC = 32; // 4 + 4 + 16 + 16
  const hex = u => [...u].map(b => b.toString(16).padStart(2, '0')).join('');

  /* ---------- chave guardada neste aparelho (não extraível), só se a pessoa pedir ---------- */
  function idb(modo, fn) {
    return new Promise((ok, no) => {
      const r = indexedDB.open('painel-celular', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('k');
      r.onerror = () => no(r.error);
      r.onsuccess = () => { const t = r.result.transaction('k', modo), q = fn(t.objectStore('k'));
        t.oncomplete = () => { r.result.close(); ok(q.result); }; t.onerror = () => { r.result.close(); no(t.error); }; };
    });
  }
  const lerChave = () => idb('readonly', s => s.get('chave')).catch(() => null);
  const guardarChave = v => idb('readwrite', s => s.put(v, 'chave')).catch(() => null);
  const apagarChave = () => idb('readwrite', s => s.delete('chave')).catch(() => null);

  /* ---------- criptografia ---------- */
  async function baixar() {
    const r = await fetch('dados.bin', { cache: 'no-store' });
    if (!r.ok) throw new Error('http ' + r.status);
    const u = new Uint8Array(await r.arrayBuffer());
    if (u.length < CAB + MAC + 16 || String.fromCharCode(...u.subarray(0, 4)) !== 'PCE1') throw new Error('formato');
    return { u, it: new DataView(u.buffer).getUint32(4), sal: u.slice(8, 24), iv: u.slice(24, 40), mac: u.slice(CAB, CAB + MAC), ct: u.slice(CAB + MAC) };
  }
  async function derivar(senha, d) {
    const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(senha.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
    const b = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: d.sal, iterations: d.it }, k, 512);
    return { sal: hex(d.sal), aes: await crypto.subtle.importKey('raw', b.slice(0, 32), 'AES-CBC', false, ['decrypt']),
      mac: await crypto.subtle.importKey('raw', b.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']) };
  }
  // null = senha errada (ou arquivo adulterado)
  async function abrir(d, ch) {
    const m = new Uint8Array(CAB + d.ct.length); m.set(d.u.subarray(0, CAB)); m.set(d.ct, CAB);
    if (!await crypto.subtle.verify('HMAC', ch.mac, d.mac, m)) return null;
    const z = await crypto.subtle.decrypt({ name: 'AES-CBC', iv: d.iv }, ch.aes, d.ct);
    return JSON.parse(await new Response(new Blob([z]).stream().pipeThrough(new DecompressionStream('gzip'))).text());
  }

  /* ---------- o que o painel espera da plataforma, servido com os dados já abertos ---------- */
  const SO_LEITURA = 'no celular o painel é só para leitura; faça a alteração no painel do computador';
  function plataforma(pac) {
    const base = new Map(), clone = x => JSON.parse(JSON.stringify(x));
    Object.keys(pac.colecoes).forEach(c => pac.colecoes[c].forEach(l => base.set(c + '/' + l.id, l.data)));
    // avisos já vistos neste celular ficam só neste celular
    const meu = 'alvosU/' + pac.uid;
    let vistos = {}; try { vistos = JSON.parse(localStorage.getItem('pc_vistos') || '{}') || {}; } catch (e) { vistos = {}; }
    if (base.has(meu)) { const d = base.get(meu); d.vistos = Object.assign({}, d.vistos || {}, vistos); }
    const foto = p => { const d = base.get(p); return { id: p.split('/').pop(), exists: d !== undefined, data: () => d === undefined ? undefined : clone(d), metadata: { fromCache: false } }; };
    const lista = c => ({ docs: [...base.keys()].filter(k => k.slice(0, c.length + 1) === c + '/').map(foto), metadata: { fromCache: false } });
    const ouvir = f => cb => { let vivo = true; Promise.resolve().then(() => { if (vivo) cb(f()); }); return () => { vivo = false; }; };
    const gravar = async (p, v) => {
      const c = p.split('/')[0];
      if (c === 'config' || c === 'alvosH') { base.set(p, clone(v)); return; } // vale até recarregar
      if (p === meu && JSON.stringify((base.get(p) || {}).itens || []) === JSON.stringify(v.itens || [])) {
        base.set(p, clone(v)); try { localStorage.setItem('pc_vistos', JSON.stringify(v.vistos || {})); } catch (e) { /* sem armazenamento */ } return;
      }
      throw new Error(SO_LEITURA);
    };
    const db = { doc: p => ({ get: async () => foto(p), onSnapshot: ouvir(() => foto(p)), set: v => gravar(p, v), update: async () => { throw new Error(SO_LEITURA); }, delete: async () => { throw new Error(SO_LEITURA); } }),
      collection: c => ({ get: async () => lista(c), onSnapshot: ouvir(() => lista(c)) }) };
    const downloads = { save: async o => {
      const nome = o.filename, tipo = /\.csv$/i.test(nome) ? 'text/csv' : /\.eml$/i.test(nome) ? 'message/rfc822' : 'application/octet-stream', b = new Blob([o.data], { type: tipo });
      const f = new File([b], nome, { type: tipo });
      if (navigator.canShare && navigator.canShare({ files: [f] })) { await navigator.share({ files: [f] }); return; }
      const a = document.createElement('a'), u = URL.createObjectURL(b); a.href = u; a.download = nome; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(u), 6e4);
    } };
    const user = { id: async () => pac.uid, isOwner: async () => true, profiles: async () => ({}) };
    const caps = { db, downloads, user };
    return Object.freeze({ use: async n => caps[n] || null });
  }

  /* ---------- ajustes de tela para o celular ---------- */
  const CSS = `
    #btnOpen, #pmoUpd, #pmoPanel, #panelPaste, #buDrop, #plUpd, #cfgBox, .alv-form, #btnBkp, label[for="fileImp"], #bbBk, #bbRp, #hist .btn + .btn { display: none !important; }
    .pc-off { display: none !important; }
    .pc-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; font-size: 13px; color: var(--ink2); }
    .pc-bar span { flex: 1 1 200px; }
    .pc-bar .btn { min-height: 40px; }
    .pc-bar .novo { background: var(--ink); color: var(--on-ink); }
    .pc-nav { position: sticky; top: env(safe-area-inset-top, 0px); z-index: 40; background: var(--plane); padding: 6px 0; }
    .pc-fixo { position: sticky; left: 0; width: 0; height: 0; z-index: 1; pointer-events: none; } .pc-fixo > div { width: 129px; overflow: hidden; background: var(--surface); }
    .pc-nav select { width: 100%; font-size: 16px; min-height: 44px; }
    .card { scroll-margin-top: calc(66px + env(safe-area-inset-top, 0px)); }
    .tablewrap:has(> #hist) { max-height: 360px; overflow: auto; }
    /* cor da primeira barra do PMO segue o fundo escolhido no painel, e não o do aparelho */
    :root[data-theme="dark"] { --c11: #d6d6d3 !important; --c14: #7d7d7a !important; --c16: #f2f2f0 !important; }
    :root[data-theme="light"] { --c11: #3a3a39 !important; --c14: #a3a3a0 !important; --c16: #1f1f1f !important; }
    @media (max-width: 700px) {
      html { -webkit-text-size-adjust: 100%; }
      body { padding-left: max(10px, env(safe-area-inset-left, 0px)); padding-right: max(10px, env(safe-area-inset-right, 0px)); padding-block: 12px 40px; }
      .wrap { gap: 12px; } .grid { gap: 12px; }
      .card { padding: 12px; }
      /* menos de 16px faz o iPhone dar zoom sozinho ao tocar no campo */
      input, select, textarea { font-size: 16px !important; max-width: 100%; }
      .btn, .seg button, select, input[type="date"] { min-height: 44px !important; }
      .btn.small { min-height: 40px !important; }
      .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)) !important; gap: 8px; }
      .kpi { padding: 10px 12px; } .kpi .v { font-size: 21px !important; } .kpi .u { display: block; margin: 0; }
      .card-h > div, .filters, .filters .field { min-width: 0; max-width: 100%; }
      .filters { width: 100%; gap: 12px; }
      .chart, .tablewrap, .lsc, .pmo-sc, .mailbox { -webkit-overflow-scrolling: touch; overscroll-behavior-x: contain; }
      .alv-ov { padding: 5vh 10px; }
    }`;
  const OCULTAR = /^(Editar|Encerrar|Reativar|Excluir|Confirmar exclusão|Renovar por 30 dias|Encerrar este alvo)$/;
  function camada(pac, iv) {
    const topo = document.querySelector('.wrap'), h1 = document.querySelector('h1'); if (!topo) return;
    const b = document.createElement('div'); b.className = 'pc-bar'; b.setAttribute('role', 'status');
    const t = document.createElement('span'), dt = new Date(pac.gerado);
    t.textContent = 'Versão do celular, só para leitura. Dados copiados do painel em ' + dt.toLocaleDateString('pt-BR') + ' às ' + dt.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' }) + '.';
    const bt = (x, f) => { const e = document.createElement('button'); e.type = 'button'; e.className = 'btn small'; e.textContent = x; e.addEventListener('click', f); return e; };
    const at = bt('Atualizar', () => location.reload()), sair = bt('Sair', async () => { await apagarChave(); location.reload(); });
    b.append(t, at, sair);
    // menu para pular direto a uma seção
    const nav = document.createElement('nav'), sel = document.createElement('select'); nav.className = 'pc-nav'; sel.setAttribute('aria-label', 'Ir para a seção'); nav.append(sel);
    const cards = [...document.querySelectorAll('#main .card')].filter(c => c.querySelector('h2'));
    sel.append(new Option('Ir para…', ''), new Option('Início', 'topo'), ...cards.map((c, i) => new Option(c.querySelector('h2').textContent, String(i))));
    sel.addEventListener('change', () => { const v = sel.value; sel.value = ''; sel.blur(); if (v === 'topo') window.scrollTo(0, 0); else if (cards[+v]) cards[+v].scrollIntoView(); });
    if (h1) topo.prepend(b, nav);
    // candles: começa pelo mais recente, que fica à direita
    ['chCd', 'chBb'].forEach(id => { const c = document.getElementById(id); if (!c) return; const fim = () => {
      const s = c.querySelector(':scope > svg'); if (!s || c.querySelector('.pc-fixo') || c.scrollWidth <= c.clientWidth + 1) return;
      // eixo e nomes das linhas (130 px da esquerda) ficam parados enquanto os candles rolam
      const v = s.cloneNode(true); v.querySelectorAll('.hit, .cd-w, .cd-b, text[text-anchor="middle"], text[transform]').forEach(e => e.remove());
      const cx = document.createElement('div'), dn = document.createElement('div'); cx.className = 'pc-fixo'; cx.setAttribute('aria-hidden', 'true'); dn.append(v); cx.append(dn); c.prepend(cx);
      c.scrollLeft = c.scrollWidth;
    }; fim(); new MutationObserver(fim).observe(c, { childList: true }); });
    const limpar = r => { if (r.querySelectorAll) r.querySelectorAll('#avTbl .btn, .alv-dlg .btn, #hist .btn').forEach(e => { if (OCULTAR.test(e.textContent.trim())) e.classList.add('pc-off'); }); };
    limpar(document); new MutationObserver(() => limpar(document)).observe(document.body, { childList: true, subtree: true });
    // ao voltar para o app, confere se há dados mais novos publicados
    let ult = Date.now();
    document.addEventListener('visibilitychange', async () => {
      if (document.hidden || Date.now() - ult < 12e4) return; ult = Date.now();
      try { const d = await baixar(); if (hex(d.iv) !== iv) { at.textContent = 'Há dados novos: atualizar'; at.classList.add('novo'); } } catch (e) { /* sem internet */ }
    });
  }

  // monta a página do painel e roda os scripts dela na ordem original
  function montar(pac, iv) {
    Object.defineProperty(window, 'claude', { value: plataforma(pac), configurable: true });
    const nova = new DOMParser().parseFromString(pac.pagina, 'text/html');
    const est = nova.createElement('style'); est.textContent = CSS; nova.body.append(est);
    const icones = [...document.head.querySelectorAll('link, meta[name]')];
    document.head.replaceChildren(...icones, ...[...nova.head.childNodes].filter(n => !(n.matches && n.matches('meta[name="viewport"], meta[charset]'))).map(n => document.importNode(n, true)));
    document.body.replaceWith(document.importNode(nova.body, true));
    document.title = 'Painel de Preços de Energia';
    document.querySelectorAll('script').forEach(v => { const s = document.createElement('script'); s.textContent = v.textContent; v.replaceWith(s); });
    camada(pac, iv);
  }

  /* ---------- entrada ---------- */
  async function entrar() {
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
    if (!window.crypto || !crypto.subtle || typeof DecompressionStream === 'undefined') { $('sub').textContent = 'Este navegador é antigo demais para abrir o painel.'; return; }
    let d;
    try { d = await baixar(); } catch (e) { $('sub').textContent = 'Não foi possível baixar os dados. Confira a internet e abra de novo.'; return; }
    const g = await lerChave();
    if (g && g.sal === hex(d.sal)) {
      try { const p = await abrir(d, g); if (p) { montar(p, hex(d.iv)); return; } } catch (e) { console.error(e); }
      await apagarChave();
    }
    $('sub').textContent = 'Digite a senha para abrir.'; $('campos').hidden = false;
    $('f').addEventListener('submit', async e => {
      e.preventDefault(); const s = $('s').value; if (!s) return;
      const lembrar = $('l').checked; $('b').disabled = true; $('msg').textContent = 'Abrindo…';
      try {
        const ch = await derivar(s, d), p = await abrir(d, ch);
        if (!p) { $('msg').textContent = 'Senha incorreta.'; $('b').disabled = false; $('s').select(); return; }
        if (lembrar) await guardarChave(ch);
        montar(p, hex(d.iv));
      } catch (er) { console.error(er); if ($('msg')) { $('msg').textContent = 'Não foi possível abrir: ' + ((er && er.message) || 'erro') + '.'; $('b').disabled = false; } }
    });
  }
  entrar();
})();
