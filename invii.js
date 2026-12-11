/* Moduli del sito: formazione, offerte di mercato e rientro dalla lista infortunati.
 * Firma il messaggio col codice della squadra (PBKDF2 + HMAC-SHA256, come sognandospinesi/invii.py)
 * e lo spedisce al Worker della lega (dati.invio_url, cartella worker/); se il Worker non c'è o non
 * risponde, apre il programma di posta con l'email pronta (come prima). */
const Invii = (() => {
  const enc = new TextEncoder();
  const SIGLA = {1: "P", 2: "D", 3: "C", 4: "A"};
  const CAMPI = {
    formazione: ["TIPO", "SQUADRA", "COMPETIZIONE", "GIORNATA", "TITOLARI", "PANCHINA", "INVIATA"],
    offerte: ["TIPO", "SQUADRA", "SESSIONE", "OFFERTE", "INVIATA"],
    rientro: ["TIPO", "SQUADRA", "GIOCATORE", "GIORNATA", "INVIATA"],
  };
  const $ = (id) => document.getElementById(id);
  const el = (tag, attr = {}, ...figli) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attr)) {
      if (k === "testo") e.textContent = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v);
    }
    figli.forEach((f) => e.append(f));
    return e;
  };
  const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

  async function chiave(codice, sale) {
    const base = await crypto.subtle.importKey("raw", enc.encode(codice.trim().toUpperCase()), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({name: "PBKDF2", salt: enc.encode(sale), iterations: 100000, hash: "SHA-256"}, base, 256);
    return crypto.subtle.importKey("raw", bits, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
  }
  const hmac = async (k, testo) => hex(await crypto.subtle.sign("HMAC", k, enc.encode(testo)));
  /* dati riservati alla squadra (cifrati col suo codice), come cifra/decifra in sognandospinesi/invii.py:
     sottochiavi HMAC(k, etichetta), flusso HMAC(kc, nonce ‖ i) in XOR, etichetta HMAC(ka, nonce ‖ cifrato) */
  const b64 = (t) => Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
  const unisci = (a, b) => { const x = new Uint8Array(a.length + b.length); x.set(a); x.set(b, a.length); return x; };
  const sottochiave = async (k, etichetta) => crypto.subtle.importKey(
    "raw", await crypto.subtle.sign("HMAC", k, enc.encode(etichetta)), {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
  async function decifra(k, blob) {
    const kc = await sottochiave(k, "fcm-cifra"), ka = await sottochiave(k, "fcm-autentica");
    const n = b64(blob.n), c = b64(blob.c);
    if (hex(await crypto.subtle.sign("HMAC", ka, unisci(n, c))) !== blob.t) return null;
    const out = new Uint8Array(c.length);
    for (let i = 0; i * 32 < c.length; i++) {
      const ctr = new Uint8Array(4); new DataView(ctr.buffer).setUint32(0, i);
      const blocco = new Uint8Array(await crypto.subtle.sign("HMAC", kc, unisci(n, ctr)));
      for (let j = 0; j < 32 && i * 32 + j < c.length; j++) out[i * 32 + j] = c[i * 32 + j] ^ blocco[j];
    }
    return JSON.parse(new TextDecoder().decode(out));
  }
  const canonico = (c) => CAMPI[c.TIPO].map((k) => `[${k}]=${c[k]}`).join("\n");
  const adesso = () => {
    const d = new Date(), z = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}T${z(d.getHours())}:${z(d.getMinutes())}:${z(d.getSeconds())}`;
  };

  async function caricaDati(radice = "") {
    const r = await fetch(`${radice}dati/invii.json`, {cache: "no-store"});
    const dati = await r.json();
    if (dati.invio_url && $("invia")) $("invia").textContent = "Invia";      // invece di «Prepara l'email»
    return dati;
  }

  /* squadra + codice: verifica del codice (4 cifre di controllo) e memoria facoltativa */
  function accesso(dati, quandoPronto) {
    const sel = $("squadra"), cod = $("codice"), ricorda = $("ricorda"), stato = $("stato-codice");
    sel.append(el("option", {value: "", testo: "— scegli —"}));
    dati.squadre.forEach((s) => sel.append(el("option", {value: s.id, testo: s.nome})));
    let memoria = {};
    try { memoria = JSON.parse(localStorage.getItem("fcm-codici") || "{}"); } catch (e) { /* niente */ }
    try { sel.value = localStorage.getItem("fcm-squadra") || ""; } catch (e) { /* niente */ }
    let k = null;
    async function controlla() {
      k = null;
      const s = dati.squadre.find((x) => String(x.id) === sel.value);
      if (!s) { stato.textContent = ""; quandoPronto(null, null); return; }
      if (!s.sale) { stato.textContent = "Questa squadra non ha ancora un codice: chiedilo al presidente."; quandoPronto(null, null); return; }
      if (cod.value.trim().length !== 8) { stato.textContent = "Inserisci il codice personale (8 caratteri)."; quandoPronto(s, null); return; }
      stato.textContent = "Verifica del codice…";
      const kk = await chiave(cod.value, s.sale);
      if ((await hmac(kk, "verifica")).slice(0, 4) !== s.verifica) {
        stato.textContent = "✗ Codice non valido per questa squadra."; quandoPronto(s, null); return;
      }
      k = kk;
      stato.textContent = "✓ Codice corretto.";
      try {
        localStorage.setItem("fcm-squadra", sel.value);
        if (ricorda.checked) memoria[s.id] = cod.value.trim().toUpperCase(); else delete memoria[s.id];
        localStorage.setItem("fcm-codici", JSON.stringify(memoria));
      } catch (e) { /* niente */ }
      quandoPronto(s, k);
    }
    sel.addEventListener("change", () => { cod.value = memoria[sel.value] || ""; ricorda.checked = !!memoria[sel.value]; controlla(); });
    cod.addEventListener("input", controlla);
    ricorda.addEventListener("change", controlla);
    if (sel.value) { cod.value = memoria[sel.value] || ""; ricorda.checked = !!memoria[sel.value]; controlla(); }
  }

  let esitoOriginale = null;      // contenuto del riquadro «esito» per l'email (ripristinato se serve)
  async function prepara(dati, k, campi, oggetto) {
    campi.INVIATA = adesso();
    const firma = await hmac(k, canonico(campi));
    const corpo = `[${dati.marcatore}]=1\n${canonico(campi)}\n[FIRMA]=${firma}\n`;
    const box = $("esito");
    if (esitoOriginale === null) esitoOriginale = box.innerHTML;
    let problema = "";
    if (dati.invio_url) {
      box.innerHTML = "<p>Invio in corso…</p>"; box.hidden = false;
      try {
        // text/plain: richiesta «semplice», senza preflight CORS
        const r = await fetch(dati.invio_url, {method: "POST", headers: {"Content-Type": "text/plain"},
                                               body: JSON.stringify({corpo})});
        const risposta = await r.json().catch(() => ({}));
        if (r.ok && risposta.ok) {
          const ora = new Date().toLocaleTimeString("it-IT", {hour: "2-digit", minute: "2-digit"});
          box.innerHTML = "";
          box.append(el("h2", {testo: "Inviato ✓"}),
            el("p", {testo: `Ricevuto dalla lega alle ${ora}. Il sito si aggiorna entro pochi minuti; ` +
                            "se invii di nuovo, vale l'ultimo invio."}));
          box.scrollIntoView({behavior: "smooth"});
          return;
        }
        problema = risposta.errore || `errore ${r.status}`;
      } catch (e) { problema = "servizio di invio non raggiungibile"; }
    }
    box.innerHTML = esitoOriginale;
    if (problema) box.prepend(el("p", {class: "errori", testo: `Invio diretto non riuscito (${problema}): usa l'email.`}));
    const indirizzo = atob(dati.casella);
    $("indirizzo").textContent = indirizzo;
    $("oggetto").textContent = oggetto;
    $("testo").value = corpo;
    $("esito").hidden = false;
    $("copia").onclick = () => navigator.clipboard && navigator.clipboard.writeText(corpo);
    window.location.href = `mailto:${indirizzo}?subject=${encodeURIComponent(oggetto)}&body=${encodeURIComponent(corpo)}`;
    $("esito").scrollIntoView({behavior: "smooth"});
  }

  /* ---------------------------------------------------------------- formazione */
  async function formazione() {
    const dati = await caricaDati();
    /* cap = capitano (simbolico, facoltativo): uno solo, sempre tra i titolari */
    let squadra = null, k = null, tit = [], pan = [], cap = null, avvisoCap = "";
    let riservato = null;      /* formazioni in vigore della squadra, decifrate col codice */
    const controllaCap = () => {         /* il capitano uscito dai titolari perde la fascia, con avviso */
      if (cap !== null && !tit.includes(cap)) { avvisoCap = `${nome(cap)} non è più titolare: niente capitano`; cap = null; }
    };
    /* rientri in attesa: p[5] = schierabile dalla giornata, p[6] = prestito schierabile fino alla giornata */
    const disponibili = () => squadra.rosa.filter((p) => (!p[5] || Number(giornata.value) >= p[5])
                                                       && (!p[6] || Number(giornata.value) <= p[6]));
    const ruolo = (id) => squadra.rosa.find((p) => p[0] === id)[2];
    const nome = (id) => squadra.rosa.find((p) => p[0] === id)[1];
    const giornata = $("giornata"), comp = $("competizione");
    dati.giornate.forEach((g) => giornata.append(el("option", {value: g.g, testo: `${g.g}ª giornata`})));
    function aggiornaGiornata() {
      const g = dati.giornate.find((x) => String(x.g) === giornata.value);
      comp.innerHTML = "";
      comp.append(el("option", {value: 0, testo: "Tutte le competizioni"}));
      dati.competizioni.filter((c) => g && g.competizioni.includes(c.id))
        .forEach((c) => comp.append(el("option", {value: c.id, testo: c.nome})));
      const [data, ora] = g && g.scadenza ? g.scadenza.split(" ") : [];
      $("scadenza").textContent = g && g.scadenza
        ? `Scadenza: ${data.split("-").reverse().join("/")} alle ${ora}` + (g.partita ? ` (prima partita: ${g.partita})` : "")
        : "Scadenza non ancora fissata.";
    }
    giornata.addEventListener("change", () => {
      aggiornaGiornata();
      if (!squadra) return;
      const ok = new Set(disponibili().map((p) => p[0]));
      tit = tit.filter((i) => ok.has(i)); pan = pan.filter((i) => ok.has(i));
      controllaCap();
      disegna();
      mostraInviata();
    });
    comp.addEventListener("change", mostraInviata);

    /* la formazione già inviata (o quella con cui la squadra giocherebbe), visibile solo con il codice */
    const voceInviata = () => riservato && riservato.formazioni.find(
      (x) => String(x.g) === giornata.value && String(x.comp) === comp.value);
    function mostraInviata() {
      const box = $("inviata"), v = voceInviata();
      box.hidden = !v;
      if (!v) return;
      const NOMI_COMP = Object.fromEntries(dati.competizioni.map((c) => [c.id, c.nome]));
      $("inviata-stato").textContent = v.stato === "consegnata"
        ? `Formazione ${v.canale === "presidente" ? "comunicata al presidente" : "consegnata"}`
          + (v.quando ? ` il ${v.quando}` : "") + (v.comp_salvata ? ` (${NOMI_COMP[v.comp_salvata] || ""})` : " (tutte le competizioni)") + "."
        : v.stato === "riutilizzata" ? `Non ancora consegnata: giocheresti con quella della ${v.da}ª giornata.`
        : "Nessuna formazione consegnata.";
      const riga = (g) => el("li", {}, el("span", {class: `ruolo r${g[2]}`, testo: SIGLA[g[2]]}),
        ` ${g[1]} `, g[0] === v.cap ? el("span", {class: "capitano", title: "capitano", testo: "C"}) : "");
      const lt = $("inviata-titolari"), lp = $("inviata-panchina"); lt.innerHTML = lp.innerHTML = "";
      (v.tit || []).slice().sort((a, b) => a[2] - b[2]).forEach((g) => lt.append(riga(g)));
      (v.pan || []).forEach((g) => lp.append(riga(g)));
      $("inviata-liste").hidden = !v.tit;
      $("inviata-riparti").hidden = !v.tit;
      $("inviata-agg").textContent = `Aggiornata al ${riservato.aggiornato}: una formazione appena inviata compare `
        + "qui dopo il prossimo aggiornamento del sito (pochi minuti con l'invio diretto).";
    }
    function caricaInviata() {
      const v = voceInviata();
      if (!v || !v.tit || !squadra) return;
      const ok = new Set(disponibili().map((p) => p[0]));
      tit = v.tit.map((g) => g[0]).filter((i) => ok.has(i));
      pan = v.pan.map((g) => g[0]).filter((i) => ok.has(i));
      cap = tit.includes(v.cap) ? v.cap : null; avvisoCap = "";
      disegna();
    }
    $("inviata-riparti").addEventListener("click", caricaInviata);
    if (!dati.giornate.length) { $("scadenza").textContent = "Nessuna giornata da giocare."; }
    aggiornaGiornata();

    function modulo() {
      return [2, 3, 4].map((r) => tit.filter((i) => ruolo(i) === r).length).join("-");
    }
    function errori() {
      const e = [];
      if (tit.length !== 11) e.push(`servono 11 titolari (ora ${tit.length})`);
      if (tit.filter((i) => ruolo(i) === 1).length !== 1) e.push("serve un solo portiere titolare");
      if (tit.length === 11 && dati.moduli.length && !dati.moduli.includes(modulo())) e.push(`modulo ${modulo()} non ammesso`);
      if (pan.length > dati.panchina_max) e.push(`al massimo ${dati.panchina_max} in panchina`);
      if (cap !== null && !tit.includes(cap)) e.push("il capitano dev'essere uno dei titolari");
      if (!k) e.push("inserisci il codice corretto");
      if (!dati.giornate.length) e.push("nessuna giornata da giocare");
      return e;
    }
    /* avversario di Serie A e presenza stimata: [avversario, casa 1/0, probabilità %, nota, esito Sky] */
    const SKY = {titolare: "titolare nelle probabili formazioni di Sky", citato: "in ballottaggio o in dubbio per Sky",
                 "non citato": "non tra i titolari di Sky", indisponibile: "indisponibile per Sky",
                 squalificato: "squalificato"};
    function previsione(id) {
      const x = ((dati.previsioni || {})[giornata.value] || {})[id];
      if (!x) return [el("td", {class: "sx avv"}), el("td", {}), el("td", {class: "fm"})];
      const [avv, casa, prob, nota, sky, mv] = x;
      const fuori = nota === "squalificato" || nota === "indisponibile";
      const livello = fuori ? "bassa" : prob === null ? "nd" : prob >= 70 ? "alta" : prob >= 40 ? "media" : "bassa";
      const testo = nota === "squalificato" ? "squal." : nota === "indisponibile" ? "indisp." : prob === null ? "–" : `${prob}%`;
      const perche = sky ? SKY[sky] : nota === "squalificato" ? "squalificato (espulso o ammonizioni) nell'ultima partita"
        : prob === null ? "nessuna partita a voto" : "stima dalle ultime partite del club";
      return [el("td", {class: "sx avv", testo: avv ? (casa ? "vs " : "@ ") + avv : "",
                        title: avv ? (casa ? `in casa contro ${avv}` : `in trasferta contro ${avv}`) : ""}),
              el("td", {}, el("span", {class: `prob ${livello}`, testo: testo + (nota === "diffidato" ? " ⚠" : ""),
                title: perche + (prob !== null && !fuori ? ` · a voto ~${prob}%` : "") + (nota === "diffidato" ? " · diffidato" : "")})),
              el("td", {class: "fm", title: "fantamedia della stagione (solo partite a voto)",
                        testo: mv === null || mv === undefined ? "–" : mv.toFixed(2).replace(".", ",")})];
    }
    function disegna() {
      const rosa = $("rosa"); rosa.innerHTML = "";
      disponibili().sort((a, b) => a[2] - b[2] || a[1].localeCompare(b[1])).forEach((p) => {
        const stato = tit.includes(p[0]) ? "t" : pan.includes(p[0]) ? "p" : "";
        const metti = (dove) => { tit = tit.filter((x) => x !== p[0]); pan = pan.filter((x) => x !== p[0]);
                                  if (dove) (dove === "t" ? tit : pan).push(p[0]);
                                  controllaCap(); disegna(); };
        const bott = (lettera, dove) => el("button", {class: `scelta ${stato === dove ? "attiva" : ""}`, testo: lettera,
          onclick: (ev) => { ev.stopPropagation(); metti(stato === dove ? "" : dove); }});
        /* tocco sulla riga: nessuno → titolare (panchina se gli 11 ci sono già) → panchina → nessuno */
        const prossimo = () => metti(stato === "t" ? "p" : stato === "p" ? "" : tit.length >= 11 ? "p" : "t");
        const segno = stato === "t" ? el("span", {class: "segno t", testo: p[0] === cap ? "T · C" : "T"})
          : stato === "p" ? el("span", {class: "segno p", testo: `P${pan.indexOf(p[0]) + 1}`}) : "";
        rosa.append(el("tr", {class: `cliccabile ${stato ? "scelto " + stato : ""}`, "data-id": p[0], onclick: prossimo},
          el("td", {}, el("span", {class: `ruolo r${p[2]}`, testo: SIGLA[p[2]]})),
          el("td", {class: "sx"}, p[1] + (p[4] === -2 ? " (prestito)" : "") + (p[5] ? " (rientro dall'infortunio)" : "") + " ", segno),
          el("td", {class: "sx club", testo: p[3] || ""}),
          ...previsione(p[0]),
          el("td", {class: "bottoni"}, bott("T", "t"), bott("P", "p"))));
      });
      const lt = $("titolari"); lt.innerHTML = "";
      tit.slice().sort((a, b) => ruolo(a) - ruolo(b)).forEach((i) =>
        lt.append(el("li", {}, el("span", {class: `ruolo r${ruolo(i)}`, testo: SIGLA[ruolo(i)]}), " " + nome(i) + " ",
          el("button", {class: `scelta ${i === cap ? "attiva" : ""}`, testo: "C",
                        title: i === cap ? "capitano (tocca per toglierlo)" : "nomina capitano",
                        onclick: () => { cap = i === cap ? null : i; avvisoCap = ""; disegna(); }}))));
      $("capitano").textContent = cap ? `Capitano: ${nome(cap)}`
        : (avvisoCap ? avvisoCap + ". " : "") + "Capitano: nessuno (facoltativo, tocca «C» accanto a un titolare)";
      $("titolo-titolari").textContent = `Titolari (${tit.length}) · ${modulo()}`;
      const lp = $("panchina"); lp.innerHTML = "";
      pan.forEach((i, n) => lp.append(el("li", {},
        el("span", {class: `ruolo r${ruolo(i)}`, testo: SIGLA[ruolo(i)]}), " " + nome(i) + " ",
        n ? el("button", {class: "scelta", testo: "↑", title: "sposta su",
          onclick: () => { [pan[n - 1], pan[n]] = [pan[n], pan[n - 1]]; disegna(); }}) : "")));
      const er = errori(), ul = $("errori"); ul.innerHTML = "";
      er.forEach((x) => ul.append(el("li", {testo: x})));
      $("invia").disabled = er.length > 0;
    }
    $("invia").addEventListener("click", () => prepara(dati, k, {
      TIPO: "formazione", SQUADRA: squadra.id, COMPETIZIONE: comp.value, GIORNATA: giornata.value,
      TITOLARI: tit.map((i) => (i === cap ? `C${i}` : i)).join(","), PANCHINA: pan.join(",")},
      `Formazione ${squadra.nome}, giornata ${giornata.value} [${dati.marcatore}]`));
    accesso(dati, (s, kk) => {
      if (!s || s !== squadra) { tit = []; pan = []; cap = null; avvisoCap = ""; }
      squadra = s; k = kk; riservato = null;
      $("scelte").hidden = $("editor").hidden = !s;
      if (s) disegna();
      mostraInviata();
      if (s && kk && s.riservato) decifra(kk, s.riservato).then((r) => {
        if (k !== kk) return;               /* codice o squadra cambiati nel frattempo */
        riservato = r; mostraInviata();
        if (!tit.length && !pan.length) caricaInviata();     /* l'editor parte dalla formazione in vigore */
      }).catch(() => {});
    });
  }

  /* ---------------------------------------------------------------- offerte */
  async function offerte() {
    const dati = await caricaDati();
    if (!dati.sessione) {
      const p = dati.prossima_sessione;
      $("nessuna").hidden = false;
      if (p) $("nessuna").querySelector("p").textContent = `Nessuna sessione aperta adesso. Prossima: «${p.nome}», dal ${p.apertura} al ${p.chiusura}.`;
      return;
    }
    $("accesso").hidden = false;
    const s = dati.sessione;
    $("sessione").textContent = `Sessione «${s.nome}»: offerte dal ${s.apertura} al ${s.chiusura}.`;
    const liberi = new Map(dati.liberi.map((p) => [`${p[1]} (${SIGLA[p[2]]}, ${p[3]})`, p[0]]));
    const dl = $("elenco-liberi");
    liberi.forEach((_, etichetta) => dl.append(el("option", {value: etichetta})));
    let squadra = null, k = null, righe = [];
    function totale() { return righe.reduce((t, r) => t + (Number(r.prezzo) || 0), 0); }
    function errori() {
      const e = [];
      if (!k) e.push("inserisci il codice corretto");
      if (!righe.length) e.push("aggiungi almeno un'offerta");
      righe.forEach((r, n) => {
        if (!liberi.has(r.giocatore)) e.push(`offerta ${n + 1}: scegli un giocatore libero dall'elenco`);
        if (!r.taglio) e.push(`offerta ${n + 1}: indica chi cedi (o l'infortunato)`);
        if ((Number(r.prezzo) || 0) < (r.prestito ? 0 : 1)) e.push(`offerta ${n + 1}: prezzo non valido`);
      });
      const gioc = righe.map((r) => r.giocatore);
      if (new Set(gioc).size !== gioc.length) e.push("lo stesso giocatore compare due volte");
      if (squadra && totale() > squadra.crediti) e.push(`totale ${totale()} oltre i crediti (${squadra.crediti})`);
      return e;
    }
    function disegna() {
      const tb = $("offerte").querySelector("tbody"); tb.innerHTML = "";
      righe.forEach((r, n) => {
        const g = el("input", {list: "elenco-liberi", value: r.giocatore, placeholder: "cerca…", class: "largo"});
        g.addEventListener("change", () => { r.giocatore = g.value; aggiorna(); });
        const p = el("input", {type: "number", min: 0, value: r.prezzo, class: "corto"});
        p.addEventListener("input", () => { r.prezzo = p.value; aggiorna(); });
        const t = el("select", {}, el("option", {value: "", testo: "—"}));
        squadra.rosa.forEach((x) => t.append(el("option", {value: x[0], testo: `${SIGLA[x[2]]} ${x[1]}`})));
        t.value = r.taglio; t.addEventListener("change", () => { r.taglio = t.value; aggiorna(); });
        const pr = el("input", {type: "checkbox"}); pr.checked = r.prestito;
        pr.addEventListener("change", () => { r.prestito = pr.checked; aggiorna(); });
        tb.append(el("tr", {}, el("td", {testo: n + 1}), el("td", {class: "sx"}, g), el("td", {}, p),
          el("td", {class: "sx"}, t), el("td", {}, pr),
          el("td", {}, n ? el("button", {class: "scelta", testo: "↑", onclick: () => { [righe[n - 1], righe[n]] = [righe[n], righe[n - 1]]; disegna(); }}) : "",
            el("button", {class: "scelta", testo: "✕", onclick: () => { righe.splice(n, 1); disegna(); }}))));
      });
      aggiorna();
    }
    function aggiorna() {
      $("crediti").textContent = squadra ? squadra.crediti : "";
      $("totale").textContent = totale();
      const er = errori(), ul = $("errori"); ul.innerHTML = "";
      er.forEach((x) => ul.append(el("li", {testo: x})));
      $("invia").disabled = er.length > 0;
    }
    $("aggiungi").addEventListener("click", () => { righe.push({giocatore: "", prezzo: 1, taglio: "", prestito: false}); disegna(); });
    $("invia").addEventListener("click", () => prepara(dati, k, {
      TIPO: "offerte", SQUADRA: squadra.id, SESSIONE: s.id,
      OFFERTE: righe.map((r) => `${liberi.get(r.giocatore)}:${Number(r.prezzo) || 0}:${r.taglio}:${r.prestito ? 1 : 0}`).join(";")},
      `Offerte ${squadra.nome}, ${s.nome} [${dati.marcatore}]`));
    accesso(dati, (sq, kk) => {
      if (sq !== squadra) righe = [];
      squadra = sq; k = kk;
      $("editor").hidden = !sq;
      if (sq) disegna();
    });
  }

  /* ---------------------------------------------------------------- rientro (pagina della squadra) */
  async function rientro(idSquadra, radice) {
    const dati = await caricaDati(radice);
    const s = dati.squadre.find((x) => x.id === idSquadra);
    if (!s) return;
    const attese = new Map(s.infortunati);
    const g = dati.giornate[0];        // prima giornata con la scadenza non ancora passata
    document.querySelectorAll(".stato-rientro").forEach((x) => {
      const a = attese.get(Number(x.dataset.id));
      if (a) x.textContent = `rientro richiesto dalla ${a}ª giornata`;
    });
    const cod = $("codice"), ricorda = $("ricorda"), stato = $("stato-codice"), invia = $("invia");
    let memoria = {};
    try { memoria = JSON.parse(localStorage.getItem("fcm-codici") || "{}"); } catch (e) { /* niente */ }
    let k = null, scelto = null;
    async function controlla() {
      k = null; invia.disabled = true;
      if (!g) { stato.textContent = "Nessuna giornata da giocare con la scadenza ancora aperta."; return; }
      if (!s.sale) { stato.textContent = "Questa squadra non ha ancora un codice: chiedilo al presidente."; return; }
      if (cod.value.trim().length !== 8) { stato.textContent = "Inserisci il codice personale (8 caratteri)."; return; }
      stato.textContent = "Verifica del codice…";
      const kk = await chiave(cod.value, s.sale);
      if ((await hmac(kk, "verifica")).slice(0, 4) !== s.verifica) { stato.textContent = "✗ Codice non valido per questa squadra."; return; }
      k = kk; stato.textContent = "✓ Codice corretto."; invia.disabled = !scelto;
      try {
        if (ricorda.checked) memoria[s.id] = cod.value.trim().toUpperCase(); else delete memoria[s.id];
        localStorage.setItem("fcm-codici", JSON.stringify(memoria));
      } catch (e) { /* niente */ }
    }
    function apri(tr) {
      scelto = Number(tr.dataset.id);
      $("rientro-nome").textContent = tr.dataset.nome;
      $("rientro-giornata").textContent = g ? g.g : "–";
      const [data, ora] = g && g.scadenza ? g.scadenza.split(" ") : [];
      $("rientro-scadenza").textContent = g && g.scadenza ? `${data.split("-").reverse().join("/")} alle ${ora}` : "non ancora fissata";
      $("rientro").hidden = false; $("esito").hidden = true;
      cod.value = memoria[s.id] || ""; ricorda.checked = !!memoria[s.id];
      controlla();
      $("rientro").scrollIntoView({behavior: "smooth"});
    }
    document.querySelectorAll("tr.cliccabile[data-id]").forEach((tr) => tr.addEventListener("click", () => apri(tr)));
    cod.addEventListener("input", controlla);
    ricorda.addEventListener("change", controlla);
    $("annulla").addEventListener("click", () => { scelto = null; $("rientro").hidden = true; });
    invia.addEventListener("click", () => prepara(dati, k, {TIPO: "rientro", SQUADRA: s.id, GIOCATORE: scelto, GIORNATA: g.g},
      `Rientro ${$("rientro-nome").textContent}, ${s.nome}, giornata ${g.g} [${dati.marcatore}]`));
  }

  return {formazione, offerte, rientro, _chiave: chiave, _hmac: hmac, _canonico: canonico, _decifra: decifra};
})();
