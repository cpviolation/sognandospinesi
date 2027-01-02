/* Moduli del sito: formazione, offerte di mercato, rientro dalla lista infortunati e scambi tra squadre.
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
    scambio: ["TIPO", "SQUADRA", "ALTRA", "CEDE", "RICEVE", "CONGUAGLIO", "INVIATA"],
    risposta: ["TIPO", "SQUADRA", "PROPOSTA", "RISPOSTA", "INVIATA"],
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

  /* conto alla rovescia fino a ``fine`` (secondi UTC, quindi giusto in ogni fuso); null = niente conto.
     Alla fine chiama allaFine(). Un solo conto per pagina: una nuova chiamata ferma il precedente. */
  let conto = null;
  const passata = (fine) => !!fine && Date.now() >= fine * 1000;
  function contoAllaRovescia(fine, cosa, allaFine) {
    clearInterval(conto);
    const box = $("timer");
    box.hidden = !fine;
    if (!fine) return;
    const aggiorna = () => {
      const s = Math.ceil(fine - Date.now() / 1000);
      if (s <= 0) {
        clearInterval(conto);
        box.className = "timer passata"; box.textContent = `${cosa}: tempo scaduto.`;
        if (allaFine) allaFine();
        return;
      }
      const g = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
      box.className = `timer ${s < 3600 ? "critico" : s < 86400 ? "urgente" : ""}`;
      box.textContent = `${cosa}: ` + (s < 3600 ? `${m} min ${String(s % 60).padStart(2, "0")} s`
        : (g ? `${g} ${g === 1 ? "giorno" : "giorni"} ` : "") + `${h} h ${m} min`);
    };
    conto = setInterval(aggiorna, 1000);
    aggiorna();
  }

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
  /* true se il Worker ha ricevuto il messaggio, false se si passa dall'email */
  async function prepara(dati, k, campi, oggetto, seguito = "se invii di nuovo, vale l'ultimo invio.") {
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
                            seguito}));
          box.scrollIntoView({behavior: "smooth"});
          return true;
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
    return false;
  }

  /* ---------------------------------------------------------------- formazione */
  async function formazione() {
    const dati = await caricaDati();
    /* cap = capitano (simbolico, facoltativo): uno solo, sempre tra i titolari */
    let squadra = null, k = null, tit = [], pan = [], cap = null, avvisoCap = "";
    let rig = [];              /* ordine dei rigori scelto (titolari); vuoto = ordine normale */
    let riservato = null;      /* formazioni in vigore della squadra, decifrate col codice */
    const controllaCap = () => {         /* il capitano uscito dai titolari perde la fascia, con avviso */
      if (cap !== null && !tit.includes(cap)) { avvisoCap = `${nome(cap)} non è più titolare: niente capitano`; cap = null; }
      rig = rig.filter((i) => tit.includes(i));
    };
    /* come ordine_rigoristi in spareggi.py: prima i scelti, poi attaccanti, centrocampisti, difensori, portiere */
    const ordineRigori = () => [...rig, ...tit.filter((i) => !rig.includes(i)).sort((a, b) => ruolo(b) - ruolo(a))];
    /* rientri in attesa: p[5] = schierabile dalla giornata, p[6] = prestito schierabile fino alla giornata */
    /* con il codice si aggiungono gli scambi accettati non ancora applicati (riservati): chi entra e chi esce */
    let rosaSq = [], svuotata = null;
    const disponibili = () => rosaSq.filter((p) => (!p[5] || Number(giornata.value) >= p[5])
                                                       && (!p[6] || Number(giornata.value) <= p[6]));
    const ruolo = (id) => rosaSq.find((p) => p[0] === id)[2];
    const nome = (id) => rosaSq.find((p) => p[0] === id)[1];
    const giornata = $("giornata"), comp = $("competizione");
    dati.giornate.forEach((g) => giornata.append(el("option", {value: g.g, testo: `${g.g}ª giornata`})));
    const scelta = () => dati.giornate.find((x) => String(x.g) === giornata.value);
    function aggiornaGiornata() {
      const g = scelta();
      contoAllaRovescia(g && !g.provvisoria ? g.fine : null, "Tempo per inviare (conta l'ora di arrivo)",
                        () => { if (squadra) disegna(); });
      comp.innerHTML = "";
      comp.append(el("option", {value: 0, testo: "Tutte le competizioni"}));
      dati.competizioni.filter((c) => g && g.competizioni.includes(c.id))
        .forEach((c) => comp.append(el("option", {value: c.id, testo: c.nome})));
      const [data, ora] = g && g.scadenza ? g.scadenza.split(" ") : [];
      $("scadenza").textContent = g && g.scadenza
        ? `Scadenza: ${data.split("-").reverse().join("/")} alle ${ora}` + (g.partita ? ` (prima partita: ${g.partita})` : "")
        : "Scadenza non ancora fissata.";
    }
    function togliIndisponibili() {
      const ok = new Set(disponibili().map((p) => p[0]));
      tit = tit.filter((i) => ok.has(i)); pan = pan.filter((i) => ok.has(i));
      controllaCap();
    }
    giornata.addEventListener("change", () => {
      aggiornaGiornata();
      if (!squadra) return;
      dimenticaSvuotata();
      togliIndisponibili();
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
      const conRigori = (scelta() || {}).rigori && (v.rig || []).length;
      $("inviata-rigori").hidden = !conRigori;
      $("inviata-rigori").textContent = conRigori ? "Ordine dei rigori: "
        + v.rig.map((i) => ((v.tit || []).find((g) => g[0] === i) || [])[1]).filter(Boolean).join(", ") : "";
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
      rig = (v.rig || []).filter((i) => tit.includes(i));
      dimenticaSvuotata();
      disegna();
    }
    /* «Svuota» agisce solo sulla pagina; finché non si sceglie altro lo stesso pulsante annulla */
    function dimenticaSvuotata() {
      svuotata = null;
      $("svuota").textContent = "Svuota"; $("svuota-nota").hidden = true;
    }
    $("svuota").addEventListener("click", () => {
      if (svuotata) {
        [tit, pan, cap, rig] = svuotata;
        dimenticaSvuotata();
      } else {
        const prima = [tit, pan, cap, rig];
        tit = []; pan = []; cap = null; rig = []; avvisoCap = "";
        svuotata = prima;
        $("svuota").textContent = "Annulla"; $("svuota-nota").hidden = false;
      }
      disegna();
    });
    $("rigori-normale").addEventListener("click", () => { rig = []; disegna(); });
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
      if (scelta() && passata(scelta().fine)) e.push("la scadenza di questa giornata è passata");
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
                                  if (svuotata) dimenticaSvuotata();
                                  controllaCap(); disegna(); };
        const bott = (lettera, dove) => el("button", {class: `scelta ${stato === dove ? "attiva" : ""}`, testo: lettera,
          onclick: (ev) => { ev.stopPropagation(); metti(stato === dove ? "" : dove); }});
        /* tocco sulla riga: nessuno → titolare (panchina se gli 11 ci sono già) → panchina → nessuno */
        const prossimo = () => metti(stato === "t" ? "p" : stato === "p" ? "" : tit.length >= 11 ? "p" : "t");
        const segno = stato === "t" ? el("span", {class: "segno t", testo: p[0] === cap ? "T · C" : "T"})
          : stato === "p" ? el("span", {class: "segno p", testo: `P${pan.indexOf(p[0]) + 1}`}) : "";
        rosa.append(el("tr", {class: `cliccabile ${stato ? "scelto " + stato : ""}`, "data-id": p[0], onclick: prossimo},
          el("td", {}, el("span", {class: `ruolo r${p[2]}`, testo: SIGLA[p[2]]})),
          el("td", {class: "sx"}, p[1] + (p[4] === -2 ? " (prestito)" : "") + (p[5] ? (p[7] ? " (in arrivo da uno scambio)" : " (rientro dall'infortunio)") : "") + " ", segno),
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
      $("rigori").hidden = !(scelta() || {}).rigori || !tit.length;
      const lr = $("rigoristi"), ordine = ordineRigori(); lr.innerHTML = "";
      ordine.forEach((i, n) => lr.append(el("li", {},
        el("span", {class: `ruolo r${ruolo(i)}`, testo: SIGLA[ruolo(i)]}), " " + nome(i) + " ",
        n ? el("button", {class: "scelta", testo: "↑", title: "tira prima",
          onclick: () => { [ordine[n - 1], ordine[n]] = [ordine[n], ordine[n - 1]]; rig = ordine; disegna(); }}) : "")));
      $("rigori-stato").textContent = rig.length ? "Ordine scelto da te."
        : "Ora è l'ordine normale: attaccanti, centrocampisti, difensori, portiere.";
      $("rigori-normale").hidden = !rig.length;
      const er = errori(), ul = $("errori"); ul.innerHTML = "";
      er.forEach((x) => ul.append(el("li", {testo: x})));
      $("invia").disabled = er.length > 0;
      $("svuota").disabled = !svuotata && !tit.length && !pan.length;
    }
    $("invia").addEventListener("click", () => prepara(dati, k, {
      TIPO: "formazione", SQUADRA: squadra.id, COMPETIZIONE: comp.value, GIORNATA: giornata.value,
      TITOLARI: tit.map((i) => (i === cap ? `C${i}` : i)).join(","), PANCHINA: pan.join(",") + (rig.length && (scelta() || {}).rigori ? `|${rig.join(",")}` : "")},
      `Formazione ${squadra.nome}, giornata ${giornata.value} [${dati.marcatore}]`));
    accesso(dati, (s, kk) => {
      if (!s || s !== squadra) { tit = []; pan = []; cap = null; rig = []; avvisoCap = ""; dimenticaSvuotata(); rosaSq = s ? s.rosa : []; }
      squadra = s; k = kk; riservato = null;
      $("scelte").hidden = $("editor").hidden = !s;
      if (s) disegna();
      mostraInviata();
      if (s && kk && s.riservato) decifra(kk, s.riservato).then((r) => {
        if (k !== kk) return;               /* codice o squadra cambiati nel frattempo */
        riservato = r;
        const esce = new Map(r.escono || []);
        rosaSq = s.rosa.map((p) => (esce.has(p[0]) ? [...p.slice(0, 6), esce.get(p[0])] : p))
          .concat((r.entrano || []).map((p) => [...p, true]));
        togliIndisponibili(); disegna(); mostraInviata();
        if (!tit.length && !pan.length && !svuotata) caricaInviata();     /* l'editor parte dalla formazione in vigore */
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
      if (passata(s.fine)) e.push("la sessione è chiusa");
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
    contoAllaRovescia(s.fine, "Chiusura delle offerte", () => { if (squadra) aggiorna(); });
  }

  /* ---------------------------------------------------------------- scambi tra squadre */
  async function scambi() {
    const dati = await caricaDati();
    let squadra = null, k = null, cede = new Set(), riceve = new Set();
    const altra = $("altra"), verso = $("verso"), quanti = $("quanti");
    const controparte = () => dati.squadre.find((s) => String(s.id) === altra.value);
    const scambiabili = (s) => s.rosa.filter((p) => p[4] !== -2 && !p[5]);      /* niente prestiti né infortunati */
    /* giornata da cui varrebbe una proposta inviata adesso: la prima con il termine non ancora passato */
    const fineScambi = (g) => g.fine && g.fine - dati.scambi_ore * 3600;
    const utile = () => dati.giornate.find((g) => g.fine && !passata(fineScambi(g)));
    function mostraTermine() {
      const g = utile();
      $("termine").textContent = g
        ? `Uno scambio accettato entro il ${quando(fineScambi(g))} vale dalla ${g.g}ª giornata`
          + (g.provvisoria ? " (orario provvisorio: può cambiare)." : ".")
        : "Non ci sono giornate da cui uno scambio possa valere.";
      contoAllaRovescia(g && !g.provvisoria ? fineScambi(g) : null, "Tempo per concludere (conta l'ora di arrivo)",
                        () => setTimeout(() => { mostraTermine(); if (squadra) aggiorna(); }, 1500));
    }
    const quando = (fine) => new Date(fine * 1000).toLocaleString("it-IT", {timeZone: "Europe/Rome",
      day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit"}).replace(", ", " alle ");
    const crediti = () => Number(verso.value) * (Number(quanti.value) || 0);     /* > 0: li ricevo */
    const nomi = (s, ids) => s.rosa.filter((p) => ids.has(p[0])).map((p) => p[1]).join(", ");
    function errori() {
      const e = [], b = controparte();
      if (!k) e.push("inserisci il codice corretto");
      if (!b) { e.push("scegli l'altra squadra"); return e; }
      if (!cede.size || !riceve.size) e.push("scegli almeno un giocatore per parte");
      else if (dati.slot) {
        const conta = (s, ids, r) => s.rosa.filter((p) => ids.has(p[0]) && p[2] === r).length;
        [[squadra, cede, b, riceve], [b, riceve, squadra, cede]].forEach(([s, via, da, dentro]) => {
          const fuori = [1, 2, 3, 4].map((r) => [r, s.comp[r - 1], s.comp[r - 1] - conta(s, via, r) + conta(da, dentro, r), dati.slot[r - 1]])
            .filter(([, prima, dopo, slot]) => Math.abs(dopo - slot) > Math.abs(prima - slot))
            .map(([r, , dopo, slot]) => `${SIGLA[r]} ${dopo}/${slot}`);
          if (fuori.length) e.push(`composizione non rispettata: ${s.nome} avrebbe ${fuori.join(", ")}`);
        });
      }
      const c = crediti(), paga = c > 0 ? b : squadra;
      if (Number(verso.value) && !(Number.isInteger(Math.abs(c)) && Math.abs(c) >= 1)) e.push("numero di crediti non valido");
      else if (Math.abs(c) > paga.crediti) e.push(`${paga.nome} ha solo ${paga.crediti} crediti`);
      if (!utile()) e.push("non ci sono giornate da cui lo scambio possa valere");
      return e;
    }
    function aggiorna() {
      const b = controparte(), c = crediti(), er = errori(), ul = $("errori");
      $("n-cedi").textContent = cede.size ? `(${cede.size})` : ""; $("n-ricevi").textContent = riceve.size ? `(${riceve.size})` : "";
      $("riassunto").textContent = b && cede.size && riceve.size
        ? `Cedi ${nomi(squadra, cede)} e ricevi ${nomi(b, riceve)}` + (c ? `; ${c > 0 ? "ricevi" : "paghi"} ${Math.abs(c)} crediti.` : ".") : "";
      ul.innerHTML = ""; er.forEach((x) => ul.append(el("li", {testo: x})));
      $("invia").disabled = er.length > 0;
    }
    function elenco(box, s, scelti) {
      box.innerHTML = "";
      if (!s) { box.append(el("p", {class: "nota", testo: "Scegli prima la squadra."})); return; }
      scambiabili(s).sort((a, b) => a[2] - b[2] || a[1].localeCompare(b[1])).forEach((p) => {
        const c = el("input", {type: "checkbox", "data-id": p[0]});
        c.addEventListener("change", () => { if (c.checked) scelti.add(p[0]); else scelti.delete(p[0]); aggiorna(); });
        box.append(el("label", {}, c, el("span", {class: `ruolo r${p[2]}`, testo: SIGLA[p[2]]}), el("span", {testo: p[1]}),
                      el("small", {testo: p[3] || ""})));
      });
    }
    altra.addEventListener("change", () => { riceve.clear(); elenco($("rosa-altra"), controparte(), riceve); aggiorna(); });
    verso.addEventListener("change", () => { quanti.disabled = !Number(verso.value); aggiorna(); });
    quanti.addEventListener("input", aggiorna);
    const SEGUITO = "le due squadre ricevono un'email di conferma.";
    $("invia").addEventListener("click", () => {
      const b = controparte();
      prepara(dati, k, {TIPO: "scambio", SQUADRA: squadra.id, ALTRA: b.id, CEDE: [...cede].join(","),
                        RICEVE: [...riceve].join(","), CONGUAGLIO: crediti()},
              `Proposta di scambio ${squadra.nome} - ${b.nome} [${dati.marcatore}]`, SEGUITO);
    });

    const STATI = {proposto: "in attesa di risposta", accettato: "accettato, da applicare", applicato: "concluso",
                   rifiutato: "rifiutato", ritirato: "ritirato", scaduto: "scaduto", annullato: "annullato"};
    function mostraProposte(r) {
      const box = $("elenco-proposte"); box.innerHTML = "";
      $("proposte").hidden = !r;
      if (!r) return;
      $("proposte-agg").textContent = `Aggiornate al ${r.aggiornato}.`;
      if (!r.scambi.length) box.append(el("p", {class: "vuoto", testo: "Nessuna proposta."}));
      r.scambi.forEach((p) => {
        const lista = (gg) => gg.map((g) => `${g[1]} (${SIGLA[g[2]]})`).join(", ");
        const aperta = p.stato === "proposto" && !passata(p.fine);
        const stato = p.stato === "proposto" && !aperta ? "scaduto" : p.stato;
        const card = el("div", {class: `proposta ${aperta ? "aperta" : ""}`, "data-codice": p.codice},
          el("p", {}, el("b", {testo: p.mia ? `Proposta a ${p.altra}` : `Proposta da ${p.altra}`}), ` · ${STATI[stato]}`),
          el("p", {testo: `Cedi: ${lista(p.cede)}`}), el("p", {testo: `Ricevi: ${lista(p.riceve)}`}));
        if (p.crediti) card.append(el("p", {testo: `Crediti: ${p.crediti > 0 ? "ricevi" : "paghi"} ${Math.abs(p.crediti)}`}));
        if (aperta && p.entro) card.append(el("p", {class: "nota", testo: `Da concludere entro il ${p.entro}; vale dalla ${p.giornata}ª giornata.`}));
        if (p.stato === "accettato") card.append(el("p", {class: "nota", testo: `Si applica appena è calcolata la giornata precedente; vale dalla ${p.giornata}ª giornata.`}));
        if (p.nota) card.append(el("p", {class: "nota", testo: p.nota}));
        p.avvisi.forEach((a) => card.append(el("p", {class: "nota", testo: a})));
        if (aperta) {
          const azione = (risposta, testo, domanda, classe = "") => el("button", {class: `bottone ${classe}`, "data-risposta": risposta, testo,
            onclick: async () => {
              if (passata(p.fine)) { mostraProposte(r); return; }
              if (!window.confirm(domanda)) return;
              const bottoni = [...card.querySelectorAll("button")];
              bottoni.forEach((b) => { b.disabled = true; });
              const inviato = await prepara(dati, k, {TIPO: "risposta", SQUADRA: squadra.id, PROPOSTA: p.codice, RISPOSTA: risposta},
                `Risposta a una proposta di scambio, ${squadra.nome} [${dati.marcatore}]`, SEGUITO);
              if (inviato) card.append(el("p", {class: "nota", testo: "Risposta inviata: la pagina si aggiorna entro pochi minuti."}));
              else bottoni.forEach((b) => { b.disabled = false; });
            }});
          if (p.mia) card.append(azione("ritira", "Ritira", "Ritirare la proposta?", "secondario"));
          else card.append(azione("accetta", "Accetta", `Accettare lo scambio con ${p.altra}? Si applica senza altre conferme.`),
                           azione("rifiuta", "Rifiuta", `Rifiutare la proposta di ${p.altra}?`, "secondario"));
        }
        box.append(card);
      });
    }
    mostraTermine();
    accesso(dati, (s, kk) => {
      const cambiata = s !== squadra;
      squadra = s; k = kk;
      $("editor").hidden = !s;
      mostraProposte(null);
      if (!s) return;
      if (cambiata) {
        cede.clear(); riceve.clear();
        altra.innerHTML = ""; altra.append(el("option", {value: "", testo: "— scegli —"}));
        dati.squadre.filter((x) => x.id !== s.id).forEach((x) => altra.append(el("option", {value: x.id, testo: x.nome})));
        elenco($("rosa-mia"), s, cede); elenco($("rosa-altra"), null, riceve);
      }
      aggiorna();
      if (kk && s.riservato) decifra(kk, s.riservato).then((r) => { if (k === kk) mostraProposte(r); }).catch(() => {});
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

  return {formazione, offerte, rientro, scambi, _chiave: chiave, _hmac: hmac, _canonico: canonico, _decifra: decifra};
})();
