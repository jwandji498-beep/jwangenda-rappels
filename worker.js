/* Jwangenda, petit serveur, version 7 (janvier 2027). Six services :
   1. les rappels : l'adresse de notification d'un appareil et des heures. À l'heure dite, un signal vide part ; c'est le téléphone qui affiche le texte.
   2. la boîte : l'agenda d'une personne qui relie deux appareils, chiffré avant de partir. Le code qui l'ouvre ne vient jamais ici.
   3. le groupe : les heures occupées de chaque membre, chiffrées elles aussi.
   4. le compte : il redonne le code de la boîte à qui se connecte.
      Par courriel ou téléphone, le code est chiffré avec le mot de passe : ni l'adresse, ni le numéro, ni le mot de passe ne viennent ici.
      Par Google, il n'y a pas de mot de passe : le serveur garde donc le code lui-même. C'est écrit dans la page Confidentialité.
   5. le salon : la discussion et les documents d'un groupe, chiffrés avant de partir. Le serveur voit un numéro de membre tiré au sort, l'heure et la taille. Jamais le contenu.
   6. le réseau : les fiches des groupes ouverts et les annonces. Elles sont écrites en clair, puisqu'elles sont faites pour être vues.
      Les demandes qu'on y envoie sont chiffrées pour la personne qui les reçoit. */
import { DurableObject } from 'cloudflare:workers';

const MAX_HEURES = 250, HORIZON = 62 * 864e5, MAX_CORPS = 6000, RETARD_MAX = 30 * 6e4;
const HOTES = [/^fcm\.googleapis\.com$/, /^updates\.push\.services\.mozilla\.com$/, /^web\.push\.apple\.com$/, /^[a-z0-9-]+\.notify\.windows\.com$/];
const b64 = x => btoa(String.fromCharCode(...new Uint8Array(x))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const texte64 = s => b64(new TextEncoder().encode(s));

const MAX_PAQUET = 1500000, MAX_FICHE = 30000, MAX_MEMBRES = 300, JOUR = 864e5;
const empreinte = async s => b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));

/* Une même connexion. En IPv6, un seul appareil change d'adresse autant qu'il veut : on ne garde que le début, celui que donne le fournisseur */
const connexion = req => {
  const a = req.headers.get('CF-Connecting-IP') || ''; if (!a.includes(':') || a.includes('.')) return 'ip:' + a; const [g, d] = a.split('::').map(x => x ? x.split(':') : []), l = d ? [...g, ...Array(Math.max(0, 8 - g.length - d.length)).fill('0'), ...d] : g, n = k => parseInt(l[k] || '0', 16) || 0;
  return 'ip:' + [n(0), n(1), n(2), n(3) >> 8].map(x => x.toString(16)).join(':');
};

/* On n'écrit qu'aux vrais services de notification : le serveur ne peut pas servir à viser un autre site */
function adresseValide(a, env) {
  if (typeof a !== 'string' || a.length > 1200) return false;
  let u; try { u = new URL(a); } catch { return false; }
  if (env.HOTE_ESSAI && u.host === env.HOTE_ESSAI) return true; // seulement pour les essais, jamais défini en ligne
  return u.protocol === 'https:' && !u.port && !u.username && !u.password && HOTES.some(h => h.test(u.hostname));
}

/* Une demande vers la poste, dix secondes au plus. Le minuteur s'arrête dès la réponse : sinon l'objet resterait éveillé pour rien */
async function poster(url, o) { const c = new AbortController(), m = setTimeout(() => c.abort(), 10000); try { const r = await fetch(url, { method: 'POST', redirect: 'manual', signal: c.signal, ...o }); await r.body?.cancel(); return r.status; } catch { return 599; } finally { clearTimeout(m); } }

/* La clé qui signe les envois : créée toute seule au premier démarrage, elle ne sort jamais d'ici */
export class Coffre extends DurableObject {
  async cles() {
    let k = await this.ctx.storage.get('cles');
    if (!k) await this.ctx.blockConcurrencyWhile(async () => {
      k = await this.ctx.storage.get('cles'); if (k) return;
      const p = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      k = { privee: await crypto.subtle.exportKey('jwk', p.privateKey), publique: b64(await crypto.subtle.exportKey('raw', p.publicKey)) };
      await this.ctx.storage.put('cles', k);
    });
    return k;
  }
  async publique() { return (await this.cles()).publique; }
  async signer(origine, site) {
    const k = await this.cles(), cle = await crypto.subtle.importKey('jwk', k.privee, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const corps = texte64('{"typ":"JWT","alg":"ES256"}') + '.' + texte64(JSON.stringify({ aud: origine, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: site }));
    const s = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, cle, new TextEncoder().encode(corps));
    return `vapid t=${corps}.${b64(s)}, k=${k.publique}`;
  }
}

/* Un objet par appareil : ses prochaines heures, et un réveil sur la première */
export class Appareil extends DurableObject {
  async planifier(adresse, heures) {
    if (!heures.length) { await this.oublier(); return 0; }
    await this.ctx.storage.put({ adresse, heures, essais: 0 }); await this.ctx.storage.setAlarm(heures[0]); return heures.length;
  }
  async oublier() { await this.ctx.storage.deleteAlarm(); await this.ctx.storage.deleteAll(); }
  async essayer(adresse) {
    const n = Date.now(), der = await this.ctx.storage.get('dernierEssai') || 0; if (n - der < 15000) return 429;
    await this.ctx.storage.put('dernierEssai', n); const r = await this.envoyer(adresse);
    if (!(await this.ctx.storage.get('heures'))) await this.ctx.storage.setAlarm(n + 60000); return r; // sans rappel prévu, tout est effacé une minute après
  }
  async envoyer(adresse) {
    const coffre = this.env.COFFRE.get(this.env.COFFRE.idFromName('cle'));
    try { return await poster(adresse, { headers: { Authorization: await coffre.signer(new URL(adresse).origin, this.env.SITE), TTL: '1800', Urgency: 'high', 'Content-Length': '0' } }); } catch { return 599; }
  }
  async alarm() {
    const e = await this.ctx.storage.get(['adresse', 'heures', 'essais']), adresse = e.get('adresse'), heures = e.get('heures') || []; if (!adresse) return this.oublier();
    const n = Date.now(), dues = heures.filter(h => h <= n + 1000), reste = heures.filter(h => h > n + 1000), fraiches = dues.some(h => n - h < RETARD_MAX);
    if (fraiches) {
      const st = await this.envoyer(adresse);
      if (st === 404 || st === 410) return this.oublier(); // l'appareil s'est désabonné
      if (st === 429 || st >= 500) { const essais = (e.get('essais') || 0) + 1; if (essais <= 5) { await this.ctx.storage.put('essais', essais); await this.ctx.storage.setAlarm(n + essais * 30000); return; } }
    }
    if (!reste.length) return this.oublier(); // plus rien à faire sonner : on ne garde rien
    await this.ctx.storage.put({ heures: reste, essais: 0 }); await this.ctx.storage.setAlarm(reste[0]);
  }
}

/* Pas plus de tant de demandes par minute sur le même objet */
class Freine extends DurableObject {
  trop(max) { const m = Math.floor(Date.now() / 6e4); if (this.min !== m) { this.min = m; this.nb = 0; } return ++this.nb > (this.env.HOTE_ESSAI ? 1e6 : max); }
}

/* L'agenda d'une personne, chiffré. « n » compte les versions : on ne remplace que celle qu'on a lue, sinon l'appareil relit et recommence */
export class Boite extends Freine {
  async lire(n) {
    if (this.trop(120)) return { s: 429 }; const m = await this.ctx.storage.get('meta'); if (!m) return { s: 404 };
    if (Date.now() - m.vu > 7 * JOUR) await this.ctx.storage.put('meta', { ...m, vu: Date.now() });
    return m.n === n ? { s: 204, n } : { s: 200, n: m.n, x: await this.ctx.storage.get('x') };
  }
  async ecrire(n, jeton, x, court) {
    if (this.trop(120)) return { s: 429 }; const j = await empreinte(jeton), m = await this.ctx.storage.get('meta');
    if (m && m.j !== j) return { s: 403 }; if ((m ? m.n : 0) !== n) return { s: 409, n: m ? m.n : 0 };
    await this.ctx.storage.put({ meta: { n: n + 1, j, vu: Date.now(), ...(court ? { court: 1 } : {}) }, x }); if (!m) await this.ctx.storage.setAlarm(Date.now() + (court ? 36e5 : 90 * JOUR)); return { s: 200, n: n + 1 };
  }
  async effacer(jeton) { const m = await this.ctx.storage.get('meta'); if (m && m.j !== await empreinte(jeton)) return { s: 403 }; await this.vider(); return { s: 200 }; }
  async existe() { return !!(await this.ctx.storage.get('meta')); }
  async tient(jeton) { const m = await this.ctx.storage.get('meta'); return !!m && !m.court && m.j === await empreinte(jeton); } // est-ce bien quelqu'un qui a le code ?
  async vider() { await this.ctx.storage.deleteAlarm(); await this.ctx.storage.deleteAll(); }
  async alarm() { const m = await this.ctx.storage.get('meta'); if (!m || m.court || Date.now() - m.vu > 365 * JOUR) return this.vider(); await this.ctx.storage.setAlarm(Date.now() + 90 * JOUR); } // un an sans visite : effacé. Un mot de passage entre deux appareils (« court ») ne dure qu'une heure
}

/* ---------- Envoyer un signal à un téléphone, avec un petit mot chiffré que lui seul peut ouvrir (RFC 8291) ---------- */
const colle = (...l) => { const r = new Uint8Array(l.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of l) { r.set(x, i); i += x.length; } return r; }, octets = s => new TextEncoder().encode(s);
async function tirer(brut, sel, info, n) { return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: sel, info: colle(octets(info[0]), ...info.slice(1)) }, await crypto.subtle.importKey('raw', brut, 'HKDF', false, ['deriveBits']), n * 8)); }
async function emballer(p, s, texte) {
  const eux = deB64(p), moi = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']), pub = new Uint8Array(await crypto.subtle.exportKey('raw', moi.publicKey)), sel = crypto.getRandomValues(new Uint8Array(16));
  const commun = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: await crypto.subtle.importKey('raw', eux, { name: 'ECDH', namedCurve: 'P-256' }, false, []) }, moi.privateKey, 256));
  const base = await tirer(commun, deB64(s), ['WebPush: info\0', eux, pub], 32), cle = await tirer(base, sel, ['Content-Encoding: aes128gcm\0'], 16), iv = await tirer(base, sel, ['Content-Encoding: nonce\0'], 12);
  const corps = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await crypto.subtle.importKey('raw', cle, 'AES-GCM', false, ['encrypt']), colle(octets(texte), new Uint8Array([2]))));
  return colle(sel, new Uint8Array([0, 0, 16, 0, pub.length]), pub, corps);
}
/* l : [{ a : adresse, p, s : ses clés, m : le mot }]. Rend les adresses qui n'existent plus */
async function sonner(env, l) {
  const coffre = env.COFFRE.get(env.COFFRE.idFromName('cle')), signes = {}, morts = [];
  await Promise.all(l.map(async x => {
    try {
      const o = new URL(x.a).origin, corps = await emballer(x.p, x.s, JSON.stringify(x.m)); signes[o] = signes[o] || coffre.signer(o, env.SITE);
      const st = await poster(x.a, { headers: { Authorization: await signes[o], TTL: x.ttl || '43200', Urgency: 'high', 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream' }, body: corps }); if (st === 404 || st === 410) morts.push(x.a);
    } catch { } // un téléphone injoignable n'empêche pas les autres de sonner
  }));
  return morts;
}
const abonnementValide = (d, env) => adresseValide(d.adresse, env) && /^[\w-]{87}$/.test(d.p || '') && /^[\w-]{22}$/.test(d.s || '');

/* Un groupe : une fiche chiffrée par membre, chacun ne peut changer que la sienne. Et son salon : les messages, les documents, qui s'en occupe.
   « sal » : ad : les responsables, e : la marque du mot d'entrée (vide : le lien suffit), x : ce mot, chiffré pour les membres,
             f : la fiche publique, fx : ses clés, chiffrées pour les responsables, o : le poids des documents, j : le jour et le numéro du premier message du jour */
const MAX_FIL = 3000, MAX_MOT = 30000, MAX_DOC = 11e6, MORCEAU = 921600, PLACE_GROUPE = 1e8, PLACE_SEUL = 2e7, VIE_DOC = 120 * JOUR, VIE_VOIX = 30 * JOUR, VIE_HABIT = 5 * 365 * JOUR, APPEL_MAX = 6, PAR_JOUR = 3000, SONNE_MAX = 8, VOIX_LOT = 3000, VOIX_GROUPE = 150000; // huit téléphones par réveil : l'offre gratuite compte 10 ms de calcul à chaque fois
export class Groupe extends Freine {
  async lire(v, e) {
    if (this.trop(600)) return { s: 429 }; const n = await this.ctx.storage.get('v'); if (!n) return { s: 404 }; if (!await this.entre(e)) return { s: 403 }; if (n === v) return { s: 204 };
    const f = {}; (await this.ctx.storage.list({ prefix: 'f:' })).forEach((x, k) => { f[k.slice(2)] = { t: x.t, x: b64(x.x) }; }); return { s: 200, v: n, f };
  }
  async ecrire(qui, jeton, x, e) {
    if (this.trop(600)) return { s: 429 }; const j = await empreinte(jeton), a = await this.ctx.storage.get('f:' + qui), n = await this.ctx.storage.get('v') || 0;
    if (a && a.j !== j) return { s: 403 }; if (!a && (!await this.entre(e) || await this.ctx.storage.get('p:' + qui))) return { s: 403 }; const nb = a ? 0 : (await this.ctx.storage.list({ prefix: 'f:' })).size; if (!a && nb >= MAX_MEMBRES) return { s: 409 }; const v = Math.max(n + 1, Date.now()); // jamais deux fois le même numéro, même si le groupe s'est vidé entre-temps
    await this.ctx.storage.put({ ['f:' + qui]: { j, t: Date.now(), x, v, n: a ? a.n || 0 : Date.now() }, v }); if (!n) await this.reveiller('menage', Date.now() + 30 * JOUR);
    if (!a) { const m = await this.sal(); if (!n && !m.ad.length) { m.ad = [qui]; await this.garder(); } else await this.dire(2, qui, 'entre'); await this.compter(nb + 1); }
    return { s: 200, v };
  }
  async quitter(qui, jeton) {
    const a = await this.ctx.storage.get('f:' + qui); if (!a) return { s: 200 }; if (a.j !== await empreinte(jeton)) return { s: 403 };
    await this.ctx.storage.put('p:' + qui, { t: Date.now(), d: 'sort' }); await this.sortir([qui], 'sort'); return { s: 200 };
  }
  /* Quelqu'un part, ou ne vient plus. S'il ne reste pas de responsable, le plus ancien membre le devient. S'il ne reste personne, tout s'efface */
  async sortir(l, mot) {
    await this.ctx.storage.delete(l.flatMap(q => ['f:' + q, 'l:' + q, 's:' + q])); this.couper(w => l.includes(this.de(w)), mot);
    const reste = await this.ctx.storage.list({ prefix: 'f:' }); if (!reste.size) return this.vider(); const m = await this.sal(), ad = m.ad.filter(q => reste.has('f:' + q));
    this.table(); for (const q of l) { this.sql('DELETE FROM cloche WHERE q=?', q); this.sql('DELETE FROM habit WHERE k=?', 'p:' + q); } await this.ctx.storage.put('v', Math.max((await this.ctx.storage.get('v') || 0) + 1, Date.now()));
    if (m.ad.length && !ad.length) ad.push([...reste].sort((x, y) => (x[1].n || 0) - (y[1].n || 0))[0][0].slice(2)); if (ad.join() !== m.ad.join()) { m.ad = ad; await this.garder(); }
    for (const q of l) await this.dire(2, q, mot); await this.compter(reste.size);
  }
  /* Plus personne, ou des gens qui ne viennent plus depuis trois mois : on ne garde rien pour rien. Pareil pour les vieux documents */
  async menage() {
    const vieux = [...await this.ctx.storage.list({ prefix: 'f:' })].filter(([, x]) => Date.now() - x.t > 90 * JOUR).map(([k]) => k.slice(2)); if (vieux.length) await this.sortir(vieux, 'sort'); if (!await this.ctx.storage.get('v')) return;
    const partis = [...await this.ctx.storage.list({ prefix: 'p:' })].filter(([, x]) => Date.now() - x.t > 90 * JOUR).map(([k]) => k); if (partis.length) await this.ctx.storage.delete(partis);
    if (!await this.ctx.storage.get('sal')) return; await this.trier(); const f = this.sql('SELECT MIN(CASE WHEN v=1 THEN t+? WHEN v=2 THEN t+? ELSE t+? END) AS t FROM doc', VIE_VOIX, VIE_HABIT, VIE_DOC)[0].t; if (f) await this.reveiller('menage', Math.max(Date.now() + JOUR / 24, f + 1000)); // le jour où le plus vieux document arrive au bout, on repasse
  }
  async trier() { this.table(); const n = Date.now(), l = this.sql('SELECT d FROM doc WHERE (t<? AND v<>2) OR (v=1 AND t<?) OR (ok=0 AND t<?) OR (t<? AND d NOT IN (SELECT d FROM fil WHERE d IS NOT NULL) AND d NOT IN (SELECT d FROM habit WHERE d IS NOT NULL))', n - VIE_DOC, n - VIE_VOIX, n - JOUR / 12, n - JOUR).map(x => x.d); if (l.length) await this.jeter(l); }
  async vider() {
    const m = await this.sal(), r = this.env.RESEAU && this.env.RESEAU.get(this.env.RESEAU.idFromName('tout')); this.couper(() => true, 'dissous');
    await this.ctx.storage.deleteAlarm(); await this.ctx.storage.deleteAll(); this.m = this.gid = this.der = this.rel = null; this.pret = false; if (r) { if (m.o) await r.place(-m.o); if (m.f) await r.enlever(m.f); }
  }
  couper(qui, d) { for (const w of this.ctx.getWebSockets()) if (qui(w)) try { w.send(JSON.stringify({ a: 'fini', d })); w.close(4003, d); } catch { } }
  /* Un seul réveil par objet : on y range le ménage et les sonneries. On barre d'abord, on fait ensuite : ce qui arrive entre-temps se réinscrit */
  async reveiller(quoi, quand) { const r = await this.ctx.storage.get('reveils') || {}; if (r[quoi] && r[quoi] <= quand && r[quoi] > Date.now()) return; r[quoi] = quand; await this.ctx.storage.put('reveils', r); await this.ctx.storage.setAlarm(Math.min(...Object.values(r))); }
  async alarm() {
    const r = await this.ctx.storage.get('reveils') || { menage: 0 }, n = Date.now() + 500, sonne = r.sonne && r.sonne <= n, appel = r.appel && r.appel <= n, veille = r.veille && r.veille <= n, menage = r.menage == null || r.menage <= n; // les groupes d'avant la version 4 n'ont pas cette liste : leur réveil, c'est le ménage
    if (sonne) delete r.sonne; if (appel) delete r.appel; if (veille) delete r.veille; if (menage) r.menage = Date.now() + 30 * JOUR; await this.ctx.storage.put('reveils', r); if (menage) await this.menage(); if (!await this.ctx.storage.get('v')) return this.vider();
    if (appel && await this.appeler()) await this.reveiller('appel', Date.now() + 100); if (veille) await this.veiller(); if (sonne && await this.carillon()) await this.reveiller('sonne', Date.now() + 200); await this.ctx.storage.setAlarm(Math.min(...Object.values(await this.ctx.storage.get('reveils'))));
  }

  /* ---------- Le salon ---------- */
  sql(q, ...a) { return [...this.ctx.storage.sql.exec(q, ...a)]; }
  table() {
    if (this.pret) return; this.pret = true; this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS fil (i INTEGER PRIMARY KEY, q TEXT, t INTEGER, g INTEGER, x TEXT, d TEXT, c TEXT);
      CREATE TABLE IF NOT EXISTS doc (d TEXT PRIMARY KEY, q TEXT, t INTEGER, n INTEGER, o INTEGER, ok INTEGER, v INTEGER) WITHOUT ROWID; CREATE TABLE IF NOT EXISTS morceau (k TEXT PRIMARY KEY, x BLOB); CREATE TABLE IF NOT EXISTS cloche (a TEXT PRIMARY KEY, q TEXT, p TEXT, s TEXT) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS habit (k TEXT PRIMARY KEY, v INTEGER, x TEXT, d TEXT) WITHOUT ROWID`);
  }
  async sal() { if (this.m) return this.m; this.lecture = this.lecture || this.ctx.storage.get('sal'); const x = await this.lecture; this.lecture = null; return this.m = this.m || Object.assign({ ad: [], e: '', x: '', f: '', fx: '', o: 0, j: null }, x); } // une seule copie en mémoire, même si deux demandes la lisent en même temps
  garder() { return this.ctx.storage.put('sal', this.m); }
  async entre(e) { const m = await this.sal(); return !m.e || (typeof e === 'string' && e.length < 80 && m.e === await empreinte(e)); }
  dernier() { if (this.der == null) this.der = this.sql('SELECT MAX(i) AS i FROM fil')[0].i || 0; return this.der; }
  fiche(w) { try { return w.deserializeAttachment() || {}; } catch { return {}; } }
  de(w) { return this.fiche(w).q; }
  presents() { return [...new Set(this.ctx.getWebSockets().filter(w => w.readyState === 1 && !this.fiche(w).ap).map(w => this.de(w)))]; }
  crier(o, sauf, tous) { const x = JSON.stringify(o); for (const w of this.ctx.getWebSockets()) if (w !== sauf && (tous || !this.fiche(w).ap)) try { w.send(x); } catch { } }
  async compter(n) { const m = await this.sal(); if (m.f && this.env.RESEAU) await this.env.RESEAU.get(this.env.RESEAU.idFromName('tout')).effectif(m.f, n); }
  /* g : 0 un message, 1 une réaction, 2 un mouvement du groupe, 3 un message retiré (d : lequel) */
  async dire(g, q, d, x, c) {
    this.table(); const i = this.dernier() + 1, t = Date.now(); this.sql('INSERT INTO fil (i,q,t,g,x,d,c) VALUES (?,?,?,?,?,?,?)', i, q, t, g, x || null, d || null, c || null); this.der = i;
    if (i % 100 === 0) { const vieux = this.sql('SELECT d FROM fil WHERE i<=? AND g=0 AND d IS NOT NULL', i - MAX_FIL).map(z => z.d); if (vieux.length) await this.jeter(vieux); this.sql('DELETE FROM fil WHERE i<=?', i - MAX_FIL); }
    const m = { i, q, t, g, x: x || undefined, d: d || undefined }; this.crier({ a: 'm', m }); return m;
  }
  async jeter(l) {
    let o = 0; for (const d of l) { const x = this.sql('SELECT n,o FROM doc WHERE d=?', d)[0]; if (!x) continue; o += x.o; for (let i = 0; i < x.n; i++) this.sql('DELETE FROM morceau WHERE k=?', d + i); this.sql('DELETE FROM doc WHERE d=?', d); }
    if (o) { const m = await this.sal(); m.o = Math.max(0, m.o - o); await this.garder(); await this.env.RESEAU.get(this.env.RESEAU.idFromName('tout')).place(-o); }
  }
  async membre(q, jeton) { if (!/^[0-9a-f]{16}$/.test(q || '') || typeof jeton !== 'string') return null; const a = await this.ctx.storage.get('f:' + q); return a && a.j === await empreinte(jeton) ? a : null; }

  /* Tout passe par ici : { m : le membre, j : sa preuve, a : ce qu'il veut } */
  async salon(d, gid) {
    if (this.trop(1500)) return { s: 429 }; const moi = await this.membre(d.m, d.j); if (!moi) { const p = await this.ctx.storage.get('p:' + d.m); return await this.ctx.storage.get('v') ? { s: 403, ...(p ? { pq: p.d } : {}) } : { s: 404 }; } this.table();
    if (!this.gid) { this.gid = gid; if (!await this.ctx.storage.get('gid')) await this.ctx.storage.put('gid', gid); } // l'objet ne connaît pas son propre nom : il lui en faut un pour dire au téléphone de quel groupe il parle
    const m = await this.sal(), chef = m.ad.includes(d.m), q = d.m, ent = v => Math.max(0, Math.floor(+v) || 0);
    switch (d.a) {
      case 'etat': { const lu = await this.ctx.storage.get('l:' + q) || 0; return { s: 200, der: this.dernier(), lu, nb: this.sql('SELECT COUNT(*) AS n FROM (SELECT 1 FROM fil WHERE i>? AND g=0 AND x IS NOT NULL AND q<>? LIMIT 100)', lu, q)[0].n, v: await this.ctx.storage.get('v'), ad: m.ad, x: m.x, f: m.f, o: m.o, max: PLACE_GROUPE, hv: this.sql('SELECT MAX(v) AS v FROM habit')[0].v || 0, ...(chef ? { fx: m.fx } : {}), la: this.presents(), ap: await this.etatAppel(), cl: this.sql('SELECT 1 FROM cloche WHERE a=?', String(d.adresse || '')).length }; }
      case 'fil': { const l = d.av ? this.sql('SELECT i,q,t,g,x,d FROM fil WHERE i<? ORDER BY i DESC LIMIT 60', ent(d.av)).reverse() : ent(d.ap) ? this.sql('SELECT i,q,t,g,x,d FROM fil WHERE i>? ORDER BY i LIMIT 200', ent(d.ap)) : this.sql('SELECT i,q,t,g,x,d FROM fil ORDER BY i DESC LIMIT 60').reverse(); return { s: 200, l, der: this.dernier() }; }
      case 'gens': { const dep = ent(d.dep), f = {}, ids = []; (await this.ctx.storage.list({ prefix: 'f:' })).forEach((x, k) => { ids.push(k.slice(2)); if ((x.v || x.t) > dep) f[k.slice(2)] = { t: x.t, x: b64(x.x) }; }); return { s: 200, v: await this.ctx.storage.get('v'), ids, f }; }
      case 'lu': { const i = Math.min(ent(d.i), this.dernier()), a = await this.ctx.storage.get('l:' + q) || 0; if (i > a) { await this.ctx.storage.put('l:' + q, i); for (const w of this.ctx.getWebSockets(q)) try { w.send(JSON.stringify({ a: 'lu', i })); } catch { } } return { s: 200 }; }
      case 'mot': return this.mot(q, d, m);
      case 'oter': { const x = this.sql('SELECT i,q,d,g,x FROM fil WHERE i=?', ent(d.i))[0]; if (!x || x.g !== 0 || x.x === null) return { s: 200 }; if (x.q !== q && !chef) return { s: 403 }; this.sql('UPDATE fil SET x=NULL, d=NULL WHERE i=?', x.i); if (x.d) await this.jeter([x.d]); await this.dire(3, q, String(x.i)); return { s: 200 }; }
      case 'cloche': { this.sql('DELETE FROM cloche WHERE a=?', String(d.adresse).slice(0, 1200)); if (d.non) return { s: 200 }; if (!abonnementValide(d, this.env)) return { s: 400 }; if (this.sql('SELECT COUNT(*) AS n FROM cloche WHERE q=?', q)[0].n >= 6) this.sql('DELETE FROM cloche WHERE a=(SELECT a FROM cloche WHERE q=? LIMIT 1)', q); this.sql('INSERT INTO cloche (a,q,p,s) VALUES (?,?,?,?)', d.adresse, q, d.p, d.s); return { s: 200 }; }
      case 'relais': return { s: 200, l: await this.relais() };
      case 'habit': { const l = this.sql('SELECT k,v,x,d FROM habit WHERE v>? ORDER BY v LIMIT 60', ent(d.de)); return { s: 200, l, reste: l.length === 60 }; }
      case 'parer': return this.parer(q, d);
      case 'prendre': if (m.ad.length) return { s: 409 }; m.ad = [q]; await this.garder(); await this.dire(2, q, 'resp'); return { s: 200 };
    }
    if (!chef) return { s: 403 }; const qui = /^[0-9a-f]{16}$/.test(d.q || '') && await this.ctx.storage.get('f:' + d.q) ? d.q : '', marque = /^[\w-]{43}$/.test(d.he || '') && /^[\w-]{40,400}$/.test(d.x || '');
    switch (d.a) {
      case 'exclure': if (!qui || qui === q || !marque) return { s: 400 }; m.e = d.he; m.x = d.x; await this.garder(); await this.ctx.storage.put('p:' + qui, { t: Date.now(), d: 'exclu' }); await this.sortir([qui], 'exclu'); return { s: 200 }; // le lien d'avant ne laisse plus entrer personne
      case 'entree': if (!marque) return { s: 400 }; m.e = d.he; m.x = d.x; await this.garder(); this.crier({ a: 'etat' }); return { s: 200 };
      case 'resp': if (!qui) return { s: 400 }; if (d.v) { if (!m.ad.includes(qui) && m.ad.length < 12) { m.ad.push(qui); await this.dire(2, qui, 'resp'); } } else { if (m.ad.length < 2) return { s: 409 }; m.ad = m.ad.filter(x => x !== qui); this.crier({ a: 'etat' }); } await this.garder(); return { s: 200 };
      case 'fiche': m.f = /^[\w-]{12}$/.test(d.f || '') ? d.f : ''; m.fx = m.f && typeof d.x === 'string' ? d.x.slice(0, 2000) : ''; await this.garder(); if (m.f) await this.compter((await this.ctx.storage.list({ prefix: 'f:' })).size); this.crier({ a: 'etat' }); return { s: 200 };
      case 'dissoudre': await this.vider(); return { s: 200 };
    }
    return { s: 400 };
  }
  /* L'habit du groupe. « h » : sa photo, sa couleur et son fond, que tout le monde peut changer ; « p:<membre> » : le portrait d'une personne, qu'elle seule peut changer.
     Tout est scellé. La grande photo du fond voyage comme un document (v : 2), et reste tant que l'habit en parle */
  async parer(q, d) {
    const k = d.k === 'h' ? 'h' : d.k === 'p' ? 'p:' + q : '', x = d.x || '', ph = k === 'h' && d.d ? String(d.d) : ''; if (!k || typeof x !== 'string' || x.length > (k === 'h' ? 40000 : 16000) || (x && !/^[\w-]{40,}$/.test(x))) return { s: 400 };
    const h = this.hab = this.hab || {}, hr = Math.floor(Date.now() / 36e5); if (h.h !== hr) { h.h = hr; h.n = {}; } if ((h.n[q] = (h.n[q] || 0) + 1) > (this.env.HOTE_ESSAI ? 400 : 30)) return { s: 429 };
    const la = this.sql('SELECT d FROM habit WHERE k=?', k)[0]; if (ph) { const z = this.sql('SELECT q,ok,v FROM doc WHERE d=?', ph)[0]; if (!z || !z.ok || z.v !== 2 || (z.q !== q && !(la && la.d === ph))) return { s: 400 }; }
    const v = Math.max((this.sql('SELECT MAX(v) AS v FROM habit')[0].v || 0) + 1, Date.now()); if (!x) { if (!la) return { s: 200, v: 0 }; } this.sql('INSERT OR REPLACE INTO habit (k,v,x,d) VALUES (?,?,?,?)', k, v, x, ph || null); // un habit vide reste écrit : les autres apprennent qu'il a été retiré
    if (la && la.d && la.d !== ph) await this.jeter([la.d]); this.crier({ a: 'habit', l: [{ k, v, x, d: ph || undefined }] }); return { s: 200, v };
  }
  async mot(q, d, m) {
    if (typeof d.x !== 'string' || !/^[\w-]{40,}$/.test(d.x) || d.x.length > MAX_MOT || !/^[\w-]{8,24}$/.test(d.c || '')) return { s: 400 };
    const deja = () => this.sql('SELECT i,t FROM fil WHERE i>? AND c=? AND q=?', this.dernier() - 60, d.c, q)[0]; let vu = deja(); if (vu) return { s: 200, i: vu.i, t: vu.t }; // le même message, renvoyé parce que la réponse s'était perdue
    this.debit = this.debit || {}; const mn = Math.floor(Date.now() / 6e4), r = this.debit[q] && this.debit[q].mn === mn ? this.debit[q] : this.debit[q] = { mn, n: 0 }; if (++r.n > (this.env.HOTE_ESSAI ? 1e5 : 40)) return { s: 429 };
    const jour = Math.floor(Date.now() / JOUR); if (!m.j || m.j[0] !== jour) { m.j = [jour, this.dernier()]; await this.garder(); } if (this.dernier() - m.j[1] > PAR_JOUR) return { s: 507 };
    if (this.dernier() % 20 === 10 && !await this.env.RESEAU.get(this.env.RESEAU.idFromName('tout')).passage(20)) return { s: 507 }; // un message sur vingt passe au compteur de tout le monde. Son numéro est écrit : le compte reste juste même quand l'objet s'endort entre deux messages
    if (d.d) { const x = this.sql('SELECT q,ok FROM doc WHERE d=?', String(d.d))[0]; if (!x || x.q !== q || !x.ok) return { s: 400 }; }
    vu = deja(); if (vu) return { s: 200, i: vu.i, t: vu.t }; const g = d.r === 1 ? 1 : 0, o = await this.dire(g, q, d.d || '', d.x, d.c); if (!g && this.sql('SELECT 1 FROM cloche WHERE q<>? LIMIT 1', q).length) await this.reveiller('sonne', Math.max(Date.now() + (this.env.HOTE_ESSAI ? 300 : 2500), (this.sonneA || 0) + (this.env.HOTE_ESSAI ? 900 : 3e4))); return { s: 200, i: o.i, t: o.t };
  }
  /* Un document voyage par morceaux : { m, j, d : son numéro, i : quel morceau } pour lire, et { n : combien, o : le poids } en plus pour envoyer. Le dernier arrivé le rend visible */
  async paquet(req) {
    const max = MORCEAU + 2000; if (+(req.headers.get('Content-Length') || 0) > max) return { s: 413 }; if (this.trop(1500)) return { s: 429 }; const brut = new Uint8Array(await req.arrayBuffer()); if (brut.length > max) return { s: 413 }; let d; const n = brut[0] * 256 + brut[1];
    try { d = JSON.parse(new TextDecoder().decode(brut.subarray(2, 2 + n))); } catch { return { s: 400 }; } if (!d || !await this.membre(d.m, d.j)) return { s: 403 }; if (!/^[0-9a-f]{24}$/.test(d.d || '') || !(d.i >= 0 && d.i < 14) || d.i % 1) return { s: 400 }; this.table();
    if (d.n == null) { const x = this.sql('SELECT x FROM morceau WHERE k=?', d.d + d.i)[0]; return x ? { s: 200, x: x.x } : { s: 404 }; } return this.poser(d, brut.slice(2 + n), connexion(req));
  }
  async poser(d, x, ip) {
    const q = d.m, n = d.n, i = d.i, tout = this.env.RESEAU.get(this.env.RESEAU.idFromName('tout')), voir = () => this.sql('SELECT q,n,o,ok FROM doc WHERE d=?', d.d)[0]; if (!(n > i && n <= 14) || n % 1 || !(d.o > 0) || d.o % 1 || x.length > MORCEAU || !x.length) return { s: 400 }; if (d.o > MAX_DOC) return { s: 413 };
    let c = voir(); if (!c) {
      await this.trier(); const seul = (await this.ctx.storage.list({ prefix: 'f:', limit: 2 })).size < 2, m = await this.sal(); if (m.o + d.o > (seul ? PLACE_SEUL : PLACE_GROUPE)) return { s: 507, plein: 'groupe' }; const voix = d.v === 1 || d.v === 2 ? d.v : 0; if (voix === 2 && d.o > 1.5e6) return { s: 413 }; if (this.sql('SELECT COUNT(*) AS n FROM doc WHERE q=? AND t>? AND v=?', q, Date.now() - JOUR, voix)[0].n >= [40, 200, 20][voix]) return { s: 429 };
      if (!await this.env.COMPTE.get(this.env.COMPTE.idFromName(ip)).peser(d.o)) return { s: 429 }; if (!await tout.place(d.o)) return { s: 507, plein: 'tout' };
      c = voir(); if (c) await tout.place(-d.o); else { m.o += d.o; await this.garder(); this.sql('INSERT INTO doc (d,q,t,n,o,ok,v) VALUES (?,?,?,?,?,0,?)', d.d, q, Date.now(), n, d.o, voix); c = voir(); } // deux morceaux arrivés ensemble : on ne compte le document qu'une fois
    }
    if (c.q !== q || c.n !== n || c.o !== d.o) return { s: 409 }; if (c.ok) return { s: 200 }; let la = 0, poids = 0; for (const y of this.sql(`SELECT k, LENGTH(x) AS l FROM morceau WHERE k IN (${Array.from({ length: n }, () => '?').join()})`, ...Array.from({ length: n }, (_, k) => d.d + k))) if (y.k !== d.d + i) { la++; poids += y.l; }
    if (poids + x.length > d.o) return { s: 400 }; this.sql('INSERT OR REPLACE INTO morceau (k,x) VALUES (?,?)', d.d + i, x); if (la + 1 === n) this.sql('UPDATE doc SET ok=1 WHERE d=?', d.d); return { s: 200 };
  }
  /* Qui n'a pas lu, et n'est pas en train de regarder : son téléphone sonne une fois, avec le dernier message, toujours chiffré */
  async carillon() {
    this.table(); this.sonneA = Date.now(); const la = this.presents(), fait = await this.ctx.storage.get('sonne') || {}, der = this.dernier(), l = this.sql('SELECT a,q,p,s FROM cloche').filter(c => !la.includes(c.q)), envoi = [], suite = {}; let reste = false; const gid = await this.ctx.storage.get('gid');
    for (const c of l) {
      const vu = Math.max(await this.ctx.storage.get('l:' + c.q) || 0, fait[c.a] || 0), x = der > vu && this.sql('SELECT i,q,t,x FROM fil WHERE i>? AND g=0 AND x IS NOT NULL AND q<>? ORDER BY i DESC LIMIT 1', vu, c.q)[0]; if (!x) { if (fait[c.a]) suite[c.a] = fait[c.a]; continue; }
      if (envoi.length >= SONNE_MAX) { reste = true; if (fait[c.a]) suite[c.a] = fait[c.a]; continue; } suite[c.a] = x.i; envoi.push({ a: c.a, p: c.p, s: c.s, m: { k: 'm', g: gid, i: x.i, q: x.q, ...(x.x.length < 3000 ? { x: x.x } : {}) } });
    }
    await this.ctx.storage.put('sonne', suite); if (envoi.length) for (const a of await sonner(this.env, envoi)) this.sql('DELETE FROM cloche WHERE a=?', a); return reste;
  }

  /* En direct : la page ouverte reçoit les messages au moment où ils arrivent */
  async fetch(req) {
    if (req.headers.get('Upgrade') !== 'websocket') { const r = await this.paquet(req); return new Response(r.x || JSON.stringify(r), { status: r.s }); }
    const p = (req.headers.get('Sec-WebSocket-Protocol') || '').split(',').map(x => x.trim()), [q, j] = (p[1] || '').split('.'); if (p[0] !== 'jw') return new Response(null, { status: 400 });
    if (this.trop(600)) return new Response(null, { status: 429 }); if (!await this.membre(q, j)) return new Response(null, { status: 403 }); if (this.ctx.getWebSockets(q).length > 8) return new Response(null, { status: 429 });
    const u = new URL(req.url).searchParams, ap = u.get('ap') || ''; if (ap && !/^[0-9a-f]{16}$/.test(ap)) return new Response(null, { status: 400 }); if (!this.gid) { this.gid = u.get('g'); if (!await this.ctx.storage.get('gid')) await this.ctx.storage.put('gid', this.gid); }
    const [a, b] = Object.values(new WebSocketPair()); this.ctx.acceptWebSocket(b, ap ? [q, 'ap'] : [q]); b.serializeAttachment(ap ? { q, ap, t: Date.now() } : { q }); this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('p', 'o')); if (ap) await this.decrocher(b, q, ap); else this.crier({ a: 'la', l: this.presents() });
    return new Response(null, { status: 101, webSocket: a, headers: { 'Sec-WebSocket-Protocol': 'jw' } });
  }
  webSocketMessage(w, x) { const o = this.fiche(w), n = Date.now(); if (o.ap) return typeof x === 'string' ? this.passer(w, o, x) : this.porter(w, o, x); if (x !== 'e' || n - (o.e || 0) < 2000) return; w.serializeAttachment({ ...o, e: n }); this.crier({ a: 'e', q: o.q }, w); } // « e » : cette personne est en train d'écrire
  webSocketClose(w, code) { if (this.fiche(w).ap) return this.raccrocher(w, code); try { w.close(code === 1005 || code === 1006 ? 1000 : code); } catch { } this.crier({ a: 'la', l: this.presents().filter(q => q !== this.de(w) || this.ctx.getWebSockets(q).some(z => z !== w && z.readyState === 1)) }, w); }
  webSocketError(w) { return this.webSocketClose(w, 1011); }

  /* ---------- Les appels ----------
     Une ligne à part par personne en appel (?ap=son numéro d'appel, 16 signes qu'elle garde si la ligne tombe et se rouvre). Le serveur dit qui est là et fait passer les présentations,
     scellées avec la clé du groupe. La voix et l'image vont d'un téléphone à l'autre, chiffrées. Quand deux réseaux ne se trouvent pas, la voix seule passe par ici, scellée elle aussi : voir « porter ».
     « ap » : t le début, q qui a appelé, n combien de personnes au plus fort, s la dernière sonnerie, c où en est la sonnerie, p les lignes déjà venues, vide depuis quand la ligne de la dernière personne est tombée */
  vite() { return this.env.HOTE_ESSAI ? 20 : 1; }
  enAppel(sauf) { return this.ctx.getWebSockets('ap').filter(w => w !== sauf && w.readyState === 1); }
  async etatAppel(sauf) { const l = this.enAppel(sauf).map(w => this.fiche(w)).map(o => [o.ap, o.q]), x = l.length && await this.ctx.storage.get('ap'); return l.length ? { t: (x && x.t) || Date.now(), l } : 0; }
  async direAppel(sauf) { const x = await this.etatAppel(sauf); this.crier({ a: 'ap', t: x ? x.t : 0, l: x ? x.l : [], vx: this.bv && this.bv.non ? 0 : 1 }, sauf, 1); } // vx : ce serveur sait porter la voix, et il lui en reste pour aujourd'hui
  async decrocher(w, q, ap) {
    const non = (o, c) => { try { w.send(JSON.stringify(o)); w.close(c, ''); } catch { } }; for (const z of this.enAppel(w)) { const o = this.fiche(z); if (o.ap !== ap) continue; if (o.q !== q) return non({ a: 'fini', d: 'pris' }, 4003); try { z.close(4010, ''); } catch { } } // la même personne qui revient : sa vieille ligne s'efface
    const l = this.enAppel(), n = Date.now(); if (l.length > APPEL_MAX) return non({ a: 'ap', plein: 1 }, 4009); let x = await this.ctx.storage.get('ap') || {}; if (x.t && l.length < 2 && !(x.vide && n - x.vide < 25000 / this.vite()) && !(x.p || []).includes(ap)) { await this.finir(x, x.vide || n); x = { s: x.s }; } const gens = new Set(l.map(z => this.de(z))).size, neuf = !x.t;
    if (neuf) { x.t = n; x.q = q; x.n = 1; if (n - (x.s || 0) > 30000 / this.vite()) { x.s = n; x.c = ''; } } delete x.vide; x.p = [ap, ...(x.p || []).filter(z => z !== ap)].slice(0, 30); x.n = Math.max(x.n || 1, gens); await this.ctx.storage.put('ap', x); if (neuf) { await this.dire(2, q, 'appel'); if (x.c === '') await this.reveiller('appel', n); await this.reveiller('veille', n + 60000 / this.vite()); } await this.direAppel();
  }
  async raccrocher(w, code) {
    try { w.close(code === 1005 || code === 1006 ? 1000 : code); } catch { } const x = await this.ctx.storage.get('ap'); if (x && x.t && !this.enAppel(w).length) { if (code === 1006 || code === 1011) { x.vide = Date.now(); await this.ctx.storage.put('ap', x); await this.reveiller('veille', x.vide + 20000 / this.vite()); } else return this.finir(x, Date.now(), w); } await this.direAppel(w); // ligne tombée : on laisse vingt secondes pour revenir
  }
  async finir(x, n, sauf) { await this.ctx.storage.put('ap', { s: x.s }); await this.dire(2, x.q, 'fini:' + Math.max(0, Math.round((n - x.t) / 1000)) + ':' + (x.n || 1)); await this.direAppel(sauf); }
  /* Chaque minute pendant un appel : un téléphone éteint net ne dit pas au revoir, mais il ne fait plus signe */
  async veiller() {
    const x = await this.ctx.storage.get('ap'), n = Date.now(); if (!x || !x.t) return; let perdu = 0; for (const w of this.enAppel()) if (n - Math.max(+(this.ctx.getWebSocketAutoResponseTimestamp(w) || 0), this.fiche(w).t || 0) > 50000 / this.vite()) { perdu = 1; try { w.send('{"a":"fini","d":"perdu"}'); w.close(4008, ''); } catch { } }
    if (!this.enAppel().length) { if (!x.vide || n - x.vide > 19000 / this.vite()) return this.finir(x, x.vide || n); return this.reveiller('veille', x.vide + 20000 / this.vite()); } if (perdu) await this.direAppel(); await this.reveiller('veille', n + 60000 / this.vite());
  }
  passer(w, o, x) { // { v : à qui, ou vide pour tout le monde, x : un mot scellé }
    if (typeof x !== 'string' || x.length > 60000 || this.trop(6000)) return; let d; try { d = JSON.parse(x); } catch { return; } if (!d || !/^[\w-]{20,}$/.test(d.x || '')) return; const m = JSON.stringify({ a: 'ap', de: o.ap, x: d.x }); for (const z of this.enAppel(w)) if (!d.v || this.fiche(z).ap === d.v) try { z.send(m); } catch { }
  }
  /* La voix de secours. Un paquet : 1, pour combien de personnes, leurs numéros d'appel (8 octets chacun), puis la voix scellée. Il repart avec le numéro de qui parle à la place.
     Rien n'est ouvert, rien n'est écrit. Quinze paquets par seconde au plus et par personne : la page en envoie huit, et rien pendant les silences */
  porter(w, o, x) {
    const v = new Uint8Array(x), n = v[1], de = 2 + n * 8, s = Math.floor(Date.now() / 2000); if (v[0] !== 1 || !(n > 0 && n < APPEL_MAX) || v.length < de + 37 || v.length > 6000) return;
    const d = this.dv = this.dv || {}, k = d[o.ap] && d[o.ap].s === s ? d[o.ap] : d[o.ap] = { s, n: 0 }; if (++k.n > 30 || !this.billet()) return;
    const hex = (a, i) => { let r = ''; for (let j = 0; j < 8; j++) r += (a[i + j] < 16 ? '0' : '') + a[i + j].toString(16); return r; }, vers = new Set(); for (let i = 0; i < n; i++) vers.add(hex(v, 2 + i * 8));
    const m = new Uint8Array(9 + v.length - de); m[0] = 1; for (let i = 0; i < 8; i++) m[1 + i] = parseInt(o.ap.substr(i * 2, 2), 16); m.set(v.subarray(de), 9); for (const z of this.enAppel(w)) if (vers.has(this.fiche(z).ap)) try { z.send(m); } catch { }
  }
  /* L'offre gratuite compte les paquets : on en prend un lot à la fois dans la réserve du jour, celle du groupe puis celle de tout le monde. Plus rien : on le dit, et on redemande dix minutes après */
  billet() {
    const b = this.bv = this.bv || { n: 0 }, t = Date.now(); if (b.non) { if (t - b.non < 6e5 / this.vite()) return false; b.non = b.sec = 0; b.n = 0; }
    if (b.sec && b.n <= 0) { b.non = t; this.ctx.waitUntil(this.direAppel()); return false; } if (b.n < 300 && !b.att && !b.sec) { b.att = 1; this.ctx.waitUntil(this.lot().then(ok => { b.att = 0; if (ok) b.n += VOIX_LOT; else b.sec = 1; }, () => { b.att = 0; })); } return --b.n > -300;
  }
  async lot() { const j = Math.floor(Date.now() / JOUR), p = await this.ctx.storage.get('voix') || {}, n = p.j === j ? p.n : 0; if (n + VOIX_LOT > VOIX_GROUPE || !await this.env.RESEAU.get(this.env.RESEAU.idFromName('tout')).voix(VOIX_LOT)) return false; await this.ctx.storage.put('voix', { j, n: n + VOIX_LOT }); return true; }
  /* Le téléphone des autres sonne une fois, tout de suite. Ça ne vaut que sur le moment : passé une minute, l'appel n'est plus livré */
  async appeler() {
    this.table(); const x = await this.ctx.storage.get('ap'); if (!x || !x.t || x.c == null) return false; const la = new Set(this.presents().concat(this.enAppel().map(w => this.de(w)), x.q)), l = this.sql('SELECT a,q,p,s FROM cloche WHERE a>? ORDER BY a LIMIT ?', x.c, SONNE_MAX); x.c = l.length === SONNE_MAX ? l[l.length - 1].a : null; await this.ctx.storage.put('ap', x);
    const envoi = l.filter(c => !la.has(c.q)).map(c => ({ a: c.a, p: c.p, s: c.s, ttl: '60', m: { k: 'a', g: this.gid || '', q: x.q, t: x.t } })); if (!this.gid && envoi.length) { const g = await this.ctx.storage.get('gid'); envoi.forEach(y => { y.m.g = g; }); } if (envoi.length) for (const a of await sonner(this.env, envoi)) this.sql('DELETE FROM cloche WHERE a=?', a); return x.c != null;
  }
  /* Par où deux téléphones se trouvent. Le relais sert quand un réseau empêche la ligne directe : il fait suivre des paquets qu'il ne sait pas ouvrir. Sans clé de relais, on essaie quand même en direct */
  async relais() {
    const direct = [{ urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'] }], e = this.env, n = Date.now(); if (!e.RELAIS_ID || !e.RELAIS_CLE) return direct; this.rel = this.rel || await this.ctx.storage.get('rel'); if (this.rel && n < this.rel.n) return this.rel.l; if (!await e.RESEAU.get(e.RESEAU.idFromName('tout')).relais()) return direct;
    try {
      const r = await fetch((e.HOTE_ESSAI ? 'http://' + e.HOTE_ESSAI : 'https://rtc.live.cloudflare.com') + '/v1/turn/keys/' + encodeURIComponent(e.RELAIS_ID) + '/credentials/generate-ice-servers', { method: 'POST', headers: { Authorization: 'Bearer ' + e.RELAIS_CLE, 'Content-Type': 'application/json' }, body: JSON.stringify({ ttl: 21600 }), signal: AbortSignal.timeout(6000) }), o = r.ok ? await r.json() : null;
      if (!o || !Array.isArray(o.iceServers)) return direct; this.rel = { n: n + 36e5, l: o.iceServers }; await this.ctx.storage.put('rel', this.rel); return this.rel.l;
    } catch { return direct; }
  }
}

/* ---------- Le réseau : une seule liste pour tous les campus ----------
   fiche : g : 'g' un groupe ouvert, 's' une annonce ; j : la marque de qui s'en occupe ; q : la marque de qui l'a écrite ; e : 0 visible, 1 cachée en attendant un regard, 2 retirée ; v : déjà regardée, tout va bien.
   Tant que le gardien n'a pas ouvert le réseau, personne d'autre que lui ne voit rien. */
const PLACE_TOTALE = 35e8, MOTS_JOUR = 12000, RELAIS_JOUR = 120, RELAIS_MOIS = 1500, VOIX_JOUR = 400000, NEUVES_JOUR = 300, ATTENTE_MAX = 300, VIE_ANNONCE = 30 * JOUR, VIE_GROUPE = 400 * JOUR, CATS = { g: ['asso', 'cours', 'etude', 'sport', 'culture', 'autre'], s: ['log', 'tut', 'liv', 'cov', 'job', 'arr', 'evt', 'aut'] }, MOTIFS = ['arnaque', 'insulte', 'danger', 'faux', 'autre'];
const VUE_FICHE = 'i,g,ca,pa,ct,cm,se,t,x,n,px,pk,nb,c,m,f', NUM = /^[\w-]{12}$/, CAMPUS = /^[a-z0-9][a-z0-9-]{1,59}$/;
const propre = (v, n) => typeof v === 'string' ? v.replace(/[\u0000-\u0009\u000b-\u001f\u007f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, ' ').replace(/ {2,}/g, ' ').replace(/\n{3,}/g, '\n\n').trim().slice(0, n) : '', plat = s => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
export class Reseau extends Freine {
  constructor(ctx, env) {
    super(ctx, env); ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS fiche (i TEXT PRIMARY KEY, g TEXT, j TEXT, q TEXT, ca TEXT, pa TEXT, ct TEXT, cm INTEGER, se TEXT, t TEXT, x TEXT, n TEXT, px TEXT, pk TEXT, nb INTEGER, c INTEGER, m INTEGER, f INTEGER, e INTEGER, v INTEGER, r TEXT) WITHOUT ROWID; CREATE INDEX IF NOT EXISTS fiche_v ON fiche (g, e, ca);
      CREATE TABLE IF NOT EXISTS demande (i TEXT PRIMARY KEY, f TEXT, q TEXT, j TEXT, pk TEXT, x TEXT, c INTEGER, e INTEGER, r TEXT) WITHOUT ROWID; CREATE INDEX IF NOT EXISTS demande_f ON demande (f); CREATE TABLE IF NOT EXISTS bloque (k TEXT PRIMARY KEY) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS signal (i INTEGER PRIMARY KEY, q TEXT, k TEXT, f TEXT, m TEXT, x TEXT, c INTEGER); CREATE TABLE IF NOT EXISTS banni (q TEXT PRIMARY KEY, c INTEGER) WITHOUT ROWID; CREATE TABLE IF NOT EXISTS cloche (a TEXT PRIMARY KEY, q TEXT, p TEXT, s TEXT) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS fiche_m ON fiche (g, e, m); CREATE INDEX IF NOT EXISTS fiche_nb ON fiche (g, e, nb, m); CREATE INDEX IF NOT EXISTS fiche_q ON fiche (q); CREATE INDEX IF NOT EXISTS demande_q ON demande (q); CREATE INDEX IF NOT EXISTS cloche_q ON cloche (q)`); // se trouvent sans relire toute la liste : ce qui est lu est compté aussi
  }
  sql(q, ...a) { return [...this.ctx.storage.sql.exec(q, ...a)]; }
  /* Le poids de tous les documents, et les messages du jour : au-delà, on refuse, pour que les agendas et les rappels de tout le monde continuent de marcher */
  async voix(k) { const j = Math.floor(Date.now() / JOUR), p = await this.ctx.storage.get('voix') || {}, n = p.j === j ? p.n : 0; if (n + k > VOIX_JOUR) return false; await this.ctx.storage.put('voix', { j, n: n + k }); return true; } // vingt paquets comptent pour une demande : le jour le plus chargé en prend un cinquième
  async relais() { const d = new Date().toISOString(), j = d.slice(0, 10), m = d.slice(0, 7), p = await this.ctx.storage.get('relais') || {}, n = p.j === j ? p.n : 0, nm = p.m === m ? p.nm : 0; if (n >= RELAIS_JOUR || nm >= RELAIS_MOIS) return false; await this.ctx.storage.put('relais', { j, n: n + 1, m, nm: nm + 1 }); return true; } // le relais est gratuit jusqu'à un certain poids par mois : on s'arrête avant
  async place(o) { const n = Math.max(0, (await this.ctx.storage.get('octets') || 0) + o); if (o > 0 && n > PLACE_TOTALE) return false; await this.ctx.storage.put('octets', n); return true; }
  async passage(n) { const j = Math.floor(Date.now() / JOUR); if (!this.mots) this.mots = await this.ctx.storage.get('mots') || { j, n: 0 }; if (this.mots.j !== j) this.mots = { j, n: 0 }; this.mots.n += n; if (this.mots.n < MOTS_JOUR + 2000) await this.ctx.storage.put('mots', this.mots); return this.mots.n <= MOTS_JOUR; }
  async neuve() { const j = Math.floor(Date.now() / JOUR), p = await this.ctx.storage.get('neuves'), n = p && p.j === j ? p.n : 0; if (n >= NEUVES_JOUR) return false; await this.ctx.storage.put('neuves', { j, n: n + 1 }); return true; } // au plus tant de nouvelles fiches par jour, tout le monde ensemble : ce qu'une seule personne peut encore regarder
  /* Un téléphone ne sonne pas dix fois pour la même chose : on retient en mémoire quand il a sonné */
  assezAttendu(k, ms) { const n = Date.now(); this.sonnes = this.sonnes || new Map(); if (n - (this.sonnes.get(k) || 0) < ms) return false; if (this.sonnes.size > 500) this.sonnes.clear(); this.sonnes.set(k, n); return true; }
  effectif(f, n) { if (n) this.sql('UPDATE fiche SET nb=? WHERE i=?', n, f); else this.enlever(f); }
  enlever(f) { this.sql('DELETE FROM fiche WHERE i=?', f); this.sql('DELETE FROM demande WHERE f=?', f); }
  async siege() { const g = await this.ctx.storage.get('gardien'); return g && g.v === String(this.env.GARDIEN || '1') ? g : null; } // changer GARDIEN dans wrangler.json libère la place
  prevenir(q, m) { const l = this.sql('SELECT a,p,s FROM cloche WHERE q=? LIMIT 6', q); if (l.length) this.ctx.waitUntil(sonner(this.env, l.map(c => ({ ...c, m }))).then(x => { for (const a of x) this.sql('DELETE FROM cloche WHERE a=?', a); })); }
  async veiller() { if (!await this.ctx.storage.getAlarm()) await this.ctx.storage.setAlarm(Date.now() + JOUR); }
  async alarm() {
    const n = Date.now(); for (const x of this.sql('SELECT i FROM fiche WHERE f<?', n - 14 * JOUR)) this.enlever(x.i); this.sql('DELETE FROM demande WHERE c<?', n - 60 * JOUR); this.sql('DELETE FROM signal WHERE c<?', n - 180 * JOUR);
    if (['fiche', 'demande', 'signal'].some(z => this.sql('SELECT 1 FROM ' + z + ' LIMIT 1').length)) await this.ctx.storage.setAlarm(n + JOUR);
  }
  async reseau(d) {
    if (this.trop(3000)) return { s: 429 }; const s = await this.siege(), chef = !!s && typeof d.cle === 'string' && s.j === await empreinte(d.cle), ouvert = !!await this.ctx.storage.get('ouvert'), moi = /^[\w-]{32,64}$/.test(d.moi || '') ? (await empreinte(d.moi)).slice(0, 22) : '', n = Date.now();
    if (d.a === 'etat') return { s: 200, ouvert: ouvert ? 1 : 0, chef: chef ? 1 : 0, libre: s ? 0 : 1, pk: s ? s.pk : '' };
    if (d.a === 'gardien') { if (chef) return { s: 200 }; if (s) return { s: 409 }; if (!/^[\w-]{32,64}$/.test(d.cle || '') || !/^[\w-]{87}$/.test(d.pk || '')) return { s: 400 }; await this.ctx.storage.put('gardien', { j: await empreinte(d.cle), pk: d.pk, v: String(this.env.GARDIEN || '1') }); return { s: 200 }; }
    if (!ouvert && !chef) return { s: 423 }; const jh = /^[\w-]{32,64}$/.test(d.j || '') ? await empreinte(d.j) : '', fiche = NUM.test(d.f || '') ? this.sql('SELECT * FROM fiche WHERE i=?', d.f)[0] : null, exclu = !!moi && this.sql('SELECT 1 FROM banni WHERE q=?', moi).length > 0, visible = x => x && x.e === 0 && x.f > n, public_ = x => Object.fromEntries(VUE_FICHE.split(',').map(k => [k, x[k]]));
    switch (d.a) {
      case 'voir': {
        const g = d.g === 's' ? 's' : 'g', w = ['e=0', 'g=?', 'f>?'], p = [g, n], ca = (Array.isArray(d.ca) ? d.ca : []).filter(c => CAMPUS.test(c)).slice(0, 8); if (ca.length) { w.push(`(ca='' OR ca IN (${ca.map(() => '?').join()}))`); p.push(...ca); }
        if (d.cm) w.push('cm=1'); if (CATS[g].includes(d.ct)) { w.push('ct=?'); p.push(d.ct); } if (d.se === 'o' || d.se === 'c') { w.push('se=?'); p.push(d.se); } for (const m of plat(propre(d.t, 60)).split(/\s+/).filter(Boolean).slice(0, 5)) { w.push("instr(r,?)>0"); p.push(m); }
        const de = Math.min(600, Math.max(0, Math.floor(+d.de) || 0)), l = this.sql(`SELECT ${VUE_FICHE} FROM fiche WHERE ${w.join(' AND ')} ORDER BY ${g === 'g' ? 'nb DESC,' : ''} m DESC LIMIT 31 OFFSET ?`, ...p, de); return { s: 200, l: l.slice(0, 30), suite: l.length > 30 ? de + 30 : 0 };
      }
      case 'fiche': return visible(fiche) || (fiche && (chef || fiche.j === jh)) ? { s: 200, o: public_(fiche) } : { s: 404 };
      case 'publier': {
        const o = d.o || {}, g = o.g === 's' ? 's' : 'g', t = propre(o.t, 60).replace(/\n/g, ' '), x = propre(o.x, 600), nom = propre(o.n, 30).replace(/\n/g, ' '), ca = o.ca === '' ? '' : CAMPUS.test(o.ca || '') ? o.ca : null; if (!moi || !jh || !NUM.test(d.f || '')) return { s: 400 }; if (exclu) return { s: 403 };
        if (t.length < 3 || (g === 's' && (x.length < 10 || !['o', 'c'].includes(o.se))) || ca === null || !CATS[g].includes(o.ct) || !/^[\w-]{87}$/.test(o.pk || '')) return { s: 400 }; const v = [ca, /^[A-Z]{2}$/.test(o.pa || '') ? o.pa : '', o.ct, o.cm ? 1 : 0, g === 's' ? o.se : '', t, x, nom, propre(o.px, 30).replace(/\n/g, ' '), n, n + (g === 's' ? VIE_ANNONCE : VIE_GROUPE), plat(t + ' ' + x + ' ' + nom + ' ' + propre(o.cn, 80))];
        if (fiche) { if (fiche.j !== jh) return { s: 403 }; if (fiche.e === 2) return { s: 410 }; this.sql('UPDATE fiche SET ca=?,pa=?,ct=?,cm=?,se=?,t=?,x=?,n=?,px=?,m=?,f=?,r=?,v=? WHERE i=?', ...v, fiche.t === t && fiche.x === x && fiche.n === v[7] && fiche.px === v[8] ? fiche.v : 0, d.f); return { s: 200, f: v[10] }; }
        const miennes = this.sql('SELECT c FROM fiche WHERE q=?', moi); if (!chef && (miennes.length >= 15 || miennes.filter(z => z.c > n - JOUR).length >= 5)) return { s: 429 }; if (!chef && !await this.neuve()) return { s: 429, tous: 1 }; this.sql('INSERT INTO fiche (ca,pa,ct,cm,se,t,x,n,px,m,f,r,i,g,j,q,pk,nb,c,e,v) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,0,0)', ...v, d.f, g, jh, moi, o.pk, n); await this.veiller(); return { s: 200, f: v[10] };
      }
      case 'retirer': if (fiche && fiche.j !== jh) return { s: 403 }; if (fiche) this.enlever(d.f); return { s: 200 };
      case 'demander': {
        if (!moi || !jh || !NUM.test(d.i || '') || !/^[\w-]{87}$/.test(d.pk || '') || !/^[\w-]{40,4000}$/.test(d.x || '')) return { s: 400 }; const deja = this.sql('SELECT i,j FROM demande WHERE i=?', d.i)[0]; if (deja) return { s: deja.j === jh ? 200 : 409 }; if (exclu || !visible(fiche)) return { s: 404 };
        if (this.sql('SELECT 1 FROM bloque WHERE k=? OR k=?', d.f + moi, fiche.q + moi).length) return { s: 200 }; // la personne bloquée ne le sait pas
        if (this.sql('SELECT 1 FROM demande WHERE f=? AND q=? AND e=0', d.f, moi).length) return { s: 409 }; if (!chef && this.sql('SELECT 1 FROM demande WHERE q=? AND c>?', moi, n - JOUR).length >= 15) return { s: 429 };
        if (this.sql('SELECT COUNT(*) AS n FROM demande WHERE f=? AND e=0', d.f)[0].n >= ATTENTE_MAX) return { s: 507 };
        this.sql('INSERT INTO demande (i,f,q,j,pk,x,c,e,r) VALUES (?,?,?,?,?,?,?,0,NULL)', d.i, d.f, moi, jh, d.pk, d.x, n); if (this.assezAttendu('d' + d.f, 20000)) this.prevenir(fiche.q, { k: 'd', f: d.f, t: fiche.t, g: fiche.g }); await this.veiller(); return { s: 200 };
      }
      case 'suivre': { const l = []; for (const [i, j] of (Array.isArray(d.l) ? d.l : []).slice(0, 40)) { const x = this.sql('SELECT j,e,r FROM demande WHERE i=?', String(i))[0]; l.push(x && x.j === await empreinte(String(j)) ? { i, e: x.e, r: x.r || undefined } : { i, e: 3 }); } return { s: 200, l }; }
      case 'annuler': this.sql('DELETE FROM demande WHERE i=? AND j=?', String(d.i), jh); return { s: 200 };
      case 'demandes': { const l = []; for (const [f, j] of (Array.isArray(d.l) ? d.l : []).slice(0, 40)) { const x = this.sql('SELECT i,j,e,f,nb,c FROM fiche WHERE i=?', String(f))[0]; if (!x || x.j !== await empreinte(String(j))) { l.push({ f, e: 3 }); continue; } l.push({ f, e: x.e, fin: x.f, nb: x.nb, l: this.sql('SELECT i,pk,x,c FROM demande WHERE f=? AND e=0 ORDER BY c LIMIT 60', x.i) }); } return { s: 200, l }; }
      case 'repondre': { if (!fiche || fiche.j !== jh) return { s: 403 }; const x = this.sql('SELECT q,e FROM demande WHERE i=? AND f=?', String(d.i), d.f)[0]; if (!x) return { s: 404 }; if (x.e) return { s: 200 }; if (d.ok && !/^[\w-]{40,4000}$/.test(d.r || '')) return { s: 400 }; this.sql('UPDATE demande SET e=?, r=?, x=NULL WHERE i=?', d.ok ? 1 : 2, d.ok ? d.r : null, d.i); if (d.bloc) this.sql('INSERT OR IGNORE INTO bloque (k) VALUES (?)', fiche.q + x.q); if (d.ok) this.prevenir(x.q, { k: 'r', f: d.f, t: fiche.t, g: fiche.g }); return { s: 200 }; }
      case 'signaler': {
        if (!moi || exclu || !MOTIFS.includes(d.m) || (d.x && !/^[\w-]{40,12000}$/.test(d.x)) || (d.k === 'f' && !fiche) || !['f', 'm'].includes(d.k)) return { s: 400 }; if (this.sql('SELECT 1 FROM signal WHERE q=? AND c>?', moi, n - JOUR).length >= 20) return { s: 429 };
        if (d.k === 'f' && this.sql('SELECT 1 FROM signal WHERE q=? AND f=?', moi, d.f).length) return { s: 200 }; this.sql('INSERT INTO signal (q,k,f,m,x,c) VALUES (?,?,?,?,?,?)', moi, d.k, d.k === 'f' ? d.f : '', d.m, d.x || '', n); // trois personnes différentes : la fiche disparaît en attendant que le gardien regarde
        if (d.k === 'f' && !fiche.v && fiche.e === 0 && this.sql('SELECT COUNT(DISTINCT q) AS n FROM signal WHERE f=?', d.f)[0].n >= 3) this.sql('UPDATE fiche SET e=1 WHERE i=?', d.f); if (s && s.q && (d.m === 'danger' ? this.assezAttendu('danger', 6e4) : this.assezAttendu('signal', 6e5))) this.prevenir(s.q, { k: 's' }); await this.veiller(); return { s: 200 };
      }
      case 'cloche': { this.sql('DELETE FROM cloche WHERE a=?', String(d.adresse).slice(0, 1200)); if (d.non) return { s: 200 }; if (!moi || !abonnementValide(d, this.env)) return { s: 400 }; if (this.sql('SELECT 1 FROM cloche WHERE q=?', moi).length >= 6) return { s: 429 }; this.sql('INSERT INTO cloche (a,q,p,s) VALUES (?,?,?,?)', d.adresse, moi, d.p, d.s); if (chef && s.q !== moi) await this.ctx.storage.put('gardien', { ...s, q: moi }); return { s: 200 }; }
    }
    if (!chef) return { s: 403 };
    switch (d.a) {
      case 'ouvrir': await this.ctx.storage.put('ouvert', !!d.v); return { s: 200 };
      case 'bureau': { const nb = q => this.sql(q)[0].n; for (const k of ['signal', 'danger']) this.sonnes?.delete(k); return { s: 200, ouvert: ouvert ? 1 : 0, groupes: nb("SELECT COUNT(*) AS n FROM fiche WHERE g='g' AND e<2"), annonces: nb("SELECT COUNT(*) AS n FROM fiche WHERE g='s' AND e<2"), demandes: nb('SELECT COUNT(*) AS n FROM demande'), octets: await this.ctx.storage.get('octets') || 0, max: PLACE_TOTALE, mots: (z => z && z.j === Math.floor(n / JOUR) ? z.n : 0)(this.mots || await this.ctx.storage.get('mots')), motsMax: MOTS_JOUR, signaux: this.sql('SELECT i,k,f,m,x,c FROM signal ORDER BY i DESC LIMIT 80'), fiches: this.sql(`SELECT ${VUE_FICHE},e,v FROM fiche WHERE e=1 OR i IN (SELECT f FROM signal) LIMIT 80`), neuves: this.sql(`SELECT ${VUE_FICHE},e,v FROM fiche WHERE e<2 AND f>? ORDER BY m DESC LIMIT 30`, n) }; }
      case 'trancher': if (d.i) { this.sql('DELETE FROM signal WHERE i=?', Math.floor(+d.i) || 0); return { s: 200 }; } if (!fiche) return { s: 404 }; if (d.v === 'bannir') this.sql('INSERT OR IGNORE INTO banni (q,c) VALUES (?,?)', fiche.q, n); if (d.v === 'bannir') this.sql('UPDATE fiche SET e=2 WHERE q=?', fiche.q); this.sql('UPDATE fiche SET e=?, v=? WHERE i=?', d.v === 'ok' ? 0 : d.v === 'cacher' ? 1 : 2, d.v === 'ok' ? 1 : 0, d.f); this.sql('DELETE FROM signal WHERE f=?', d.f); return { s: 200 };
      case 'dissoudre': if (!/^[0-9a-f]{32}$/.test(d.g || '')) return { s: 400 }; await this.env.GROUPE.get(this.env.GROUPE.idFromName(d.g)).vider(); return { s: 200 };
    }
    return { s: 400 };
  }
}

/* Un compte : { b : la boîte qu'il ouvre, j : la marque de qui a le code, p : la preuve du mot de passe, x : le code chiffré } ou, avec Google, { b, j, c : le code } */
const QUART_H = 15 * 6e4, MAX_RATES = 10;
export class Compte extends Freine {
  async vivant() { // un compte dont la boîte a disparu n'ouvre plus rien : on l'efface
    const m = await this.ctx.storage.get('m'); if (!m) return null; if (await this.env.BOITE.get(this.env.BOITE.idFromName(m.b)).existe()) return m; await this.vider(); return null;
  }
  async creer(b, jeton, o) { // refaire le même compte avec le même agenda, c'est changer son mot de passe
    if (this.trop(20)) return 429; const m = await this.vivant(), j = await empreinte(jeton); if (m && m.j !== j) return 409;
    await this.ctx.storage.put({ m: { b, j, ...o } }); await this.ctx.storage.delete('rates'); if (!m) await this.ctx.storage.setAlarm(Date.now() + 90 * JOUR); return 200;
  }
  async ouvrir(preuve) {
    if (this.trop(20)) return { s: 429 }; const m = await this.vivant(); if (!m || !m.p) return { s: 403 };
    let r = await this.ctx.storage.get('rates'); if (!r || Date.now() - r.t > QUART_H) r = { n: 0, t: Date.now() }; if (r.n >= MAX_RATES) return { s: 429 };
    if (m.p !== await empreinte(preuve)) { await this.ctx.storage.put('rates', { n: r.n + 1, t: r.t }); return { s: 403 }; }
    if (r.n) await this.ctx.storage.delete('rates'); return { s: 200, x: m.x };
  }
  async ouvrirGoogle() { if (this.trop(30)) return { s: 429 }; const m = await this.vivant(); return m && m.c ? { s: 200, c: m.c } : { s: 404 }; }
  async effacer(jeton) { const m = await this.ctx.storage.get('m'); if (m && m.j !== await empreinte(jeton)) return 403; await this.vider(); return 200; }
  async vider() { await this.ctx.storage.deleteAlarm(); await this.ctx.storage.deleteAll(); }
  async alarm() { if (await this.vivant()) await this.ctx.storage.setAlarm(Date.now() + 90 * JOUR); else await this.vider(); }
  async peser(o) { // le poids des documents envoyés aujourd'hui par une même connexion. Oublié après deux jours
    const j = Math.floor(Date.now() / JOUR), p = await this.ctx.storage.get('poids'), n = (p && p.j === j ? p.n : 0) + o; if (n > 4e8) return false; await this.ctx.storage.put('poids', { j, n }); await this.oublierBientot(); return true;
  }
  async oublierBientot() { if (!await this.ctx.storage.getAlarm()) await this.ctx.storage.setAlarm(Date.now() + 2 * JOUR); }
  /* Ce qui se voit ou qui dérange quelqu'un sur le réseau : tant par minute, et tant par jour pour une même connexion. Chacun peut se donner un nouveau numéro sur le réseau, pas une nouvelle connexion */
  async tropFait(quoi, minute, jour) {
    const m = Math.floor(Date.now() / 6e4); if (!this.mn || this.mn.m !== m) this.mn = { m }; this.mn[quoi] = (this.mn[quoi] || 0) + 1; if (this.mn[quoi] > minute) return true;
    const j = Math.floor(Date.now() / JOUR), p = await this.ctx.storage.get('jour'), o = p && p.j === j ? p.o : {}, n = o[quoi] || 0; if (n >= jour) return true;
    await this.ctx.storage.put('jour', { j, o: { ...o, [quoi]: n + 1 } }); await this.oublierBientot(); return false;
  }
  async passage(max) { return !this.trop(max); } // compte les demandes d'une même connexion, en mémoire seulement
}

/* Le billet que Google remet à la personne : signé par Google, fait pour Jwangenda, encore bon, et demandé par cette page */
const deB64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
let _certs = null, _certsVu = 0;
async function certs(env, neuf) {
  if (env.HOTE_ESSAI && env.CERTS_ESSAI) return JSON.parse(env.CERTS_ESSAI).keys;
  if (!_certs || Date.now() - _certsVu > (neuf ? 6e4 : 36e5)) { const r = await fetch('https://www.googleapis.com/oauth2/v3/certs', { signal: AbortSignal.timeout(8000) }); if (!r.ok) throw Error('certs'); _certs = (await r.json()).keys; _certsVu = Date.now(); }
  return _certs;
}
async function billetGoogle(billet, nonce, env) {
  try {
    const p = billet.split('.'); if (p.length !== 3) return null; const lit = x => JSON.parse(new TextDecoder().decode(deB64(x))), t = lit(p[0]), d = lit(p[1]); if (t.alg !== 'RS256') return null;
    const k = (await certs(env)).find(x => x.kid === t.kid) || (await certs(env, true)).find(x => x.kid === t.kid); if (!k) return null;
    const cle = await crypto.subtle.importKey('jwk', { kty: k.kty, n: k.n, e: k.e }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cle, deB64(p[2]), new TextEncoder().encode(p[0] + '.' + p[1]))) return null;
    const n = Date.now() / 1000; if (!['https://accounts.google.com', 'accounts.google.com'].includes(d.iss) || d.aud !== env.GOOGLE_ID || !(d.exp > n) || !(d.iat < n + 300) || !d.nonce || d.nonce !== nonce || !d.sub) return null; return d;
  } catch (e) { if (e && e.message === 'certs') throw e; return null; }
}

/* /compte/m… : courriel ou téléphone. /compte/google : ouvrir ou créer avec Google. DELETE pour les deux */
async function comptes(req, env, chemin, tetes) {
  const dit = (s, o) => new Response(JSON.stringify(o || {}), { status: s, headers: tetes }), de = n => env.COMPTE.get(env.COMPTE.idFromName(n)); if (!env.COMPTE) return dit(501, { erreur: 'pas encore installé' });
  const m = /^\/compte\/(google|[mg][0-9a-f]{32})$/.exec(chemin); if (!m || !['POST', 'PUT', 'DELETE'].includes(req.method)) return dit(404, { erreur: 'introuvable' });
  if (!env.HOTE_ESSAI && !await de(connexion(req)).passage(60)) return dit(429, { erreur: 'attends' });
  const jeton = req.headers.get('X-Jeton') || '', aJeton = /^[\w-]{32,64}$/.test(jeton), quoi = m[1];
  if (req.method === 'DELETE') return quoi === 'google' ? dit(404) : !aJeton ? dit(403) : dit(await de(quoi).effacer(jeton));
  const brut = await req.text(); if (brut.length > MAX_CORPS) return dit(413); let d; try { d = JSON.parse(brut); } catch { return dit(400); } if (!d || typeof d !== 'object') return dit(400);
  const tient = async () => aJeton && /^[0-9a-f]{32}$/.test(d.b || '') && await env.BOITE.get(env.BOITE.idFromName(d.b)).tient(jeton); // on ne crée un compte que pour un agenda qu'on a vraiment
  if (quoi === 'google') {
    if (!env.GOOGLE_ID) return dit(501, { erreur: 'google' }); if (typeof d.billet !== 'string' || typeof d.nonce !== 'string') return dit(400);
    const g = await billetGoogle(d.billet, d.nonce, env); if (!g) return dit(401, { erreur: 'billet' });
    const id = 'g' + Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('google|' + g.sub))).slice(0, 16), x => x.toString(16).padStart(2, '0')).join('');
    if (req.method === 'POST') { const r = await de(id).ouvrirGoogle(); return dit(r.s, r.s === 200 ? { id, c: r.c } : {}); }
    if (!/^[0-9A-HJKMNP-TV-Z]{20}$/.test(d.c || '')) return dit(400); if (!await tient()) return dit(403); return dit(await de(id).creer(d.b, jeton, { c: d.c }), { id });
  }
  if (quoi[0] !== 'm' || !/^[\w-]{43}$/.test(d.p || '')) return dit(400);
  if (req.method === 'POST') { const r = await de(quoi).ouvrir(d.p); return dit(r.s, r.x ? { x: r.x } : {}); }
  if (!/^[\w-]{40,200}$/.test(d.x || '')) return dit(400); if (!await tient()) return dit(403); return dit(await de(quoi).creer(d.b, jeton, { p: await empreinte(d.p), x: d.x }));
}

/* Combien de fois par minute, et par jour, pour une même connexion. C'est large pour qui demande à entrer : un campus n'a souvent qu'une adresse, et cent personnes peuvent viser la même affiche en même temps */
const PAR_CONNEXION = [['publier', [20, 60]], ['demander', [300, 1500]], ['signaler', [20, 30]], ['cloche', [300, 1500]], ['gardien', [10, 20]]];
/* Le salon et le réseau. Tout tient dans le corps de la demande, sans en-tête à part : le navigateur n'a pas à demander la permission avant chaque message, c'est deux fois plus rapide sur un réseau lent */
async function salons(req, env, chemin, tetes) {
  const dit = (s, o) => new Response(JSON.stringify(o || {}), { status: s, headers: tetes }), id = g => env.GROUPE.get(env.GROUPE.idFromName(g)), G = /^[0-9a-f]{32}$/; if (!env.RESEAU || !env.GROUPE) return dit(501, { erreur: 'pas encore installé' });
  if (chemin === '/salon/direct' || chemin === '/salon/doc') { const g = new URL(req.url).searchParams.get('g') || '', direct = chemin === '/salon/direct'; if (!G.test(g)) return dit(404); if (direct ? req.headers.get('Upgrade') !== 'websocket' : req.method !== 'POST') return dit(405); const r = await id(g).fetch(req); return direct ? r : new Response(r.body, { status: r.status, headers: { ...tetes, 'Content-Type': 'application/octet-stream' } }); }
  if (req.method !== 'POST') return dit(405); if (+(req.headers.get('Content-Length') || 0) > 60000) return dit(413); const brut = await req.text(); if (brut.length > 60000) return dit(413); let d; try { d = JSON.parse(brut); } catch { return dit(400); } if (!d || typeof d !== 'object') return dit(400);
  if (chemin === '/reseau') { const max = new Map(PAR_CONNEXION).get(d.a); if (max && (!env.HOTE_ESSAI || env.LIMITES_ESSAI) && await env.COMPTE.get(env.COMPTE.idFromName(connexion(req))).tropFait(d.a, ...max)) return dit(429, { ici: 1 }); const r = await env.RESEAU.get(env.RESEAU.idFromName('tout')).reseau(d); return dit(r.s, r); }
  if (chemin === '/salons') { const l = (Array.isArray(d.l) ? d.l : []).slice(0, 30).filter(x => x && G.test(x.g || '')); return dit(200, { l: await Promise.all(l.map(async x => { try { return { g: x.g, ...await id(x.g).salon({ m: x.m, j: x.j, a: 'etat', adresse: d.adresse }, x.g) }; } catch { return { g: x.g, s: 500 }; } })) }); }
  if (!G.test(d.g || '')) return dit(404); const r = d.a === 'voir' ? await id(d.g).lire(0, d.e) : await id(d.g).salon(d, d.g); return dit(r.s, r);
}

/* Paquets chiffrés : le contenu ne fait que passer */
async function paquets(req, env, chemin, tetes) {
  const m = /^\/(boite|groupe)\/([0-9a-f]{32})(?:\/([0-9a-f]{16}))?$/.exec(chemin), dit = (s, o) => new Response(s === 204 ? null : JSON.stringify(o || {}), { status: s, headers: tetes }); if (!m) return dit(404, { erreur: 'introuvable' });
  const boite = m[1] === 'boite', esp = boite ? env.BOITE : env.GROUPE, jeton = req.headers.get('X-Jeton') || '', q = new URL(req.url).searchParams, n = Math.max(0, parseInt(q.get('n') || '0', 10) || 0); if (!esp) return dit(501, { erreur: 'pas encore installé' });
  if (boite ? m[3] : !m[3] !== (req.method === 'GET')) return dit(404, { erreur: 'introuvable' }); const o = esp.get(esp.idFromName(m[2]));
  if (req.method === 'GET') { const r = await o.lire(n, q.get('e') || ''); return r.s !== 200 ? dit(r.s) : boite ? new Response(r.x, { headers: { ...tetes, 'Content-Type': 'application/octet-stream', 'X-N': String(r.n) } }) : dit(200, { v: r.v, f: r.f }); }
  if (!/^[\w-]{32,64}$/.test(jeton)) return dit(403, { erreur: 'jeton' });
  if (req.method === 'DELETE') return dit((boite ? await o.effacer(jeton) : await o.quitter(m[3], jeton)).s);
  if (req.method !== 'PUT') return dit(405); const max = boite ? MAX_PAQUET : MAX_FICHE; if (+(req.headers.get('Content-Length') || 0) > max) return dit(413, { erreur: 'trop gros' });
  const x = new Uint8Array(await req.arrayBuffer()); if (x.length > max) return dit(413, { erreur: 'trop gros' }); if (x.length < 30) return dit(400, { erreur: 'vide' });
  const r = boite ? await o.ecrire(n, jeton, x, q.get('court') === '1') : await o.ecrire(m[3], jeton, x, q.get('e') || ''); return dit(r.s, { n: r.n, v: r.v });
}

export default {
  async fetch(req, env) {
    const sites = (env.SITE + ' ' + (env.AUSSI || '')).trim().split(/\s+/).map(x => new URL(x).origin), origine = req.headers.get('Origin'), chemin = new URL(req.url).pathname, permis = sites.includes(origine) || (env.HOTE_ESSAI && /^http:\/\/localhost:\d+$/.test(origine || ''));
    const tetes = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', Vary: 'Origin', ...(permis ? { 'Access-Control-Allow-Origin': origine, 'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE', 'Access-Control-Allow-Headers': 'Content-Type, X-Jeton', 'Access-Control-Expose-Headers': 'X-N', 'Access-Control-Max-Age': '86400' } : {}) };
    const rep = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: tetes });
    if (req.method === 'OPTIONS') return new Response(null, { status: permis ? 204 : 403, headers: tetes });
    if (req.method === 'GET' && chemin === '/') return rep({ service: 'Rappels de Jwangenda', etat: 'ok', version: env.RESEAU ? 7 : env.COMPTE ? 3 : 2, services: ['rappels', ...(env.BOITE && env.GROUPE ? ['boite', 'groupe'] : []), ...(env.COMPTE ? ['compte'] : []), ...(env.RESEAU ? ['salon', 'reseau', 'appel', 'habit'] : [])], google: env.GOOGLE_ID || '' });
    if (!permis) return rep({ erreur: 'origine' }, 403);
    try {
      if (chemin.startsWith('/compte/')) return await comptes(req, env, chemin, tetes);
      if (/^\/(boite|groupe)\//.test(chemin)) return await paquets(req, env, chemin, tetes);
      if (['/salon', '/salons', '/salon/doc', '/salon/direct', '/reseau'].includes(chemin)) return await salons(req, env, chemin, tetes);
      if (req.method === 'GET' && chemin === '/cle') return rep({ cle: await env.COFFRE.get(env.COFFRE.idFromName('cle')).publique() });
      if (req.method !== 'POST' || !['/rappels', '/oublier', '/essai'].includes(chemin)) return rep({ erreur: 'introuvable' }, 404);
      if (+(req.headers.get('Content-Length') || 0) > MAX_CORPS) return rep({ erreur: 'trop long' }, 413);
      const brut = await req.text(); if (brut.length > MAX_CORPS) return rep({ erreur: 'trop long' }, 413);
      let d; try { d = JSON.parse(brut); } catch { return rep({ erreur: 'illisible' }, 400); }
      if (!d || !adresseValide(d.adresse, env)) return rep({ erreur: 'adresse' }, 400);
      const app = env.APPAREIL.get(env.APPAREIL.idFromName(d.adresse));
      if (chemin === '/oublier') { await app.oublier(); return rep({ ok: true }); }
      if (chemin === '/essai') { const s = await app.essayer(d.adresse); return rep({ ok: s >= 200 && s < 300, statut: s }, s === 429 ? 429 : 200); }
      if (!Array.isArray(d.heures) || d.heures.length > MAX_HEURES || !d.heures.every(Number.isSafeInteger)) return rep({ erreur: 'heures' }, 400);
      const n = Date.now(), heures = [...new Set(d.heures)].filter(h => h > n && h < n + HORIZON).sort((a, b) => a - b);
      return rep({ ok: true, prevus: await app.planifier(d.adresse, heures) });
    } catch { return rep({ erreur: 'panne' }, 500); }
  }
};
