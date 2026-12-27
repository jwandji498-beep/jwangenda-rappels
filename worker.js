/* Jwangenda, petit serveur, version 3 (27 décembre 2026). Quatre services :
   1. les rappels : l'adresse de notification d'un appareil et des heures. À l'heure dite, un signal vide part ; c'est le téléphone qui affiche le texte.
   2. la boîte : l'agenda d'une personne qui relie deux appareils, chiffré avant de partir. Le code qui l'ouvre ne vient jamais ici.
   3. le groupe : les heures occupées de chaque membre, chiffrées elles aussi.
   4. le compte : il redonne le code de la boîte à qui se connecte.
      Par courriel ou téléphone, le code est chiffré avec le mot de passe : ni l'adresse, ni le numéro, ni le mot de passe ne viennent ici.
      Par Google, il n'y a pas de mot de passe : le serveur garde donc le code lui-même. C'est écrit dans la page Confidentialité. */
import { DurableObject } from 'cloudflare:workers';

const MAX_HEURES = 250, HORIZON = 62 * 864e5, MAX_CORPS = 6000, RETARD_MAX = 30 * 6e4;
const HOTES = [/^fcm\.googleapis\.com$/, /^updates\.push\.services\.mozilla\.com$/, /^web\.push\.apple\.com$/, /^[a-z0-9-]+\.notify\.windows\.com$/];
const b64 = x => btoa(String.fromCharCode(...new Uint8Array(x))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const texte64 = s => b64(new TextEncoder().encode(s));

const MAX_PAQUET = 1500000, MAX_FICHE = 30000, MAX_MEMBRES = 40, JOUR = 864e5;
const empreinte = async s => b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));

/* On n'écrit qu'aux vrais services de notification : le serveur ne peut pas servir à viser un autre site */
function adresseValide(a, env) {
  if (typeof a !== 'string' || a.length > 1200) return false;
  let u; try { u = new URL(a); } catch { return false; }
  if (env.HOTE_ESSAI && u.host === env.HOTE_ESSAI) return true; // seulement pour les essais, jamais défini en ligne
  return u.protocol === 'https:' && !u.port && !u.username && !u.password && HOTES.some(h => h.test(u.hostname));
}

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
    try {
      const r = await fetch(adresse, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(10000), headers: { Authorization: await coffre.signer(new URL(adresse).origin, this.env.SITE), TTL: '1800', Urgency: 'high', 'Content-Length': '0' } });
      await r.body?.cancel(); return r.status;
    } catch { return 599; }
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

/* Un groupe : une fiche chiffrée par membre. Chacun ne peut changer que la sienne */
export class Groupe extends Freine {
  async lire(v) {
    if (this.trop(240)) return { s: 429 }; const n = await this.ctx.storage.get('v'); if (!n) return { s: 404 }; if (n === v) return { s: 204 };
    const f = {}; (await this.ctx.storage.list({ prefix: 'f:' })).forEach((x, k) => { f[k.slice(2)] = { t: x.t, x: b64(x.x) }; }); return { s: 200, v: n, f };
  }
  async ecrire(qui, jeton, x) {
    if (this.trop(240)) return { s: 429 }; const j = await empreinte(jeton), a = await this.ctx.storage.get('f:' + qui), n = await this.ctx.storage.get('v') || 0;
    if (a && a.j !== j) return { s: 403 }; if (!a && (await this.ctx.storage.list({ prefix: 'f:' })).size >= MAX_MEMBRES) return { s: 409 }; const v = Math.max(n + 1, Date.now()); // jamais deux fois le même numéro, même si le groupe s'est vidé entre-temps
    await this.ctx.storage.put({ ['f:' + qui]: { j, t: Date.now(), x }, v }); if (!n) await this.ctx.storage.setAlarm(Date.now() + 30 * JOUR); return { s: 200, v };
  }
  async quitter(qui, jeton) {
    const a = await this.ctx.storage.get('f:' + qui); if (!a) return { s: 200 }; if (a.j !== await empreinte(jeton)) return { s: 403 };
    await this.ctx.storage.delete('f:' + qui); return this.menage();
  }
  /* Plus personne, ou des gens qui ne viennent plus depuis trois mois : on ne garde rien pour rien */
  async menage() {
    const l = await this.ctx.storage.list({ prefix: 'f:' }), vieux = [...l].filter(([, x]) => Date.now() - x.t > 90 * JOUR).map(([k]) => k); if (vieux.length) await this.ctx.storage.delete(vieux);
    if (l.size === vieux.length) { await this.ctx.storage.deleteAlarm(); await this.ctx.storage.deleteAll(); return { s: 200 }; } await this.ctx.storage.put('v', (await this.ctx.storage.get('v') || 0) + 1); return { s: 200 };
  }
  async alarm() { await this.menage(); if (await this.ctx.storage.get('v')) await this.ctx.storage.setAlarm(Date.now() + 30 * JOUR); }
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
  async alarm() { if (await this.vivant()) await this.ctx.storage.setAlarm(Date.now() + 90 * JOUR); }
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
  if (!env.HOTE_ESSAI && !await de('ip:' + (req.headers.get('CF-Connecting-IP') || '')).passage(60)) return dit(429, { erreur: 'attends' });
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

/* Paquets chiffrés : le contenu ne fait que passer */
async function paquets(req, env, chemin, tetes) {
  const m = /^\/(boite|groupe)\/([0-9a-f]{32})(?:\/([0-9a-f]{16}))?$/.exec(chemin), dit = (s, o) => new Response(s === 204 ? null : JSON.stringify(o || {}), { status: s, headers: tetes }); if (!m) return dit(404, { erreur: 'introuvable' });
  const boite = m[1] === 'boite', esp = boite ? env.BOITE : env.GROUPE, jeton = req.headers.get('X-Jeton') || '', q = new URL(req.url).searchParams, n = Math.max(0, parseInt(q.get('n') || '0', 10) || 0); if (!esp) return dit(501, { erreur: 'pas encore installé' });
  if (boite ? m[3] : !m[3] !== (req.method === 'GET')) return dit(404, { erreur: 'introuvable' }); const o = esp.get(esp.idFromName(m[2]));
  if (req.method === 'GET') { const r = await o.lire(n); return r.s !== 200 ? dit(r.s) : boite ? new Response(r.x, { headers: { ...tetes, 'Content-Type': 'application/octet-stream', 'X-N': String(r.n) } }) : dit(200, { v: r.v, f: r.f }); }
  if (!/^[\w-]{32,64}$/.test(jeton)) return dit(403, { erreur: 'jeton' });
  if (req.method === 'DELETE') return dit((boite ? await o.effacer(jeton) : await o.quitter(m[3], jeton)).s);
  if (req.method !== 'PUT') return dit(405); const max = boite ? MAX_PAQUET : MAX_FICHE; if (+(req.headers.get('Content-Length') || 0) > max) return dit(413, { erreur: 'trop gros' });
  const x = new Uint8Array(await req.arrayBuffer()); if (x.length > max) return dit(413, { erreur: 'trop gros' }); if (x.length < 30) return dit(400, { erreur: 'vide' });
  const r = boite ? await o.ecrire(n, jeton, x, q.get('court') === '1') : await o.ecrire(m[3], jeton, x); return dit(r.s, { n: r.n, v: r.v });
}

export default {
  async fetch(req, env) {
    const sites = (env.SITE + ' ' + (env.AUSSI || '')).trim().split(/\s+/).map(x => new URL(x).origin), origine = req.headers.get('Origin'), chemin = new URL(req.url).pathname, permis = sites.includes(origine) || (env.HOTE_ESSAI && /^http:\/\/localhost:\d+$/.test(origine || ''));
    const tetes = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', Vary: 'Origin', ...(permis ? { 'Access-Control-Allow-Origin': origine, 'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE', 'Access-Control-Allow-Headers': 'Content-Type, X-Jeton', 'Access-Control-Expose-Headers': 'X-N', 'Access-Control-Max-Age': '86400' } : {}) };
    const rep = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: tetes });
    if (req.method === 'OPTIONS') return new Response(null, { status: permis ? 204 : 403, headers: tetes });
    if (req.method === 'GET' && chemin === '/') return rep({ service: 'Rappels de Jwangenda', etat: 'ok', version: env.COMPTE ? 3 : 2, services: ['rappels', ...(env.BOITE && env.GROUPE ? ['boite', 'groupe'] : []), ...(env.COMPTE ? ['compte'] : [])], google: env.GOOGLE_ID || '' });
    if (!permis) return rep({ erreur: 'origine' }, 403);
    try {
      if (chemin.startsWith('/compte/')) return await comptes(req, env, chemin, tetes);
      if (/^\/(boite|groupe)\//.test(chemin)) return await paquets(req, env, chemin, tetes);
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
