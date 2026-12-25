/* Jwangenda, serveur de rappels.
   Il ne connaît que deux choses : l'adresse de notification d'un appareil et des heures.
   Ni nom, ni titre, ni compte. À l'heure dite, il envoie un signal vide ; c'est le téléphone qui affiche le texte. */
import { DurableObject } from 'cloudflare:workers';

const MAX_HEURES = 100, HORIZON = 62 * 864e5, MAX_CORPS = 6000, RETARD_MAX = 30 * 6e4;
const HOTES = [/^fcm\.googleapis\.com$/, /^updates\.push\.services\.mozilla\.com$/, /^web\.push\.apple\.com$/, /^[a-z0-9-]+\.notify\.windows\.com$/];
const b64 = x => btoa(String.fromCharCode(...new Uint8Array(x))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const texte64 = s => b64(new TextEncoder().encode(s));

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

export default {
  async fetch(req, env) {
    const sites = (env.SITE + ' ' + (env.AUSSI || '')).trim().split(/\s+/).map(x => new URL(x).origin), origine = req.headers.get('Origin'), chemin = new URL(req.url).pathname, permis = sites.includes(origine) || (env.HOTE_ESSAI && /^http:\/\/localhost:\d+$/.test(origine || ''));
    const tetes = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', Vary: 'Origin', ...(permis ? { 'Access-Control-Allow-Origin': origine, 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' } : {}) };
    const rep = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: tetes });
    if (req.method === 'OPTIONS') return new Response(null, { status: permis ? 204 : 403, headers: tetes });
    if (req.method === 'GET' && chemin === '/') return rep({ service: 'Rappels de Jwangenda', etat: 'ok' });
    if (!permis) return rep({ erreur: 'origine' }, 403);
    try {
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
