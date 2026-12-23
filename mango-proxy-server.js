/* =========================================================================
 * mango-proxy-server.js — однофайловый прокси/бэкенд для mango-vpbx-manager.html
 *
 * Без внешних зависимостей: только встроенные модули Node (http, crypto, fs,
 * path). Требуется Node.js 18+ (используется глобальный fetch).
 *
 * Что делает:
 *   1. Отдаёт HTML-фронтенд на GET / (та же папка, что и этот скрипт).
 *   2. Хранит пользователей приложения и кабинеты Mango в JSON-файле
 *      (mango-proxy-data.json рядом со скриптом). Пароли хешируются (sha256
 *      от случайной соли + пароль).
 *   3. RBAC: admin / manager.
 *        admin   — всё: кабинеты (вкл. api_key/salt/domain), пользователи,
 *                  сотрудники, SIP, журнал.
 *        manager — пулы кабинетов (только диапазоны), сотрудники, SIP.
 *                  Не видит api_key/salt/domain-редактирование, журнал, пользователей.
 *      Сессии — bearer-токены в памяти (TTL 8 ч).
 *   4. Подписывает и проксирует запросы к Mango Office:
 *        sign = sha256(vpbx_api_key + json + vpbx_api_secret)
 *        тело: vpbx_api_key=<..>&sign=<..>&json=<..>  (form-urlencoded)
 *      Поддерживаемые endpoint'ы Mango: config/users/request, roles,
 *      incominglines, domains, sips, groups, schemas, forwarding/numbers,
 *      member/create|update|delete, sip/create|update|delete,
 *      group/create|update|delete, schema/set,
 *      forwarding/number/add|change|remove.
 *   5. Журнал аудита (audit.log, JSONL): входы, CRUD пользователей/кабинетов,
 *      CRUD сотрудников/SIP, очистка журнала. Чтение/скачивание/очистка —
 *      только admin.
 *
 * Запуск:
 *   node mango-proxy-server.js            # порт 3000
 *   PORT=8080 node mango-proxy-server.js  # свой порт
 * Затем открыть http://localhost:3000/  (логин по умолчанию admin / admin)
 * ========================================================================= */
'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
// HOST: интерфейс для прослушивания. По умолчанию 127.0.0.1 — приложение не торчит наружу
// напрямую, доступ идёт через реверс-прокси (nginx). Для стендов без nginx можно задать HOST=0.0.0.0.
const HOST = process.env.HOST || '127.0.0.1';
const HERE = __dirname;
const HTML_FILE = path.join(HERE, 'mango-vpbx-manager.html');
const DATA_FILE = path.join(HERE, 'mango-proxy-data.json');
const AUDIT_FILE = path.join(HERE, 'audit.log');
const SESSION_TTL = 8 * 60 * 60 * 1000; // 8 часов

// URL API Mango Office. По умолчанию — прод-адрес, в проде НЕ меняется.
// Переменная оставлена для: тестов на локальном stub (MANGO_BASE=http://localhost:PORT/vpbx/),
// смены хоста API Mango или прокси/зеркала в контуре компании.
const MANGO_BASE = process.env.MANGO_BASE || 'https://app.mango-office.ru/vpbx/';

// Каталог для автопровижена телефонов (TFTP/HTTP). Сюда пишутся <MAC>.cfg.
// По умолчанию /data/tftp — стандартный корень tftpd-hpa/dnsmasq в проде.
// Для стенда/тестов задайте TFTP_DIR=/tmp/tftptest (или другой доступный путь).
const TFTP_DIR = process.env.TFTP_DIR || '/data/tftp';
// Лог tftpd-hpa (через rsyslog, см. README). Отсюда читаем RRQ-запросы <MAC>.cfg,
// чтобы собрать таблицу «номер → MAC → IP → дата» (раздел «IP-адреса»).
// На стенде задайте TFTP_LOG=/tmp/tftpdtest.log (или другой доступный путь).
const TFTP_LOG = process.env.TFTP_LOG || '/var/log/tftpd.log';
// Кэш-таблица IP-телефонов. При обновлении сливается с логом (старые записи не удаляются).
const TFTP_IPS_FILE = path.join(HERE, 'tftp-ips.json');
const EMP_FILE = path.join(HERE, 'employees.json'); // кеш справочника: плоский нормализованный список (см. normalizeMangoUsers)
// Расписание планировщика (см. startScheduler): список значений «HH:MM» через запятую.
// ПУСТОЕ значение (EMP_REFRESH_AT="") полностью отключает это обновление.
// EMP_REFRESH_AT — обновление employees.json (по умолчанию раз в сутки, 01:00);
// IPS_REFRESH_AT — обновление tftp-ips.json (по умолчанию 02:00 и 14:00).
// Пример «каждый час»: EMP_REFRESH_AT=00:00,01:00,...,23:00
// Пустое значение (EMP_REFRESH_AT="") — отключить обновление (см. parseSchedule).
// Поэтому || -фолбэк здесь НЕ нужен: он бы превратил "" в дефолт.
const EMP_REFRESH_AT = process.env.EMP_REFRESH_AT;
const IPS_REFRESH_AT = process.env.IPS_REFRESH_AT;
const EXT_FIELDS = [
  'general.user_id', 'general.sips', 'groups', 'general.access_role_id',
  'telephony.dial_alg', 'telephony.numbers.schedule', 'telephony.line_id',
  'telephony.trunk_number_id', 'general.mobile', 'general.login',
  'general.use_status', 'general.use_cc_numbers',
];

const ROLES = {
  admin:   { label: 'Администратор', canManageCabinets: true,  canManageUsers: true,  canManagePools: true, canManageEmployees: true, canRefresh: true, canViewAudit: true,  canViewUsers: true, canManageHelp: true  },
  manager: { label: 'Модератор',     canManageCabinets: false, canManageUsers: true,  canManagePools: true, canManageEmployees: true, canRefresh: true, canViewAudit: false, canViewUsers: true, canManageHelp: false },
  viewer:  { label: 'Гость (read-only)', canManageCabinets: false, canManageUsers: false, canManagePools: false, canManageEmployees: false, canRefresh: true, canViewAudit: false, canViewUsers: true, canManageHelp: false },
};

/* Текст справки по умолчанию (как readme). Подкладывается в data.help при первом
 * старте; затем администратор может свободно редактировать через раздел «Справка».
 * Хранится как обычный текст — переводы строк сохраняются. */
const DEFAULT_HELP = [
  'Манго ВАТС — панель администрирования',
  '',
  'Приложение для управления виртуальными АТС Mango Office: сотрудники, SIP, группы, ' +
  'номера ВАТС, схемы распределения и правила переадресации — в одном окне, по всем ' +
  'кабинетам сразу.',
  '',
  'Разделы',
  '• Дашборд — сводка по сотрудникам и кабинетам, быстрые метрики.',
  '• Сотрудники — общий список по всем кабинетам: добавочный, SIP, статус, группа, ' +
  'схема. Поиск, фильтры, сортировка, массовые операции, экспорт в CSV.',
  '• Группы — группы дозвона кабинета: состав операторов, алгоритм распределения.',
  '• Номера ВАТС — внешние номера кабинета и привязка к схемам.',
  '• Схемы — схемы распределения звонков по времени и условиям.',
  '• Переадресации — правила переадресации по клиентским номерам.',
  '• IP-адреса — телефоны, запросившие конфиг по TFTP: MAC, IP и добавочный ' +
  '(из account.1.label конфига). Источник — лог tftpd-hpa; если конфига нет — ' +
  'телефон настроен вручную (без номера). Клик по IP копирует адрес.',
  '• Пулы номеров — диапазоны добавочных по кабинетам (для менеджеров).',
  '• Кабинеты — подключение кабинетов Mango (vpbx_id, api_key, api_salt, домен).',
  '• Пользователи — учётные записи приложения и роли (только администратор).',
  '• Журнал — аудит действий: входы, CRUD, операции с Mango (только администратор).',
  '• Справка — этот текст. Редактирование доступно только администраторам.',
  '',
  'Роли',
  '• Администратор — полный доступ: кабинеты, пользователи, справка, журнал, ' +
  'все операции с сотрудниками/SIP/телефонией.',
  '• Модератор — управление сотрудниками, SIP и пулами номеров; без доступа к ' +
  'кабинетам, пользователям, журналу и редактированию справки.',
  '• Гость (read-only) — только просмотр и поиск по тем же разделам, что у модератора; ' +
  'без редактирования и без раздела «Кабинеты».',
  '',
  'Как начать',
  '1. Администратор добавляет кабинет (раздел «Кабинеты»): vpbx_id, api_key и ' +
  'api_salt берутся в личном кабинете Mango Office → Настройки → API.',
  '2. После сохранения сотрудники подгружаются из Mango автоматически.',
  '3. Смените пароль администратора по умолчанию (admin/admin) в разделе «Пользователи».',
  '',
  'Замечание об API Mango',
  'Некоторые операции (удаление группы/правила переадресации) выполняются мгновенно ' +
  'на стороне записи, но в списке (чтение) могут «видны» ещё несколько минут — это ' +
  'поведение самого API Mango Office. Приложение удаляет запись из интерфейса ' +
  'оптимистично сразу; кнопка «↻ Обновить» принудительно перечитывает данные из Mango.',
  '',
  'Поддержка: обратитесь к администратору системы.',
].join('\n');

/* ----------------------------- хранилище ----------------------------- */
function loadData() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const d = JSON.parse(raw);
    if (!d.users) d.users = [];
    if (!d.cabinets) d.cabinets = [];
    if (!Array.isArray(d.cfgTemplates)) d.cfgTemplates = [];
    if (typeof d.help !== 'string') d.help = DEFAULT_HELP; // первый старт / старый файл
    return d;
  } catch (e) {
    const seed = { users: [makeUser('admin', 'Администратор', 'admin', 'admin')], cabinets: [], help: DEFAULT_HELP };
    saveData(seed);
    return seed;
  }
}
function saveData(d) {
  // атомарная запись: temp + rename
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(d, null, 2), 'utf8');
  fs.renameSync(tmp, DATA_FILE);
}
function makeUser(user, name, role, pass) {
  const salt = crypto.randomBytes(8).toString('hex');
  return {
    id: 'u_' + crypto.randomBytes(6).toString('hex'),
    user: String(user).trim(),
    name: name || user,
    role,
    salt,
    passHash: hashPass(salt, pass),
  };
}
function hashPass(salt, pass) {
  return crypto.createHash('sha256').update(salt + ':' + pass, 'utf8').digest('hex');
}
function checkPass(u, pass) { return u && u.passHash === hashPass(u.salt, pass); }
function publicUser(u) { return { id: u.id, user: u.user, name: u.name, role: u.role }; }
// Какие пользователи видит текущая сессия в разделе «Пользователи»:
// admin — всех; manager — модераторов и гостей; viewer — только себя.
function visibleUsers(s, users) {
  if (!s) return [];
  if (s.role === 'admin') return users;
  if (s.role === 'manager') return users.filter(u => u.role === 'manager' || u.role === 'viewer');
  return users.filter(u => u.user === s.user);
}

/* кабинеты: наружу отдаём без секретов (api_key/salt маскируются);
 * domain — не секрет, нужен фронту для автозаполнения SIP. */
function publicCabinet(c) {
  return {
    id: c.id,
    name: c.name,
    vpbx_id: c.vpbx_id || '',
    api_key: maskKey(c.api_key),
    api_salt: maskKey(c.api_salt),
    domain: c.domain || '',
    pools: Array.isArray(c.pools)
      ? c.pools.map(p => ({ name: p.name || '', start: Number(p.start), end: Number(p.end) }))
          .filter(p => isFinite(p.start) && isFinite(p.end) && p.end >= p.start)
      : (c.pool ? [{ name: 'Пул 1', start: Number(c.pool.start), end: Number(c.pool.end) }] : []),
  };
}
function maskKey(k) {
  if (!k) return '';
  const s = String(k);
  if (s.length <= 6) return '••••';
  return s.slice(0, 3) + '••••' + s.slice(-3);
}
function normPools(arr) {
  if (!Array.isArray(arr)) return [];
  return arr.map(p => ({ name: String(p.name || '').trim(), start: Number(p.start), end: Number(p.end) }))
    .filter(p => isFinite(p.start) && isFinite(p.end) && p.end >= p.start);
}

/* ----------------------------- сессии ----------------------------- */
const sessions = new Map(); // token -> { user, role, name, expires }
function newSession(u) {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, { user: u.user, role: u.role, name: u.name, expires: Date.now() + SESSION_TTL });
  return token;
}
function getSession(token) {
  if (!token) return null;
  const s = sessions.get(token);
  if (!s) return null;
  if (Date.now() > s.expires) { sessions.delete(token); return null; }
  return s;
}
function dropSession(token) { sessions.delete(token); }

/* ----------------------------- утилиты HTTP ----------------------------- */
function send(res, code, obj, headers) {
  const body = typeof obj === 'string' || Buffer.isBuffer(obj) ? obj : JSON.stringify(obj);
  const h = { 'Content-Type': 'application/json; charset=utf-8' };
  if (headers) Object.assign(h, headers);
  res.writeHead(code, h);
  res.end(body);
}
function sendText(res, code, txt, headers) {
  const h = { 'Content-Type': 'text/plain; charset=utf-8' };
  if (headers) Object.assign(h, headers);
  res.writeHead(code, h);
  res.end(txt);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch (e) { reject(new Error('Некорректный JSON')); }
    });
    req.on('error', reject);
  });
}
function getBearer(req) {
  const a = req.headers['authorization'] || '';
  const m = a.match(/^Bearer\s+(.+)$/i);
  return m ? m[1] : null;
}
function authReq(req) { return getSession(getBearer(req)); }
function can(s, perm) { return s && ROLES[s.role] && ROLES[s.role][perm]; }
function clientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || '';
}

/* ----------------------------- журнал аудита ----------------------------- */
/* JSONL: одна строка = один JSON. core-поля (ts/action/ip/user/role) не
 * перезаписываются extra. */
function logAudit(s, action, extra, req) {
  try {
    const rec = { ts: new Date().toISOString(), action, ip: clientIp(req) };
    if (s) { rec.user = s.user; rec.role = s.role; }
    if (extra && typeof extra === 'object') {
      for (const k in extra) { if (!(k in rec)) rec[k] = extra[k]; }
    }
    fs.appendFileSync(AUDIT_FILE, JSON.stringify(rec) + '\n', 'utf8');
  } catch (e) { console.error('audit write fail:', e && e.message); }
}
function readAuditAll() {
  let raw;
  try { raw = fs.readFileSync(AUDIT_FILE, 'utf8'); } catch (e) { return []; }
  const out = [];
  for (const line of raw.split('\n')) {
    const t = line.trim();
    if (!t) continue;
    try { out.push(JSON.parse(t)); } catch (e) { /* пропускаем битые строки */ }
  }
  return out;
}
function filterAudit(rows, f) {
  const fromMs = f.from ? new Date(f.from + 'T00:00:00.000Z').getTime() : null;
  const toMs = f.to ? new Date(f.to + 'T23:59:59.999Z').getTime() : null;
  return rows.filter(r => {
    if (!r || !r.ts) return false;
    if (f.user && r.user !== f.user) return false;
    if (f.action && r.action !== f.action) return false;
    const t = new Date(r.ts).getTime();
    if (fromMs && t < fromMs) return false;
    if (toMs && t > toMs) return false;
    return true;
  });
}
function writeAudit(rows) {
  const tmp = AUDIT_FILE + '.tmp';
  fs.writeFileSync(tmp, rows.map(r => JSON.stringify(r)).join('\n') + '\n', 'utf8');
  fs.renameSync(tmp, AUDIT_FILE);
}
function distinctAuditValues(rows, key) {
  const s = new Set();
  rows.forEach(r => { if (r && r[key] != null && r[key] !== '') s.add(String(r[key])); });
  return [...s].sort();
}

/* ----------------------------- TFTP: таблица IP-телефонов ----------------------------- */
/* Разбор лога tftpd-hpa (rsyslog): ищем строки RRQ для файлов <MAC>.cfg и собираем
 * таблицу { mac, ip, number, date }. Запросы y000000000000.cfg (общий конфиг Yealink),
 * SEP<MAC>.xml.cnf (Cisco) и прочее — игнорируем (фильтр «ровно 12 hex + .cfg»).
 * Номер берём из файла <TFTP_DIR>/<MAC>.cfg (account.1.label, запас — user_name/auth_name).
 * Если файла нет (телефон настроен вручную, без нашего конфига) — number пусто.
 * По MAC оставляем самую свежую запись (последний IP и дату обращения). */
const MONTHS = { jan:0, feb:1, mar:2, apr:3, may:4, jun:5, jul:6, aug:7, sep:8, oct:9, nov:10, dec:11 };
function syslogToDate(header) {
  if (!header) return null;
  // ISO 8601: "2026-12-09T11:09:04.725939+04:00" — rsyslog по умолчанию пишет так;
  // Node разбирает этот формат напрямую (со смещением часового пояса).
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(header)) {
    const d = new Date(header);
    return isNaN(d.getTime()) ? null : d;
  }
  // header вида "Dec  8 10:23:45" (год в syslog нет — подставляем текущий,
  // откатываясь на прошлый год, если месяц «новее» текущего — лог может быть
  // за конец декабря, а сейчас январь)
  const m = /^(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})/.exec(header);
  if (!m) return null;
  const mon = MONTHS[m[1].toLowerCase()];
  if (mon == null) return null;
  const now = new Date();
  let year = now.getFullYear();
  if (mon > now.getMonth()) year -= 1;
  const d = new Date(year, mon, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]));
  return isNaN(d.getTime()) ? null : d;
}
function readTftpIpsCache() {
  try { return JSON.parse(fs.readFileSync(TFTP_IPS_FILE, 'utf8')); }
  catch (e) { return { items: [], refreshedAt: null }; }
}
function writeTftpIpsCache(cache) {
  const tmp = TFTP_IPS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(cache, null, 2), 'utf8');
  fs.renameSync(tmp, TFTP_IPS_FILE);
}
// Кеш справочника сотрудников для мгновенного показа при входе в раздел.
// Mango API не отдаёт пароли (sip_password, пароль ЛК) — в нормализованных данных
// их нет; на всякий случай перед записью вычищаем любые ключи-секреты.
function readEmpCache() {
  try { return JSON.parse(fs.readFileSync(EMP_FILE, 'utf8')); }
  catch (e) { return { employees: [], refreshedAt: null }; }
}
// Нормализация сырого ответа Mango config/users/request в плоский список сотрудников.
// Единый формат кеша employees.json: фронт кладёт таблицу напрямую, без повторной
// нормализации. city — локальное поле (не из Mango), подставляется из прежнего файла.
function normalizeMangoUsers(rawUsers, cabinetId, cabinetName, cityOf){
  const out = [];
  const list = Array.isArray(rawUsers)?rawUsers:(rawUsers && rawUsers.users?rawUsers.users:[]);
  for(const u of list||[]){
    const g = u.general||{};
    const t = u.telephony||{};
    const nums = Array.isArray(t.numbers)?t.numbers:[];
    const isFree = /^(свободн|свободен|освобожд)/i.test((g.name||'').trim());
    const emp = {
      cabinetId, cabinetName,
      isFree,
      extension: t.extension ?? g.extension ?? '',
      name: g.name||'(без имени)',
      email: g.email||'',
      department: g.department||'',
      position: g.position||'',
      mobile: g.mobile||'',
      login: g.login||'',
      userId: g.user_id??null,
      accessRoleId: g.access_role_id??null,
      useStatus: g.use_status??null,
      useCcNumbers: g.use_cc_numbers??null,
      sips: Array.isArray(g.sips)?g.sips.map(s=>s.number||s):[],
      outgoingline: t.outgoingline||null,
      dialAlg: t.dial_alg??null,
      lineId: t.line_id??null,
      trunkNumberId: t.trunk_number_id??null,
      groups: Array.isArray(u.groups)?u.groups:[],
      numbers: nums.map(n=>({
        number: n.number||'',
        numberNormalized: n.number_normalized||n.number||'',
        protocol: n.protocol||'tel',
        order: n.order??0,
        waitSec: n.wait_sec??null,
        status: n.status||'off',
      })),
      city: cityOf(cabinetId, g.user_id),   // локальное поле: Mango его не знает и не перезатирает
    };
    if(nums.length===0){emp.anyStatus='none';}
    else if(nums.some(n=>n.status==='on')){emp.anyStatus='on';}
    else {emp.anyStatus='off';}
    out.push(emp);
  }
  return out;
}
// Рекурсивно вычистить ключи-секрета (страховка: ext_fields пароли не запрашивает,
// но ответ «сырой» проходит через normalizeMangoUsers до записи в файл).
function stripSecrets(obj){
  if(Array.isArray(obj)) return obj.map(stripSecrets);
  if(obj && typeof obj==='object'){
    const c={};
    for(const k in obj){
      if(k==='password'||k==='sip_password'||k==='secret'||k==='api_salt') continue;
      c[k]=stripSecrets(obj[k]);
    }
    return c;
  }
  return obj;
}
// Запись кеша:employees = плоский нормализованный список. Города переносятся из
// уже сохранённого файла (локальные поля), чтобы обновление справочника их не затирало.
function writeEmpCache(cabinets) {
  const prev = readEmpCache();
  const prevCity = {};
  for(const e of (prev.employees||[])){ if(e.userId!=null && e.city) prevCity[e.cabinetId+':'+e.userId]=e.city; }
  const cityOf = (cabId, uid) => (uid!=null && prevCity[cabId+':'+uid]) || '';
  const employees = [];
  for(const c of (Array.isArray(cabinets)?cabinets:[])){
    employees.push(...normalizeMangoUsers(c.raw, c.id, c.name, cityOf));
  }
  const cache = { employees: stripSecrets(employees), refreshedAt: new Date().toISOString() };
  const tmp = EMP_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(cache, null, 2), 'utf8');
  fs.renameSync(tmp, EMP_FILE);
}
// Точечное обновление города в кеше (employees.json) без похода в Mango:
// находится запись cabinetId:userId и у неё меняется только поле city.
function setEmpCity(key, city){
  const cache = readEmpCache();
  const employees = Array.isArray(cache.employees) ? cache.employees : [];
  const [cabId, uid] = String(key).split(':');
  const found = employees.find(e => String(e.cabinetId)===String(cabId) && String(e.userId)===uid);
  if(!found) return false;
  found.city = city || '';
  const tmp = EMP_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify({ employees, refreshedAt: cache.refreshedAt || new Date().toISOString() }, null, 2), 'utf8');
  fs.renameSync(tmp, EMP_FILE);
  return true;
}
// Из конфига телефона (<mac>.cfg) берём «номер» (account.1.label → user_name → auth_name),
// «ФИО» (account.1.display_name — как его видят вызывающие, Yealink отдаёт в DISPLAED_NAME;
// запас — account.1.display_name) и SIP-сервер (account.1.sip_server_host /
// sip_server.1.address / .domain). sipHost отдаём фронту как есть (нижний регистр,
// без порта): кабинет фронт определяет отдельно — по SIP-колонке сотрудников (домен
// после @ в e.sips[0] → кабинет). Возвращает {number, fio, sipHost} или null,
// если файла конфига нет (телефон настроен вручную).
function readPhoneInfo(mac) {
  const file = path.join(TFTP_DIR, mac + '.cfg');
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); } catch (e) { return null; }   // файла нет → вручную
  const pick = (key) => {
    const re = new RegExp('^' + key + '\\s*=\\s*(.+?)\\s*$', 'm');
    const m = re.exec(raw);
    if (!m) return '';
    return m[1].replace(/^["']|["']$/g, '').trim();
  };
  const number = pick('account\\.1\\.label') || pick('account\\.1\\.user_name') || pick('account\\.1\\.auth_name') || '';
  // ФИО с телефона: display_name (что высвечивается при звонке). Запасной источник
  // user_name/auth_name НЕ используем — это логины, не ФИО.
  const fio = pick('account\\.1\\.display_name') || '';
  const sipHost = (pick('account\\.1\\.sip_server_host')
    || pick('account\\.1\\.sip_server\\.1\\.address')
    || pick('account\\.1\\.sip_server\\.1\\.domain')
    || '').toLowerCase().replace(/:\d+$/, '').trim();
  return { number, fio, sipHost };
}
// Телефон (Yealink) запрашивает конфиг именно в нижнем регистре: <mac>.cfg.
// Поэтому регулярка ловит только lowercase-12-hex — это заодно отсекает y000000000000.cfg
// (общий конфиг Yealink), SEP<MAC>.xml.cnf (Cisco) и прочие не-MAC запросы.
// Лог читаем только за последние 3 недели (автопровижн раз в 2 недели — запас в неделю);
// для одинакового MAC оставляем САМУЮ СВЕЖУЮ запись (последний IP и дату). Дубликаты по
// номеру в разных кабинетах не схлопываются: это разные телефоны (разные MAC) → разные строки,
// а колонку «Кабинет» фронт достраивает по SIP-домену (домен после @ в e.sips[0] сотрудника).
const IPS_MAX_AGE_MS = 21 * 86400000; // 3 недели
function tftpLogExists() { try { fs.statSync(TFTP_LOG); return true; } catch (e) { return false; } }
function parseTftpLogItems() {
  let raw;
  try { raw = fs.readFileSync(TFTP_LOG, 'utf8'); }
  catch (e) { return null; }                              // лог недоступен
  const macRe = /\b([0-9a-f]{12})\.cfg\b/;               // ровно 12 hex, нижний регистр
  const ipRe = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/;
  const tsRe = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)|\w{3}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2})/;
  const cutoff = Date.now() - IPS_MAX_AGE_MS;
  const byMac = new Map();                               // mac -> { mac, ip, date, dateMs }
  for (const line of raw.split(/\r?\n/)) {
    const fm = macRe.exec(line);
    if (!fm) continue;                                   // не <mac>.cfg — пропускаем
    const ip = (ipRe.exec(line) || [])[1];
    if (!ip) continue;                                   // IP в строке нет
    const mac = fm[1];                                   // уже lowercase
    const d = syslogToDate((tsRe.exec(line) || [])[1] || '');
    if (!d) continue;                                    // без даты актуальность не оценить — пропускаем
    const dateMs = d.getTime();
    if (dateMs < cutoff) continue;                       // старше 3 недель — игнорируем
    const cur = byMac.get(mac);
    if (!cur || dateMs >= cur.dateMs) {                  // для MAC оставляем самый свежий запрос
      byMac.set(mac, { mac, ip, date: d.toISOString(), dateMs });
    }
  }
  return [...byMac.values()]
    .map(r => {
      const info = readPhoneInfo(r.mac) || { number: '', fio: '', sipHost: '' };
      return { mac: r.mac, ip: r.ip, number: info.number || '', fio: info.fio || '', sipHost: info.sipHost || '', date: r.date };
    })
    .sort((a, b) => (b.date || '').localeCompare(a.date || ''));   // свежие сверху
}
// Снимок таблицы для фронта: читаем JSON-кеш (мгновенно, лог не трогаем). Если кеш пуст
// и TFTP-лог доступен — автоматически парсим лог один раз, чтобы таблица была видна сразу
// при первом входе в раздел, без нажатия «Обновить».
function getIpsSnapshot() {
  const logPresent = tftpLogExists();
  const c = readTftpIpsCache();
  let items = Array.isArray(c.items) ? c.items : [];
  let refreshedAt = c.refreshedAt || null;
  if (!items.length && logPresent) {
    const fresh = parseTftpLogItems();
    if (fresh && fresh.length) {
      items = fresh;
      refreshedAt = new Date().toISOString();
      try { writeTftpIpsCache({ items, refreshedAt }); } catch (e) {}
    }
  }
  return { items, refreshedAt, logPath: TFTP_LOG, logPresent, tftpDir: TFTP_DIR };
}
// Перечитать TFTP-лог и СЛИТЬ с кешем (старые записи сохраняются). = «↻ Обновить».
function refreshIpsCache() {
  const fresh = parseTftpLogItems() || [];
  // Слияние вместо полной замены: записи, которых больше нет в логе (в т.ч. после
  // ротации лога), СОХРАНЯЕМ — их удаляют только кнопки «Очистить …». Из лога
  // берём свежие IP/дату для каждого MAC.
  const prev = readTftpIpsCache();
  const prevItems = Array.isArray(prev.items) ? prev.items : [];
  const merged = new Map();
  for (const r of prevItems) { if (r && r.mac) merged.set(r.mac, r); }
  for (const r of fresh) {
    const cur = merged.get(r.mac);
    if (!cur || !cur.date || (r.date && r.date >= cur.date)) merged.set(r.mac, r);
  }
  const items = [...merged.values()].sort((a, b) => (b.date || '').localeCompare(a.date || ''));
  const refreshedAt = new Date().toISOString();
  try { writeTftpIpsCache({ items, refreshedAt }); } catch (e) {}
  return { items, refreshedAt, logPath: TFTP_LOG, logPresent: tftpLogExists(), tftpDir: TFTP_DIR };
}
// Удалить одну запись по MAC (регистр приводим к нижнему).
function deleteIpsEntry(mac) {
  const c = readTftpIpsCache();
  const items = (Array.isArray(c.items) ? c.items : []).filter(r => String(r.mac).toLowerCase() !== String(mac).toLowerCase());
  const refreshedAt = c.refreshedAt || new Date().toISOString();
  try { writeTftpIpsCache({ items, refreshedAt }); } catch (e) {}
  return { items, refreshedAt, logPath: TFTP_LOG, logPresent: tftpLogExists(), tftpDir: TFTP_DIR };
}
// Очистка таблицы: {all:true} — полностью стереть JSON (таблица пустеет, как «Очистить всё» в Журнале);
// {olderThanMonths:N} — удалить записи старше N месяцев. Возвращает {items, removed, kept, ...}.
function clearIpsCache(body) {
  const c = readTftpIpsCache();
  let items = Array.isArray(c.items) ? c.items : [];
  let removed = 0;
  if (body && body.all === true) {
    removed = items.length;
    items = [];
  } else {
    const months = parseInt(body && body.olderThanMonths);
    if (![1, 3, 6, 12].includes(months)) return null;    // невалидный запрос
    const cutoff = Date.now() - months * 30 * 86400000;
    const before = items.length;
    items = items.filter(r => { const t = new Date(r.date).getTime(); return !isFinite(t) || t >= cutoff; });
    removed = before - items.length;
  }
  const refreshedAt = c.refreshedAt || new Date().toISOString();
  try { writeTftpIpsCache({ items, refreshedAt }); } catch (e) {}
  return { items, refreshedAt, removed, kept: items.length, logPath: TFTP_LOG, logPresent: tftpLogExists(), tftpDir: TFTP_DIR };
}

/* ----------------------------- Mango API ----------------------------- */
function mangoSign(apiKey, jsonStr, apiSalt) {
  return crypto.createHash('sha256').update(apiKey + jsonStr + apiSalt, 'utf8').digest('hex');
}
async function mangoCall(cabinet, endpoint, jsonObj) {
  const json = JSON.stringify(jsonObj || {});
  const sign = mangoSign(cabinet.api_key, json, cabinet.api_salt);
  const form = new URLSearchParams();
  form.append('vpbx_api_key', cabinet.api_key);
  form.append('sign', sign);
  form.append('json', json);

  // Сетевые сбои до Mango (обрыв соединения, таймаут DNS, 502/503/504 от их балансировщика)
  // — не редкость при параллельной работе нескольких админов: каждый «↻ Обновить» бьёт
  // в config/users/request по всем кабинетам, и Mango лимитирует соединения.
  // Поэтому: таймаут на каждый заход + до 3 попыток с паузой 1с/2с. HTTP 4xx и коды
  // ошибок в самом ответе не ретраим — это осмысленные ответы, а не сбои сети.
  const ATTEMPTS = 3, TIMEOUT_MS = 30000;
  let lastErr = null;
  for (let i = 1; i <= ATTEMPTS; i++) {
    let res;
    try {
      res = await fetch(MANGO_BASE + endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (e) {
      // fetch failed / timeout — сетевой сбой, ретраим
      lastErr = new Error(mangoNetMsg(e) + (i < ATTEMPTS ? ' — попытка ' + i + ' из ' + ATTEMPTS + ', повторяю…' : ' (попыток ' + ATTEMPTS + ' — все неуспешны)'));
      console.log('[mango] ' + endpoint + ': сетевая ошибка, попытка ' + i + '/' + ATTEMPTS + ': ' + lastErr.message);
      if (i < ATTEMPTS) { await sleep(i * 1000); continue; }
      break;
    }
    const text = await res.text();
    if (!res.ok) {
      lastErr = new Error('Mango HTTP ' + res.status + ': ' + text.slice(0, 300));
      // 5xx — сбой на стороне Mango/LB; 429 — превышен лимит запросов ( Mango: код 4290).
      // Оба временные: ретраим. Остальные 4xx — осмысленный отказ, не ретраим.
      if ((res.status >= 500 || res.status === 429) && i < ATTEMPTS) {
        console.log('[mango] ' + endpoint + ': HTTP ' + res.status + ', попытка ' + i + '/' + ATTEMPTS + ' — пауза и повтор');
        await sleep(i * 1000); continue;
      }
      throw lastErr;
    }
    let data;
    try { data = JSON.parse(text); }
    catch (e) { throw new Error('Mango: некорректный JSON в ответе: ' + text.slice(0, 200)); }
    return data;
  }
  throw lastErr || new Error('Mango: неизвестная ошибка');
}
// Человеческое сообщение о сетевой ошибке fetch: голый e.message — это просто «fetch failed»,
// реальная причина — в e.cause (ECONNRESET, ETIMEDOUT, ENOTFOUND…). Достаём её наружу.
function mangoNetMsg(e){
  const cause = e && e.cause ? (e.cause.code || e.cause.message || '') : '';
  if (e && e.name === 'TimeoutError') return 'Mango: нет ответа за ' + 30 + ' с (таймаут)';
  if (e && e.name === 'AbortError') return 'Mango: запрос прерван (таймаут)';
  // UND_ERR_CONNECT_TIMEOUT — TCP-соединение не установилось (узкий канал, файрвол или
  // блок адреса на стороне сети): это не ответ Mango, а отсутствие связи с ним.
  if (cause === 'UND_ERR_CONNECT_TIMEOUT') return 'Mango: не удалось установить соединение (connect timeout) — проверьте сеть/доступ до app.mango-office.ru с этого сервера';
  return 'Mango: сеть недоступна (' + (cause || (e && e.message) || 'fetch failed') + ')';
}
function sleep(ms){ return new Promise(r => setTimeout(r, ms)); }
// Команда на IP-телефон (Yealink и др.): эквивалент
//   curl -k "https://login:password@IP/servlet?key=Reboot"   (или key=AutoP / key=Reset)
// Браузер не может сам стучаться на https телефона с самоподписанным сертификатом
// (mixed content / CORS / ошибка сертификата), поэтому запрос идёт через прокси.
async function phoneAction(ip, login, password, action){
  const auth = Buffer.from(login + ':' + password).toString('base64');
  // Ключ не кодируем: телефон Yealink ждёт literal «=» в составных ключах
  // (AlwaysFwdOn=1001, NoAnswFwdOn=1001=24); encodeURIComponent превратил бы «=» в %3D.
  // Безопасно: action/key проходит white-list валидацию в роутах /api/phones/action|forward.
  const url = 'https://' + ip + '/servlet?key=' + action;
  return new Promise((resolve, reject) => {
    const r = https.request(url, {
      method: 'GET',
      rejectUnauthorized: false,            // эквивалент curl -k
      headers: { 'Authorization': 'Basic ' + auth },
      timeout: 12000,
    }, (resp) => {
      let body = '';
      resp.on('data', c => { body += c; });
      resp.on('end', () => {
        if (resp.statusCode >= 200 && resp.statusCode < 300)
          resolve({ ok: true, status: resp.statusCode, action, ip });
        else {
          let msg = 'Телефон ответил HTTP ' + resp.statusCode + (body ? ': ' + body.slice(0, 200) : '');
          if (resp.statusCode === 403)
            msg = 'Телефон ответил HTTP 403 — доступен, но Action URI заблокирован.';
          else if (resp.statusCode === 401)
            msg += ' — неверный логин/пароль телефона.';
          reject(new Error(msg));
        }
      });
    });
    r.on('error', e => reject(new Error('Не удалось связаться с телефоном: ' + e.message)));
    r.on('timeout', () => { r.destroy(new Error('Таймаут соединения с телефоном (12с)')); });
    r.end();
  });
}
// Проверка доступности веб-интерфейса телефона (эквивалент curl -k -I https://IP/).
// Любой HTTP-ответ (даже 401) — телефон доступен; отказ соединения/таймаут — недоступен.
function checkPhone(ip){
  return new Promise((resolve)=>{
    const r = https.request('https://'+ip+'/', { method: 'HEAD', rejectUnauthorized: false, timeout: 5000 }, (resp)=>{
      resolve({ ok: true, status: resp.statusCode });
      r.destroy();
    });
    r.on('error', ()=> resolve({ ok: false }));
    r.on('timeout', ()=>{ r.destroy(); resolve({ ok: false }); });
    r.end();
  });
}
// маскируем пароли в payload перед записью в журнал аудита
function maskPayload(p){
  if(!p || typeof p!=='object') return p;
  const c={...p};
  if('password' in c) c.password='***';
  if('sip_password' in c) c.sip_password='***';
  return c;
}
// идентификатор объекта операции для журнала: приоритет — id-поля, затем человекочитаемые
function deriveTarget(p){
  if(!p || typeof p!=='object') return null;
  return p.user_id || p.sip_id || p.group_id || p.forward_id || p.line_id || p.schema_id
    || p.login || p.client_phone_number || p.name || null;
}
async function mangoRequestUsers(cabinet) {
  // Single-flight: если N админов одновременно жмут «↻ Обновить», все их запросы
  // config/users/request по одному кабинету сливаются в один реальный поход в Mango,
  // остальные ждут и получают тот же результат. Против лимитов Mango (HTTP 429/код 4290).
  const key = 'users:' + cabinet.id;
  const inflight = USERS_INFLIGHT.get(key);
  if (inflight) return inflight;
  const p = (async () => {
    try {
      const data = await mangoCall(cabinet, 'config/users/request', { ext_fields: EXT_FIELDS });
      if (Array.isArray(data)) return { users: data };
      if (data && Array.isArray(data.users)) return { users: data.users };
      if (data && data.result === 'error') throw new Error('Mango error: ' + JSON.stringify(data));
      return { users: [] };
    } finally { USERS_INFLIGHT.delete(key); }
  })();
  USERS_INFLIGHT.set(key, p);
  return p;
}
const USERS_INFLIGHT = new Map();
// Фоновое обновление кеша справочника (employees.json): обходит все кабинеты
// из конфига, запрашивает у Mango config/users/request и пишет в employees.json
// ПЛОСКИЙ нормализованный список (города переносятся из прежнего файла — writeEmpCache).
// Используется планировщиком (01:00) и роутом /api/employees/refresh.
async function refreshEmpCacheJob(){
  const data = loadData();
  const out = [];
  for(const cab of data.cabinets){
    try{
      const raw = await mangoRequestUsers(cab);   // { users: [...] }
      out.push({ id: cab.id, name: cab.name, raw });
    }catch(e){
      console.log('[emp-cache] кабинет «'+cab.name+'»: '+e.message);
    }
  }
  writeEmpCache(out);
  const n = readEmpCache().employees.length;
  console.log('[emp-cache] обновлён: '+out.length+' кабинетов, '+n+' сотрудников, '+new Date().toISOString());
  return out;
}

/* read-only Mango endpoint'ы: имя -> [mango_path, json_body] */
const MANGO_READ = {
  roles:      ['roles', {}],
  lines:      ['incominglines', {}],
  domains:    ['domains', {}],
  sips:       ['sips', {}],
  groups:     ['groups', {show_users:1}],
  schemas:    ['schemas', {}],
  forwarding: ['forwarding/numbers', {}],
};
/* mutating Mango endpoint'ы (сотрудники / SIP / группы / схемы / правила переадресации) */
const MANGO_WRITE = [
  'member/create', 'member/update', 'member/delete',
  'sip/create', 'sip/update', 'sip/delete',
  'group/create', 'group/update', 'group/delete',
  'schema/set',
  'forwarding/number/add', 'forwarding/number/change', 'forwarding/number/remove',
];

/* ----------------------------- маршруты API ----------------------------- */
async function apiRoute(req, res, parsed) {
  const p = parsed.pathname;
  const method = req.method;
  const q = parsed.searchParams;

  if (p === '/api/bootstrap' && method === 'GET') return send(res, 200, { ok: true, mode: 'live', version: '2.0' });

  // login
  if (p === '/api/login' && method === 'POST') {
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const data = loadData();
    const u = data.users.find(x => x.user === String(body.user || '').trim());
    if (!u || !checkPass(u, body.pass || '')) {
      logAudit(null, 'login.fail', { login: String(body.user || '').trim() }, req);
      return sendText(res, 401, 'Неверный логин или пароль');
    }
    const token = newSession(u);
    logAudit({ user: u.user, role: u.role }, 'login', {}, req);
    return send(res, 200, { token, ...publicUser(u) });
  }

  // logout
  if (p === '/api/logout' && method === 'POST') {
    const s = authReq(req);
    if (s) logAudit(s, 'logout', {}, req);
    dropSession(getBearer(req));
    return send(res, 200, { ok: true });
  }

  // me
  if (p === '/api/me' && method === 'GET') {
    const s = authReq(req);
    if (!s) return sendText(res, 401, 'Не авторизован');
    return send(res, 200, { user: s.user, role: s.role, name: s.name });
  }

  // смена своего пароля — доступна любой авторизованной роли
  if (p === '/api/me/password' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const newPass = String(body.newPass || '');
    if (newPass.length < 8) return sendText(res, 400, 'Новый пароль слишком короткий (мин. 8 символов)');
    const data = loadData();
    const i = data.users.findIndex(x => x.user === s.user);
    if (i < 0) return sendText(res, 404, 'Пользователь не найден');
    if (!checkPass(data.users[i], body.oldPass || '')) return sendText(res, 403, 'Неверный текущий пароль');
    data.users[i].passHash = hashPass(data.users[i].salt, newPass);
    saveData(data);
    logAudit(s, 'user.pass.change', { target: s.user }, req);
    return send(res, 200, { ok: true });
  }

  // users (RBAC)
  if (p === '/api/users' && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canViewUsers')) return sendText(res, 403, 'Нет прав');
    const data = loadData();
    return send(res, 200, visibleUsers(s, data.users).map(publicUser));
  }
  if (p === '/api/users' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageUsers')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const data = loadData();
    if (!body.user || !body.role || !ROLES[body.role]) return sendText(res, 400, 'Укажите user и корректную role');
    // единый минимум длины пароля (как при смене своего пароля)
    if (body.pass !== undefined && body.pass !== '' && String(body.pass).length < 8)
      return sendText(res, 400, 'Пароль слишком короткий (мин. 8 символов)');
    // модератор не может назначать администратора и править администраторов
    if (s.role === 'manager' && body.role === 'admin') return sendText(res, 403, 'Модератор не может назначать администратора');
    if (body.id) {
      const i = data.users.findIndex(x => x.id === body.id);
      if (i < 0) return sendText(res, 404, 'Не найден');
      if (s.role === 'manager' && data.users[i].role === 'admin') return sendText(res, 403, 'Нет прав на изменение администратора');
      data.users[i] = { ...data.users[i], user: String(body.user).trim(), name: body.name || body.user, role: body.role };
      if (body.pass) data.users[i].passHash = hashPass(data.users[i].salt, body.pass);
      saveData(data);
      logAudit(s, 'user.update', { target: data.users[i].user }, req);
      return send(res, 200, publicUser(data.users[i]));
    }
    if (!body.pass) return sendText(res, 400, 'Укажите пароль');
    if (data.users.some(x => x.user === String(body.user).trim())) return sendText(res, 400, 'Логин занят');
    const u = makeUser(body.user, body.name, body.role, body.pass);
    data.users.push(u); saveData(data);
    logAudit(s, 'user.create', { target: u.user }, req);
    return send(res, 200, publicUser(u));
  }
  const userDel = p.match(/^\/api\/users\/(.+)$/);
  if (userDel && method === 'DELETE') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageUsers')) return sendText(res, 403, 'Нет прав');
    const data = loadData();
    const i = data.users.findIndex(x => x.id === userDel[1]);
    if (i < 0) return sendText(res, 404, 'Не найден');
    if (data.users[i].user === s.user) return sendText(res, 400, 'Нельзя удалить себя');
    if (s.role === 'manager' && data.users[i].role === 'admin') return sendText(res, 403, 'Нет прав на удаление администратора');
    const removed = data.users[i].user;
    data.users.splice(i, 1); saveData(data);
    logAudit(s, 'user.delete', { target: removed }, req);
    return send(res, 200, { ok: true });
  }

  // cabinets (GET — любой авторизованный; запись — admin full / manager только pools)
  if (p === '/api/cabinets' && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    const data = loadData();
    return send(res, 200, data.cabinets.map(publicCabinet));
  }
  if (p === '/api/cabinets' && method === 'POST') {
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    const data = loadData();
    if (body.id) {
      // редактирование существующего
      if (!can(s, 'canManagePools')) return sendText(res, 403, 'Нет прав');
      const i = data.cabinets.findIndex(c => c.id === body.id);
      if (i < 0) return sendText(res, 404, 'Кабинет не найден');
      const cur = data.cabinets[i];
      const isAdmin = can(s, 'canManageCabinets');
      if (isAdmin) {
        cur.name = String(body.name || cur.name).trim();
        cur.vpbx_id = String(body.vpbx_id || '').trim();
        cur.domain = String(body.domain || '').trim();
        cur.api_key = /••••/.test(body.api_key || '') ? cur.api_key : String(body.api_key || '').trim();
        cur.api_salt = /••••/.test(body.api_salt || '') ? cur.api_salt : String(body.api_salt || '').trim();
        cur.pools = normPools(body.pools);
      } else {
        // менеджер: только пулы
        cur.pools = normPools(body.pools);
      }
      saveData(data);
      logAudit(s, isAdmin ? 'cabinet.update' : 'cabinet.pools.update', { cabinet: cur.name, fields: isAdmin ? ['name','vpbx_id','domain','api_key','api_salt','pools'] : ['pools'] }, req);
      return send(res, 200, publicCabinet(cur));
    }
    // создание — только admin
    if (!can(s, 'canManageCabinets')) return sendText(res, 403, 'Нет прав на создание кабинета');
    if (!body.name || !body.api_key || !body.api_salt) return sendText(res, 400, 'Укажите name, api_key, api_salt');
    const cab = {
      id: 'c_' + crypto.randomBytes(6).toString('hex'),
      name: String(body.name).trim(),
      vpbx_id: String(body.vpbx_id || '').trim(),
      domain: String(body.domain || '').trim(),
      api_key: String(body.api_key).trim(),
      api_salt: String(body.api_salt).trim(),
      pools: normPools(body.pools),
    };
    data.cabinets.push(cab); saveData(data);
    logAudit(s, 'cabinet.create', { cabinet: cab.name }, req);
    return send(res, 200, publicCabinet(cab));
  }
  const cabDel = p.match(/^\/api\/cabinets\/(.+)$/);
  if (cabDel && method === 'DELETE') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageCabinets')) return sendText(res, 403, 'Нет прав');
    const data = loadData();
    const i = data.cabinets.findIndex(c => c.id === cabDel[1]);
    if (i < 0) return sendText(res, 404, 'Кабинет не найден');
    const removed = data.cabinets[i].name;
    data.cabinets.splice(i, 1); saveData(data);
    logAudit(s, 'cabinet.delete', { cabinet: removed }, req);
    return send(res, 200, { ok: true });
  }

  // mango proxy: GET /api/mango/<name>?cabinet=ID  (read-only)
  const mangoRead = p.match(/^\/api\/mango\/(users|roles|lines|domains|sips|groups|schemas|forwarding)$/);
  if (mangoRead && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    const cabId = q.get('cabinet');
    if (!cabId) return sendText(res, 400, 'Не указан cabinet');
    const data = loadData();
    const cab = data.cabinets.find(c => c.id === cabId);
    if (!cab) return sendText(res, 404, 'Кабинет не найден');
    const name = mangoRead[1];
    try {
      if (name === 'users') {
        const result = await mangoRequestUsers(cab);
        return send(res, 200, result);
      }
      const [ep, jsonBody] = MANGO_READ[name];
      const result = await mangoCall(cab, ep, jsonBody);
      return send(res, 200, result);
    } catch (e) {
      return sendText(res, 502, e.message);
    }
  }

  // mango proxy: POST /api/mango/call  (member/sip create|update|delete)
  if (p === '/api/mango/call' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const { cabinet: cabId, op, payload } = body || {};
    if (!cabId) return sendText(res, 400, 'Не указан cabinet');
    if (!MANGO_WRITE.includes(op)) return sendText(res, 400, 'Недопустимая операция: ' + op);
    const data = loadData();
    const cab = data.cabinets.find(c => c.id === cabId);
    if (!cab) return sendText(res, 404, 'Кабинет не найден');
    try {
      const result = await mangoCall(cab, op, payload || {});
      const target = deriveTarget(payload);
      const code = (result && result.result != null) ? Number(result.result) : null;
      const ok = !(code != null && code !== 1000);
      // логируем каждый write-запрос: payload (без паролей) + код результата + признак успеха
      logAudit(s, op, { cabinet: cab.name, target, payload: maskPayload(payload), result: code, ok }, req);
      return send(res, 200, result);
    } catch (e) {
      // HTTP/сетевая ошибка обращения к Mango — тоже логируем как ошибку
      const target = deriveTarget(payload);
      logAudit(s, op, { cabinet: cab.name, target, payload: maskPayload(payload), result: 'http_error', ok: false, error: String(e && e.message || e).slice(0, 300) }, req);
      return sendText(res, 502, e.message);
    }
  }

  // === Генератор конфигов: шаблоны телефонов + сохранение <MAC>.cfg в TFTP_DIR ===
  // GET /api/configs/templates — список сохранённых шаблонов
  if (p === '/api/configs/templates' && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    const data = loadData();
    return send(res, 200, data.cfgTemplates || []);
  }
  // POST /api/configs/templates — создать/обновить шаблон {id?, name, content}
  if (p === '/api/configs/templates' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const name = String(body.name || '').trim();
    const content = String(body.content || '');
    if (!name) return sendText(res, 400, 'Укажите название шаблона');
    if (!content) return sendText(res, 400, 'Шаблон пуст');
    const data = loadData();
    if (!Array.isArray(data.cfgTemplates)) data.cfgTemplates = [];
    let tpl;
    if (body.id) {
      const i = data.cfgTemplates.findIndex(t => t.id === body.id);
      if (i < 0) return sendText(res, 404, 'Шаблон не найден');
      data.cfgTemplates[i] = { ...data.cfgTemplates[i], name, content };
      tpl = data.cfgTemplates[i];
    } else {
      tpl = { id: 'tpl_' + crypto.randomBytes(6).toString('hex'), name, content, createdAt: new Date().toISOString() };
      data.cfgTemplates.push(tpl);
    }
    saveData(data);
    logAudit(s, 'config.template.save', { template: name, id: tpl.id }, req);
    return send(res, 200, tpl);
  }
  // DELETE /api/configs/templates/:id
  if (p.startsWith('/api/configs/templates/') && method === 'DELETE') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    const id = decodeURIComponent(p.split('/').pop());
    const data = loadData();
    if (!Array.isArray(data.cfgTemplates)) data.cfgTemplates = [];
    const i = data.cfgTemplates.findIndex(t => t.id === id);
    if (i < 0) return sendText(res, 404, 'Шаблон не найден');
    const removed = data.cfgTemplates[i].name;
    data.cfgTemplates.splice(i, 1); saveData(data);
    logAudit(s, 'config.template.delete', { template: removed }, req);
    return send(res, 200, { ok: true });
  }
  // GET /api/configs/get?mac=<12hex> — прочитать текст <MAC>.cfg из TFTP_DIR для
  // редактирования в разделе «Телефоны» (кнопка «Редактировать конфиг»).
  // 404 «файл не найден», если телефон настроен вручную (в логе RRQ есть, файла нет).
  if (p === '/api/configs/get' && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    const mac = String(q.get('mac') || '').replace(/[^0-9A-Fa-f]/g, '').toLowerCase();
    if (!/^[0-9a-f]{12}$/.test(mac)) return sendText(res, 400, 'MAC должен содержать 12 hex-символов');
    const file = path.join(TFTP_DIR, mac + '.cfg');
    let content;
    try { content = fs.readFileSync(file, 'utf8'); }
    catch (e) { return sendText(res, 404, 'Файл ' + mac + '.cfg не найден в ' + TFTP_DIR + ' (телефон настроен вручную?)'); }
    if (!content) return sendText(res, 400, 'Файл ' + mac + '.cfg пуст');
    logAudit(s, 'config.get', { mac, file: mac + '.cfg' }, req);              // чтение перед правкой — тоже в журнал
    const info = readPhoneInfo(mac);                                  // номер, ФИО и SIP-хост — для шапки модала
    return send(res, 200, { mac, content, number: info ? info.number : '', fio: info ? info.fio : '', sipHost: info ? info.sipHost : '', path: file, size: content.length });
  }
  // POST /api/configs/save — сохранить сгенерированный конфиг как <MAC>.cfg в TFTP_DIR
  if (p === '/api/configs/save' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const macRaw = String(body.mac || '').replace(/[^0-9A-Fa-f]/g, '').toLowerCase();   // Yealink → нижний регистр
    if (!/^[0-9a-f]{12}$/.test(macRaw)) return sendText(res, 400, 'MAC должен содержать 12 hex-символов (например 0015651234ab)');
    const content = String(body.content || '');
    if (!content) return sendText(res, 400, 'Конфиг пуст');
    // Каталог TFTP_DIR должен существовать заранее (создавать не нужно). Просто пишем файл.
    const file = path.join(TFTP_DIR, macRaw + '.cfg');
    try { fs.writeFileSync(file, content, 'utf8'); }
    catch (e) { return sendText(res, 500, 'Не удалось записать файл в ' + TFTP_DIR + ': ' + e.message + ' — проверьте, что каталог существует и у службы есть права на запись'); }
    logAudit(s, 'config.save', { mac: macRaw, file: macRaw + '.cfg' }, req);
    return send(res, 200, { ok: true, file: macRaw + '.cfg', path: file });
  }

  // IP-адреса телефонов: таблица {mac, ip, number, date} из JSON-кеша (мгновенно).
  // Если кеш пуст и TFTP-лог доступен — парсим лог один раз при первом обращении,
  // чтобы таблица была видна сразу при входе в раздел (без кнопки «Обновить»).
  // Доступен любому авторизованному пользователю (статусная информация, как дашборд).
  if (p === '/api/ips' && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    return send(res, 200, getIpsSnapshot());
  }
  // IP: перечитать TFTP-лог и полностью пересобрать таблицу (replace). Любой авторизованный.
  if (p === '/api/ips/refresh' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    logAudit(s, 'ips.refresh', {}, req);
    return send(res, 200, refreshIpsCache());
  }
  // IP: удалить одну запись по MAC. Только администратор/модератор.
  if (p === '/api/ips/delete' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const mac = String((body && body.mac) || '').trim().toLowerCase();
    if (!/^[0-9a-f]{12}$/.test(mac)) return sendText(res, 400, 'Неверный MAC');
    const snap = deleteIpsEntry(mac);
    logAudit(s, 'ips.delete', { mac }, req);
    return send(res, 200, snap);
  }
  // IP: очистка таблицы. {all:true} — полностью стереть JSON; {olderThanMonths:N} — удалить старые.
  // Только администратор/модератор. Зеркалит /api/audit/clear (формат кнопок — как в Журнале).
  if (p === '/api/ips/clear' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const snap = clearIpsCache(body);
    if (!snap) return sendText(res, 400, 'Укажите olderThanMonths: 1|3|6|12 или all:true');
    logAudit(s, body && body.all === true ? 'ips.clear.all' : 'ips.clear', { removed: snap.removed, kept: snap.kept }, req);
    return send(res, 200, snap);
  }

  // IP: команда на телефон (Reboot / AutoP / Reset). Только администратор/модератор.
  // Тело: { ip, login, password, action:'Reboot'|'AutoP'|'Reset' }. Пароль в аудит не пишется.
  // Запрос идёт через прокси (phoneAction), т.к. браузер не может сам дёрнуть
  // https телефона с самоподписанным сертификатом (эквивалент curl -k).
  if (p === '/api/phones/action' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const ip = String((body && body.ip) || '').trim();
    const login = String((body && body.login) || '').trim();
    const password = String((body && body.password) || '');
    const action = String((body && body.action) || '');
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return sendText(res, 400, 'Неверный IP');
    if (!login) return sendText(res, 400, 'Не указан логин');
    if (action !== 'Reboot' && action !== 'AutoP' && action !== 'Reset') return sendText(res, 400, 'Неверное действие');
    logAudit(s, 'phones.action', { ip, action }, req);   // фиксируем попытку без пароля
    try {
      const result = await phoneAction(ip, login, password, action);
      return send(res, 200, result);
    } catch (e) {
      return sendText(res, 502, e.message);
    }
  }

  // Назначить переадресацию на IP-телефоне (Yealink и др.): эквивалент
  //   curl -k "https://login:password@IP/servlet?key=AlwaysFwdOn=1001"   (и т.п.)
  // Тело: { ip, login, password, key }. key — один из:
  //   AlwaysFwdOn=<num> | AlwaysFwdOff | BusyFwdOn=<num> | BusyFwdOff |
  //   NoAnswFwdOn=<num>=<sec> | NoAnswFwdOff.  Пароль в аудит не пишется.
  // Фронтенд при типе «Все» + Отключить шлёт 3 запроса подряд (Always/Busy/NoAnsw Off).
  if (p === '/api/phones/forward' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const ip = String((body && body.ip) || '').trim();
    const login = String((body && body.login) || '').trim();
    const password = String((body && body.password) || '');
    const key = String((body && body.key) || '');
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return sendText(res, 400, 'Неверный IP');
    if (!login) return sendText(res, 400, 'Не указан логин');
    // White-list ключа переадресации (точно как формирует фронтенд и curl-примеры):
    //   AlwaysFwd|BusyFwd: On=<num> | Off   ;   NoAnswFwd: On=<num>=<sec> (sec — секунды, кратно 6)
    if (!/^((AlwaysFwd|BusyFwd)(On=\d+|Off)|NoAnswFwd(On=\d+=\d+|Off))$/.test(key)) return sendText(res, 400, 'Неверный ключ переадресации');
    logAudit(s, 'phones.forward', { ip, key }, req);   // пароль не пишется
    try {
      const result = await phoneAction(ip, login, password, key);
      return send(res, 200, result);
    } catch (e) {
      return sendText(res, 502, e.message);
    }
  }

  // Проверка доступности веб-интерфейса телефона (curl -k -I https://IP/).
  if (p === '/api/phones/check' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const ip = String((body && body.ip) || '').trim();
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return sendText(res, 400, 'Неверный IP');
    const result = await checkPhone(ip);
    logAudit(s, 'phones.check', { ip, ok: result.ok, status: result.status || null }, req);
    return send(res, 200, result);
  }

  // Кеш справочника сотрудников (employees.json): мгновенный показ при входе в раздел.
  // Формат — плоский нормализованный список { employees:[{...city}], refreshedAt }.
  // GET — любой авторизованный; POST — фронт пишет кеш после успешного обновления
  // (города при этом переносятся из прежнего файла, чтобы не затираться).
  if (p === '/api/employees/cache' && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    return send(res, 200, readEmpCache());
  }
  if (p === '/api/employees/cache' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    writeEmpCache(body && body.cabinets);
    return send(res, 200, { ok: true });
  }
  // Город — локальное поле сотрудника (живёт в employees.json, в Mango НЕ отправляется).
  // POST точечно меняет city в кеше: { key: "cabinetId:userId", city }.
  // Права — как на правку сотрудника (canManageEmployees).
  if (p === '/api/employees/city' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageEmployees')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const key = String((body && body.key) || '');
    if (!/^[^:]+:[^:]+$/.test(key)) return sendText(res, 400, 'Некорректный ключ (нужно cabinetId:userId)');
    const city = String((body && body.city) || '').trim();
    const okSet = setEmpCity(key, city);
    logAudit(s, 'employees.city', { target: key, city: city || '(очищен)' + (okSet ? '' : ' (сотрудник не в кеше)') }, req);
    if (!okSet) return sendText(res, 404, 'Сотрудник не найден в кеше справочника');
    return send(res, 200, { ok: true });
  }
  // Принудительное фоновое обновление кеша справочника (как делает планировщик в 01:00).
  if (p === '/api/employees/refresh' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canRefresh')) return sendText(res, 403, 'Нет прав');
    try {
      const out = await refreshEmpCacheJob();
      logAudit(s, 'employees.refresh', { cabinets: out.length }, req);
      return send(res, 200, { ok: true, cabinets: out.length, refreshedAt: new Date().toISOString() });
    } catch (e) { return sendText(res, 500, e.message); }
  }

  // аудит: чтение (admin)
  if (p === '/api/audit' && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canViewAudit')) return sendText(res, 403, 'Нет прав');
    const limit = Math.min(parseInt(q.get('limit')) || 100, 500);
    const offset = Math.max(parseInt(q.get('offset')) || 0, 0);
    const errsOnly = q.get('errors') === '1';
    const all = readAuditAll();
    let rows = filterAudit(all, { user: q.get('user') || '', action: q.get('action') || '', from: q.get('from') || '', to: q.get('to') || '' });
    if (errsOnly) rows = rows.filter(r => r.ok === false);
    const users = distinctAuditValues(all, 'user');
    const actions = distinctAuditValues(all, 'action');
    const sorted = rows.slice().reverse(); // newest first
    const items = sorted.slice(offset, offset + limit);
    return send(res, 200, { items, total: rows.length, offset, limit, users, actions, errorsOnly: errsOnly });
  }

  // аудит: скачивание всего (admin)
  if (p === '/api/audit/download' && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canViewAudit')) return sendText(res, 403, 'Нет прав');
    const rows = filterAudit(readAuditAll(), { user: q.get('user') || '', action: q.get('action') || '', from: q.get('from') || '', to: q.get('to') || '' });
    const body = rows.slice().reverse().map(r => JSON.stringify(r)).join('\n') + '\n';
    return sendText(res, 200, body, {
      'Content-Type': 'application/x-ndjson; charset=utf-8',
      'Content-Disposition': 'attachment; filename="audit-' + new Date().toISOString().slice(0, 10) + '.jsonl"',
    });
  }

  // аудит: очистка старше N дней (admin)
  if (p === '/api/audit/clear' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canViewAudit')) return sendText(res, 403, 'Нет прав');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    if (body && body.all === true) {
      const all = readAuditAll();
      writeAudit([]);
      logAudit(s, 'audit.clear.all', { removed: all.length }, req);
      return send(res, 200, { ok: true, removed: all.length, kept: 0 });
    }
    const days = parseInt(body && body.olderThan);
    if (![30, 90, 180, 365].includes(days)) return sendText(res, 400, 'Укажите olderThan: 30|90|180|365');
    const cutoff = Date.now() - days * 86400000;
    const all = readAuditAll();
    const keep = all.filter(r => { const t = new Date(r.ts).getTime(); return !isFinite(t) || t >= cutoff; });
    writeAudit(keep);
    logAudit(s, 'audit.clear', { olderThanDays: days, removed: all.length - keep.length, kept: keep.length }, req);
    return send(res, 200, { ok: true, removed: all.length - keep.length, kept: keep.length });
  }

  // справка: чтение (любой авторизованный), запись (только администратор)
  if (p === '/api/help' && method === 'GET') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    const data = loadData();
    return send(res, 200, { ok: true, help: data.help || '', canEdit: can(s, 'canManageHelp') });
  }
  if (p === '/api/help' && method === 'POST') {
    const s = authReq(req); if (!s) return sendText(res, 401, 'Не авторизован');
    if (!can(s, 'canManageHelp')) return sendText(res, 403, 'Нет прав на редактирование справки');
    let body; try { body = await readBody(req); } catch (e) { return sendText(res, 400, e.message); }
    const text = String(body && body.help != null ? body.help : '');
    if (text.length > 20000) return sendText(res, 400, 'Текст справки слишком длинный (макс. 20000 символов)');
    const data = loadData();
    data.help = text;
    saveData(data);
    logAudit(s, 'help.update', { length: text.length }, req);
    return send(res, 200, { ok: true, help: text });
  }

  return sendText(res, 404, 'Не найдено: ' + method + ' ' + p);
}

/* ----------------------------- отдача статики ----------------------------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
function serveStatic(req, res, parsed) {
  let pathname = decodeURIComponent(parsed.pathname);
  if (pathname === '/' || pathname === '') pathname = '/mango-vpbx-manager.html';
  const safe = path.normalize(pathname).replace(/^(\.\.[/\\])+/, '');
  const fp = path.join(HERE, safe);
  if (!fp.startsWith(HERE)) return sendText(res, 403, 'Запрещено');
  fs.readFile(fp, (err, buf) => {
    if (err) return sendText(res, 404, 'Не найдено');
    const ext = path.extname(fp).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(buf);
  });
}

/* ----------------------------- сервер ----------------------------- */
const server = http.createServer(async (req, res) => {
  const parsed = new URL(req.url, 'http://localhost');
  try {
    if (parsed.pathname.startsWith('/api/')) {
      await apiRoute(req, res, parsed);
    } else {
      serveStatic(req, res, parsed);
    }
  } catch (e) {
    sendText(res, 500, 'Внутренняя ошибка: ' + (e && e.message || e));
  }
});

/* Планировщик фонового обновления JSON-кешей (без захода в веб-интерфейс).
   Расписание задаётся переменными окружения EMP_REFRESH_AT / IPS_REFRESH_AT —
   список «HH:MM» через запятую, время локальное (таймзона сервера).
   По умолчанию: сотрудники — 01:00; IP-таблица — 02:00 и 14:00.
   ПУСТАЯ переменная (EMP_REFRESH_AT="") отключает соответствующее обновление.
   Если сервер перезапущен в момент слота — запуск пропускается до следующего
   слота (дедуп по календарной дате). Файлы актуальны для внешних скриптов. */
function parseSchedule(v, def){
  // Пустое значение — осознанное отключение: дефолт НЕ подставляется.
  if(v != null && String(v).trim()==='') return [];
  const list = String(v == null ? '' : v).split(',').map(s => s.trim()).filter(Boolean)
    .map(s => { const m = /^([01]?\d|2[0-3]):([0-5]\d)$/.exec(s); return m ? String(m[1]).padStart(2,'0') + ':' + m[2] : null; })
    .filter(Boolean);
  return list.length ? list : def;
}
const _empTimes = parseSchedule(EMP_REFRESH_AT, ['01:00']);
const _ipsTimes = parseSchedule(IPS_REFRESH_AT, ['02:00','14:00']);
const SCHEDULED_JOBS = [
  ..._empTimes.map((at,i)=>({ name:'employees-'+i, at, fn: refreshEmpCacheJob })),
  ..._ipsTimes.map((at,i)=>({ name:'ips-'+i, at, fn: refreshIpsCache })),
];
const _schedLastRun = {};
function startScheduler(){
  setInterval(()=>{
    const now = new Date();
    const hh = String(now.getHours()).padStart(2,'0');
    const mm = String(now.getMinutes()).padStart(2,'0');
    const hhmm = hh + ':' + mm;
    const dayKey = now.getFullYear() + '-' + String(now.getMonth()+1).padStart(2,'0') + '-' + String(now.getDate()).padStart(2,'0');
    for(const job of SCHEDULED_JOBS){
      if(job.at === hhmm && _schedLastRun[job.name] !== dayKey){
        _schedLastRun[job.name] = dayKey;
        console.log('[scheduler] запуск: ' + job.name + ' (' + job.at + ')');
        Promise.resolve().then(() => job.fn()).catch(e => console.log('[scheduler] ошибка ' + job.name + ': ' + (e && e.message || e)));
      }
    }
  }, 60000);
  const empTxt = _empTimes.length ? _empTimes.join(',') : 'ОТКЛЮЧЕНО';
  const ipsTxt = _ipsTimes.length ? _ipsTimes.join(',') : 'ОТКЛЮЧЕНО';
  console.log('[scheduler] активен: employees ' + empTxt + ', ip ' + ipsTxt + ' (локальное время)');
}
server.listen(PORT, HOST, () => {
  const data = loadData();
  console.log('========================================================');
  console.log(' Манго ВАТС — прокси-сервер запущен');
  console.log('   Слушает:        http://' + HOST + ':' + PORT + '/ (доступ через nginx)');
  console.log('   Логин по умолч.: admin / admin  (смените пароль!)');
  console.log('   Данные:         ' + DATA_FILE);
  console.log('   Журнал:         ' + AUDIT_FILE);
  console.log('   Кабинетов:      ' + data.cabinets.length + '  ·  Пользователей: ' + data.users.length);
  console.log('========================================================');
});
startScheduler();
