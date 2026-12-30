import { t, locale, toggleLanguage, number, percent, clock, stamp, timestamp, gib } from './i18n.js';
import { configureAPI, request, write, signIn, unlock, lock, ensureWindow, secondsLeft, resetCredentials, subscribe, subscribeInbound } from './api.js';
import { trendChart } from './charts.js';

const root = document.querySelector('#app');
const alerts = document.querySelector('#alerts');
const views = ['overview', 'traffic', 'radar', 'regions', 'audit'];
const mobileTabs = ['overview', 'traffic', 'radar', 'regions', 'more'];
const windows = [['24h', 'h24'], ['7d', 'd7'], ['30d', 'd30'], ['90d', 'd90']];
const services = ['vaultwarden', 'cpa-api', 'filebrowser', 'subboost', 's-ui', 'ssh', 'komari',
  'dockge', 'npmplus', 'cpa-admin', 'cpa', 's-ui-sub', 'derper', 'warp', 'vpskit-shield',
  'firewall', 'fail2ban', 'fallback', 'custom', 'unknown'];
const pools = ['guard', 'scan', 'proxy', 'portscan', 'recidive', 'ssh'];
const coreInbound = ['npm', 'ssh', 'sui', 'f2b', 'fw', 'cpa', 'derp'];
const extraInbound = ['filebrowser', 'subboost', 'vaultwarden', 'dockge', 'komari', 'cpa-keeper'];
const flagCodes = new Set(`AD AE AL AM AR AT AU AZ BA BD BE BG BH BR BY CA CH CL CN CO CY CZ DE DK DZ
  EC EE EG ES ET FI FR GB GE GH GR HK HR HU ID IE IL IN IR IS IT JO JP KE KH KP KR KW KZ LA LB LI
  LK LT LU LV MA MC MD MK MM MN MO MT MX MY NG NL NO NP NZ OM PA PE PH PK PL PT QA RO RS RU SA SC
  SE SG SI SK SM TH TN TR TW UA US UY UZ VE VN ZA`.split(/\s+/));
const maxInboundRows = 300;
const categories = { '444': 'red', '451': 'amber', '401-403': 'blue', reality: 'violet', 'ssh-portscan': 'teal', other: 'muted' };
const enrollmentCommand = 'sudo vpskit --shield ssh enroll';
const state = {
  authenticated: false, enrolled: null, challenge: null, recovery: false, stream: 'connecting',
  overviewWindow: '24h', feedAccess: '', trafficMode: 'inbound', suiNetIP: null,
  showStoppedStacks: false,
  traffic: { mode: '30d', ip: '', service: '', access: '', hideLocal: false, whitelistOnly: false },
  inbound: { sources: new Set(coreInbound), ip: '', denyOnly: false, paused: false,
    fold: true, hideLocal: true, whitelistOnly: false, showExtras: false },
  radar: { mode: 'dynamic', pool: 'all', search: '' },
};
let main;
let screenCleanups = [];
let closeStream;
let refreshFeed;
let refreshStatus;
let updateCoverage;
let windowButton;
const ttlUpdates = new Map();

const now = () => Math.floor(Date.now() / 1000);

function element(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value !== undefined && value !== null && value !== false) node.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child !== null && child !== undefined && child !== false) node.append(child instanceof Node ? child : String(child));
  }
  return node;
}
const div = (className, ...children) => element('div', { class: className }, ...children);
const text = (tag, value, className) => element(tag, { class: className }, value);
const code = (value) => text('code', value, 'mono');

function svgSymbol(href, classes) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', classes);
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', href);
  svg.append(use);
  return svg;
}

function icon(name, extra = '') {
  return svgSymbol('/icons.svg#' + name, 'icon ' + extra);
}

function button(label, handler, { kind = 'button', glyph, type = 'button', title, disabled } = {}) {
  const node = element('button', { class: kind, type, title, disabled, 'aria-label': label || title },
    glyph && icon(glyph), label && text('span', label));
  if (handler) node.addEventListener('click', handler);
  return node;
}

function link(label, href, glyph, className = 'text-link') {
  return element('a', { class: className, href }, glyph && icon(glyph), text('span', label));
}

function go(view) {
  if (!views.includes(view)) return;
  if (location.pathname !== '/' + view) history.pushState(null, '', '/' + view);
  render();
  window.scrollTo(0, 0);
  main?.focus({ preventScroll: true });
}

function currentView() {
  const path = location.pathname.split('/').filter(Boolean)[0];
  return views.includes(path) ? path : 'overview';
}

function navLink(view, label, current, classes) {
  const node = link(t(label), '/' + view, view, classes);
  if (view === current) node.setAttribute('aria-current', 'page');
  node.addEventListener('click', (event) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    go(view);
  });
  return node;
}

function badge(label, tone = 'muted', glyph = '') {
  return element('span', { class: 'badge ' + tone }, glyph && icon(glyph), label);
}

function dot(tone) {
  return text('span', '', 'dot ' + tone);
}

function brand() {
  return div('brand', element('img', { src: '/shield.svg', width: 36, height: 36, alt: '' }), text('strong', t('brand')));
}

// A visual preference must never reload a page, restart SSE or discard form input.
function applyTheme(light) {
  document.documentElement.setAttribute('data-theme', light ? 'light' : 'dark');
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', light ? '#f3f5fa' : '#090e17');
}

let lightMode = false;
try { lightMode = localStorage.getItem('shield-theme') === 'light'; } catch { /* Storage may be disabled. */ }
applyTheme(lightMode);

function themeButton() {
  const control = button('', () => {
    lightMode = !lightMode;
    applyTheme(lightMode);
    paint();
    try { localStorage.setItem('shield-theme', lightMode ? 'light' : 'dark'); } catch { /* Keep in memory. */ }
  }, { kind: 'icon-button theme-toggle' });
  function paint() {
    control.title = t(lightMode ? 'darkMode' : 'lightMode');
    control.setAttribute('aria-label', control.title);
    control.replaceChildren(icon(lightMode ? 'moon' : 'sun'));
  }
  paint();
  return control;
}

// Only current issues are kept, in memory, until recovery or logout. Never copy raw logs here.
const issues = new Map();
let noticeButton;
let noticePanel;
let noticeTimer;
let coverageVersion = 0;

function closeNotices() {
  clearTimeout(noticeTimer);
  noticePanel?.remove();
  noticePanel = null;
  noticeButton?.setAttribute('aria-expanded', 'false');
}

function paintBell() {
  const count = issues.size;
  noticeButton.setAttribute('aria-label', t('notices') + (count ? ' (' + count + ')' : ''));
  noticeButton.classList.toggle('has-issues', count > 0);
  noticeButton.classList.toggle('critical', Array.from(issues.values()).some(item => item.critical));
}

function showNotices(transient = false) {
  closeNotices();
  const close = button('', () => { closeNotices(); noticeButton.focus(); },
    { kind: 'icon-button', glyph: 'x', title: t('close') });
  const entries = Array.from(issues.values()).sort((a, b) => b.critical - a.critical);
  noticePanel = element('section', { class: 'notice-panel', id: 'notifications',
    'aria-label': t('notices'), role: transient ? 'status' : 'region' },
    div('between', text('strong', t('notices')), close),
    !entries.length && text('p', t('noNotices'), 'muted'),
    entries.map(({ label, detail, critical, view, time }) =>
      div('notice-item', div('inline', dot(critical ? 'red' : 'amber'), text('strong', t(label)), code(clock(time))),
        detail && text('p', t(detail)), button(t('inspect'), () => {
          if (label === 'servicesDown') state.showStoppedStacks = true;
          go(view);
        }, { kind: 'plain', glyph: 'arrow' }))));
  root.append(noticePanel);
  noticeButton.setAttribute('aria-expanded', 'true');
  if (!transient) { close.focus(); return; }
  const pause = () => clearTimeout(noticeTimer);
  const resume = () => {
    pause();
    if (noticePanel?.matches?.(':hover, :focus-within')) return;
    noticeTimer = setTimeout(closeNotices, 8000);
  };
  noticePanel.addEventListener('mouseenter', pause);
  noticePanel.addEventListener('mouseleave', resume);
  noticePanel.addEventListener('focusin', pause);
  noticePanel.addEventListener('focusout', resume);
  resume();
}

function setIssue(key, label, detail, critical = false, view = 'audit') {
  if (!state.authenticated) return;
  // Repeated collector notifications may carry changing counts for the same gap.
  if (issues.get(key)?.label === label) return;
  if (label) issues.set(key, { label, detail, critical, view, time: now() });
  else if (!issues.delete(key)) return;
  paintBell();
  if (!issues.size) closeNotices();
  else if (noticePanel || label) showNotices(noticePanel?.getAttribute('role') !== 'region');
}

function updateGaps(gaps) {
  if (!gaps) return;
  coverageVersion++;
  setIssue('coverage', Object.keys(gaps).length ? 'collectorWarning' : null, 'coverageHint');
}

function observeStacks(stacks) {
  setIssue('stacks', stacks.some(stack => stack.installed && stack.running === false) ? 'servicesDown' : null);
}

function observeCollector(data, version) {
  if (data.collector_errors) {
    setIssue('collector', Object.keys(data.collector_errors).length ? 'collectorError' : null, 'coverageHint');
  }
  // Ignore a snapshot overtaken by a newer SSE update.
  if (version === coverageVersion) updateGaps(data.collector_gaps);
}

function watchStatus(container, onChange) {
  let sequence = 0;
  refreshStatus = async () => {
    const id = ++sequence;
    const version = coverageVersion;
    const data = await request('status').catch(() => null);
    if (id !== sequence || !container.isConnected || !state.authenticated) return;
    const key = data?.rollback_pending ? 'rollback' : data?.enabled === false ? 'offline'
      : data?.enabled !== true || !['active', 'observation', 'installing'].includes(data.phase) ? 'statusUnknown' : data.phase;
    const critical = key === 'offline' || key === 'statusUnknown';
    setIssue('edge', key === 'active' ? null : key, 'inactiveHint', critical, 'overview');
    const previousIP = state.suiNetIP;
    if (data) {
      state.suiNetIP = data.sui_net_ip || null;
      observeCollector(data, version);
    }
    onChange(key, critical, previousIP !== state.suiNetIP);
  };
  void refreshStatus();
}

document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && noticePanel && !document.querySelector('dialog[open]')) {
    closeNotices();
    noticeButton.focus();
  }
});
document.addEventListener('pointerdown', event => {
  if (noticePanel && !noticePanel.contains(event.target) && !noticeButton.contains(event.target)) closeNotices();
});


function languageButton() {
  const node = button('', () => { toggleLanguage(); render(); }, { kind: 'language', title: '简体中文 / English' });
  node.append(element('span', { class: locale() === 'zh-CN' ? 'selected' : '', lang: 'zh-CN' }, '中'),
    text('span', '|'), element('span', { class: locale() === 'en-US' ? 'selected' : '', lang: 'en' }, 'EN'));
  return node;
}

function notify(message, danger = false) {
  const node = div('toast', icon(danger ? 'info' : 'check'), text('span', message));
  node.classList.toggle('toast-error', danger);
  const dialog = Array.from(document.querySelectorAll('dialog[open]')).at(-1);
  const target = dialog?.querySelector('.dialog-feedback') || alerts;
  target.append(node);
  setTimeout(() => node.remove(), 4800);
}

function errorText(error) {
  if (error.message === 'invalid or expired challenge') return t('challengeError');
  if (error.message === 'fresh 2FA required') return t('fresh2fa');
  return t({
    auth: 'authError', locked: 'lockedError', invalid: 'inputError', request: 'inputError',
    inactive: 'inactiveError', operation_failed: 'operationError', audit: 'auditError',
  }[error.code] || 'networkError');
}

function failure(error, retry) {
  return div('placeholder negative', icon('info'), text('p', errorText(error)),
    retry && button(t('retry'), retry, { kind: 'button small', glyph: 'refresh' }));
}

function empty(label = 'empty', glyph = 'activity') {
  return div('placeholder', icon(glyph === 'activity' ? 'traffic' : glyph), text('p', t(label)));
}

function busy(container) {
  container.replaceChildren(div('placeholder loading', dot('blue'), t('loading')));
  container.setAttribute('aria-busy', 'true');
}

function load(container, fetchData, show, initial = true) {
  if (initial) busy(container);
  const call = async () => {
    try {
      const data = await fetchData();
      if (container.isConnected) show(data);
    } catch (error) {
      if (container.isConnected) container.replaceChildren(failure(error, () => { busy(container); void call(); }));
    } finally {
      container.removeAttribute('aria-busy');
    }
  };
  void call();
}

function labelField(label, field, hint, className = '') {
  return element('label', { class: 'field ' + className }, text('span', label, 'field-label'),
    field, hint && text('small', hint));
}

function input(attrs = {}) {
  return element('input', { ...attrs });
}

function labelSelect(options, selected) {
  return element('select', {}, options.map(([key, label]) =>
    element('option', { value: key, selected: key === selected }, label)));
}

function searchForm(placeholder, value, submit) {
  const field = input({ type: 'search', placeholder, 'aria-label': placeholder, value, maxlength: 64, spellcheck: 'false' });
  const form = element('form', { class: 'search-box' }, icon('search'), field,
    button(t('search'), null, { type: 'submit', kind: 'button small' }));
  form.addEventListener('submit', (event) => { event.preventDefault(); submit(field.value.trim()); });
  field.addEventListener('search', () => { if (!field.value) submit(''); });
  return form;
}

function segments(options, selected, onChange, label, className = '') {
  return element('div', { class: 'segments ' + className, role: 'group', 'aria-label': label },
    options.map(([key, labelKey]) => {
      const control = button(t(labelKey), () => onChange(key), { kind: 'segment' });
      control.setAttribute('aria-pressed', key === selected);
      return control;
    }));
}

function toggle(label, initial, change) {
  let enabled = initial;
  const control = button(label, () => {
    enabled = !enabled;
    control.setAttribute('aria-pressed', enabled);
    change(enabled);
  }, { kind: 'segment' });
  control.setAttribute('aria-pressed', enabled);
  return control;
}

function titleBlock(view, controls) {
  return div('page-title',
    div('', text('h1', t(view)), text('p', t(view + 'Desc'))), controls && div('page-controls', controls));
}

function panel(label, content, options = {}) {
  const { hint, accessory, glyph, className = '' } = options;
  return element('section', { class: 'panel ' + className },
    div('panel-head',
      div('panel-heading', glyph && icon(glyph, 'section-icon'),
        div('', text('h2', t(label)), hint && text('p', t(hint)))),
      accessory),
    content);
}

function table(headers, rows, className = '') {
  return div('table-container ' + className, element('table', {},
    element('thead', {}, element('tr', {}, headers.map((key) => element('th', { scope: 'col' }, t(key))))),
    element('tbody', {}, rows.map((row) => element('tr', {}, row.map((cell) => element('td', {}, cell)))))));
}

async function copyCommand(value) {
  try { await navigator.clipboard.writeText(value); notify(t('copied')); }
  catch { notify(t('copyFailed'), true); }
}

function command(value) {
  return div('command', icon('terminal'), code(value),
    button('', () => copyCommand(value), { kind: 'icon-button', glyph: 'copy', title: t('copy') }));
}

function createDialog(title, subtitle, variant = '') {
  const dialog = element('dialog', { class: 'dialog ' + variant, 'aria-label': title });
  const body = div('dialog-body');
  const grab = div('sheet-grab', text('span', ''));
  dialog.append(grab, div('dialog-head',
    div('', text('h2', title), subtitle && text('p', subtitle)),
    button('', () => dialog.close(), { kind: 'icon-button', glyph: 'x', title: t('close') })),
  element('div', { class: 'dialog-feedback', role: 'status', 'aria-live': 'polite' }), body);
  document.body.append(dialog);
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  dialog.addEventListener('cancel', (event) => event.preventDefault());
  return { dialog, body };
}

function confirmAction(title, hint, danger = false) {
  return new Promise((resolve) => {
    const { dialog, body } = createDialog(title, hint);
    body.append(div('dialog-actions',
      button(t('cancel'), () => dialog.close(), { kind: 'button', }),
      button(t('confirm'), () => { resolve(true); dialog.close(); }, { kind: danger ? 'button danger' : 'button primary' })));
    dialog.addEventListener('close', () => resolve(false), { once: true });
    dialog.showModal();
  });
}

function otp() {
  const fields = Array.from({ length: 6 }, (_, index) => input({
    inputmode: 'numeric', pattern: '[0-9]', required: true, type: 'text', spellcheck: 'false',
    autocomplete: index ? 'off' : 'one-time-code', 'aria-label': t('digit', { number: index + 1 }),
  }));
  const fill = (value, index) => {
    const digits = value.replace(/\D/g, '').slice(0, 6 - index);
    for (const [offset, digit] of Array.from(digits).entries()) fields[index + offset].value = digit;
    if (digits) fields[Math.min(fields.length - 1, index + digits.length)].focus();
  };
  fields.forEach((field, index) => {
    field.addEventListener('input', () => {
      const value = field.value;
      field.value = '';
      if (value) fill(value, value.replace(/\D/g, '').length === 6 ? 0 : index);
    });
    field.addEventListener('focus', () => field.select());
    field.addEventListener('keydown', (event) => {
      if (event.key === 'Backspace' && !field.value && index) fields[index - 1].focus();
      if (event.key === 'ArrowLeft') fields[Math.max(0, index - 1)].focus();
      if (event.key === 'ArrowRight') fields[Math.min(5, index + 1)].focus();
    });
    field.addEventListener('paste', (event) => {
      const value = event.clipboardData?.getData('text') || '';
      event.preventDefault();
      fill(value, value.replace(/\D/g, '').length >= 6 ? 0 : index);
    });
  });
  return { node: element('div', { class: 'otp', role: 'group', 'aria-label': t('factor') }, fields),
    code: () => fields.map((field) => field.value).join(''),
    reset: () => { fields.forEach((field) => { field.value = ''; }); fields[0].focus(); } };
}

function submitForm(form, submit, error, action, onError = errorText) {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    submit.disabled = true;
    error.textContent = '';
    try { await action(); }
    catch (failure) {
      if (form.isConnected && failure.code !== 'cancelled') error.textContent = onError(failure);
    } finally { submit.disabled = false; }
  });
}

function stepDialog() {
  return new Promise((resolve) => {
    const { dialog, body } = createDialog(t('stepUnlock'), t('stepPrompt'), 'step-dialog');
    const digits = otp();
    const error = element('p', { class: 'form-error', role: 'alert' });
    const submit = button(t('stepUnlock'), null, { kind: 'button primary wide', type: 'submit', glyph: 'unlock' });
    const form = element('form', { class: 'form' }, digits.node, text('p', t('stepReplay'), 'muted'), error, submit);
    submitForm(form, submit, error, async () => {
      await unlock(digits.code());
      resolve(true);
      dialog.close();
    }, (failure) => {
      digits.reset();
      if (/expired session|authentication required|invalid CSRF/.test(failure.message)) expireSession();
      return errorText(failure);
    });
    body.append(form);
    dialog.addEventListener('close', () => resolve(false), { once: true });
    dialog.showModal();
    digits.reset();
  });
}

function renderWindow() {
  if (!windowButton?.isConnected) return;
  const seconds = secondsLeft();
  const time = [Math.floor(seconds / 60), seconds % 60].map((value) => String(value).padStart(2, '0')).join(':');
  const value = seconds ? time : t('stepLocked');
  windowButton.classList.toggle('is-unlocked', Boolean(seconds));
  windowButton.setAttribute('aria-label', [t(seconds ? 'stepLock' : 'stepUnlock'), value].join(' · '));
  windowButton.title = t(seconds ? 'stepLock' : 'stepUnlock');
  windowButton.replaceChildren(icon(seconds ? 'unlock' : 'lock'),
    text('span', t('window'), 'window-label'), text('span', value, 'window-time'));
}

function setStreamStatus(value) {
  state.stream = value;
  for (const node of root.querySelectorAll('.stream-status')) fillStream(node);
}

function fillStream(node) {
  node.replaceChildren(dot(state.stream === 'live' ? 'teal' : 'amber'), text('span', t(state.stream)));
}

function streamBadge() {
  const node = element('span', { class: 'stream-status', role: 'status' });
  fillStream(node);
  return node;
}

function startSession() {
  if (state.authenticated) return;
  state.authenticated = true;
  state.challenge = null;
  state.recovery = false;
  if (location.pathname === '/login') history.replaceState(null, '', '/');
  render();
  closeStream = subscribe({
    onAccess: () => refreshFeed?.(),
    onCoverage: (gaps) => { updateGaps(gaps); updateCoverage?.(gaps); },
    onReset: () => { refreshFeed?.(); refreshStatus?.(); updateCoverage?.(); },
    onStatus: setStreamStatus,
  });
}

function expireSession(message = true) {
  if (!state.authenticated) return;
  state.authenticated = false;
  issues.clear();
  state.suiNetIP = null;
  state.traffic.ip = '';
  state.traffic.interval = null;
  state.inbound.ip = '';
  state.radar.search = '';
  coverageVersion++;
  closeStream?.();
  closeStream = undefined;
  resetCredentials();
  document.querySelectorAll('dialog[open]').forEach((dialog) => dialog.close());
  render();
  if (message) notify(t('noSession'), true);
}

async function logout() {
  try { await request('auth/logout', { data: {} }); expireSession(false); }
  catch (error) { if (state.authenticated) notify(errorText(error), true); }
}

async function operate(method, payload, onSuccess) {
  try {
    const data = await write(method, payload);
    onSuccess?.(data);
    notify(t('saved'));
    return true;
  } catch (error) {
    if (error.code !== 'cancelled' && state.authenticated) notify(errorText(error), true);
    return false;
  }
}

async function checkEnrollment() {
  state.enrolled = null;
  state.enrollmentError = null;
  render();
  try { state.enrolled = (await request('auth/status')).enrolled; }
  catch (error) { state.enrollmentError = error; }
  if (!state.authenticated) render();
}

function loginLayout() {
  const recovery = div('login-footer', badge(t('rescue'), 'teal', 'shield'), badge(t('tls'), 'blue', 'lock'));
  const card = element('section', { class: 'login-card' },
    div('login-symbol', icon('shield')),
    text('p', t('zeroTrust'), 'overline'), text('h1', t('signIn')), text('p', t('signInDesc'), 'login-intro'));
  if (state.enrollmentError) {
    card.append(failure(state.enrollmentError, checkEnrollment));
  } else if (state.enrolled === null) {
    card.append(empty('loading'));
  } else if (!state.enrolled) {
    card.append(div('enrollment', text('h2', t('enrollment')), text('p', t('enrollmentHint')), command(enrollmentCommand),
      button(t('checkEnrollment'), checkEnrollment, { kind: 'button wide', glyph: 'refresh' })));
  } else {
    const password = input({ type: 'password', maxlength: 1024, autocomplete: 'current-password',
      required: true, placeholder: t('passwordHint') });
    const verifier = otp();
    const recoveryCode = input({ type: 'text', required: true, maxlength: 32, autocomplete: 'off',
      spellcheck: 'false', placeholder: t('recoveryHint') });
    const form = element('form', { class: 'form login-form' });
    const error = element('p', { class: 'form-error', role: 'alert' });
    const submit = button(t(state.challenge ? 'verifySignIn' : 'continue'), null,
      { kind: 'button primary wide', type: 'submit', glyph: 'arrow' });
    if (!state.challenge) {
      form.append(labelField(t('masterPassword'), password));
    } else {
      form.append(state.recovery ? labelField(t('recovery'), recoveryCode)
        : div('field', text('span', t('factor'), 'field-label'), verifier.node));
    }
    form.append(error, submit);
    if (state.challenge) {
      form.append(div('login-links',
        button(t('back'), () => { state.challenge = null; state.recovery = false; render(); }, { kind: 'plain' }),
        button(t(state.recovery ? 'useTOTP' : 'useRecovery'), () => { state.recovery = !state.recovery; render(); }, { kind: 'plain' })));
    }
    submitForm(form, submit, error, async () => {
      if (!state.challenge) {
        state.challenge = await request('auth/login', { data: { password: password.value }, allowUnauthorized: true });
        render();
      } else {
        await signIn(state.challenge.challenge, state.recovery ? recoveryCode.value.trim() : verifier.code(), state.recovery);
        startSession();
      }
    });
    card.append(form);
    if (state.challenge) queueMicrotask(() => state.recovery ? recoveryCode.focus() : verifier.reset());
  }
  card.append(recovery);
  return div('login-layout', element('header', { class: 'login-header' }, brand(), div('inline', themeButton(), languageButton())),
    element('main', { class: 'login-main', id: 'main', tabindex: '-1' }, card,
      state.enrolled && div('login-rescue', text('p', t('recoverySSH')),
        command('sudo vpskit --shield ssh reset-2fa'))));
}

function mobileMore() {
  const { dialog, body } = createDialog(t('more'));
  const audit = navLink('audit', 'audit', currentView(), 'button more-choice');
  audit.addEventListener('click', () => dialog.close());
  body.append(div('more-list', audit,
    button(t('logout'), () => { dialog.close(); void logout(); }, { glyph: 'logout', kind: 'button more-choice' })));
  dialog.showModal();
}

function render() {
  closeNotices();
  for (const cleanup of screenCleanups) cleanup();
  screenCleanups = [];
  ttlUpdates.clear();
  refreshFeed = undefined;
  refreshStatus = undefined;
  updateCoverage = undefined;
  document.title = t('brand');
  document.querySelector('#skip').textContent = t('skip');
  root.removeAttribute('aria-busy');
  if (!state.authenticated) {
    root.replaceChildren(loginLayout());
    return;
  }
  const view = currentView();
  const navigation = element('nav', { class: 'desktop-nav', 'aria-label': t('console') },
    views.map(item => navLink(item, item, view, 'nav-link')));
  noticeButton = button('', () => noticePanel ? closeNotices() : showNotices(),
    { kind: 'icon-button notice-toggle', glyph: 'bell', title: t('notices') });
  noticeButton.setAttribute('aria-expanded', 'false');
  paintBell();
  windowButton = button('', async () => {
    if (!secondsLeft()) { await ensureWindow(); return; }
    try { await lock(); } catch (error) { if (state.authenticated) notify(errorText(error), true); }
  }, { kind: 'window-button' });
  const header = element('header', { class: 'topbar' }, brand(), navigation,
    div('top-actions', streamBadge(), themeButton(), noticeButton, languageButton(), windowButton,
      button('', logout, { kind: 'icon-button desktop-only', glyph: 'logout', title: t('logout') })));
  const more = button(t('more'), mobileMore, { glyph: 'more', kind: 'tab-link' });
  if (view === 'audit') more.setAttribute('aria-current', 'page');
  const tabs = element('nav', { class: 'tabbar', 'aria-label': t('workspace') }, mobileTabs.map((key, index) =>
    key === 'more' ? more : navLink(key, ['tabOverview', 'tabTraffic', 'tabRadar', 'tabRegions'][index], view, 'tab-link')));
  main = element('main', { id: 'main', class: 'screen', tabindex: '-1' });
  root.replaceChildren(header, main, tabs);
  renderWindow();
  ({ overview, traffic, radar, regions, audit })[view](main);
}

function serviceName(slug) {
  return t('service.' + slug) === 'service.' + slug ? slug || t('unknown') : t('service.' + slug);
}

function serviceBadge(service, viaNpm) {
  return element('span', { class: 'service-label' }, text('strong', serviceName(service)),
    viaNpm && element('span', { class: 'via-npm', title: t('viaNpmTitle') }, t('viaNpm')));
}

function stackState(stack) {
  if (!stack.installed) return ['missing', 'muted'];
  if (stack.running === true) return ['running', 'teal'];
  if (stack.running === false) return ['stopped', 'red'];
  return ['installed', 'amber'];
}

function externalService(stack, label) {
  let url;
  try { url = new URL(stack.url); } catch { return null; }
  if (url.protocol !== 'https:' || url.username || url.password) return null;
  return element('a', { href: url.href, target: '_blank', rel: 'noopener noreferrer', class: 'text-link',
    'aria-label': label }, label, icon('external'));
}

function gauge(value, maximum, label, tone = 'teal') {
  return element('progress', {
    class: 'gauge ' + tone, max: Math.max(1, maximum),
    value: Math.max(0, Math.min(value, maximum)), 'aria-label': label,
  });
}

function quotaBlock(data) {
  return div('quota-line',
    div('between', div('inline', icon('database'), text('strong', t('storage30'))),
      code(gib(data.db_bytes) + ' / ' + gib(data.quota_bytes) + ' GiB · SQLite WAL')),
    gauge(data.db_bytes, data.quota_bytes, t('storage30'), 'blue'));
}

function activityStatus(row) {
  const fail2ban = row.service === 'fail2ban';
  const event = fail2ban && row.reason === 'unban' ? 'unbanned'
    : fail2ban && row.reason === 'found' ? 'violationDetected'
    : row.blocked ? 'blocked' : fail2ban ? 'fail2banEvent' : 'allowed';
  const disconnected = row.status === 0 && (row.source === 'npm' || row.source === 'npm-fallback');
  let status = disconnected ? '000' : row.status ? String(row.status) : t(event);
  const meaning = { 444: 'category.444', 451: 'category.451', 429: 'limited' }[row.status];
  if (meaning) status = t(meaning);
  if (row.hits > 1) status += ' × ' + number(row.hits);
  const tone = event === 'unbanned' ? 'blue'
    : row.status === 451 || row.status === 429 || event === 'violationDetected' ? 'amber'
    : row.blocked ? 'red' : fail2ban || disconnected ? 'muted' : 'teal';
  return badge(status, tone);
}

const regionNames = new Map();

function countryBadge(cc, showName = false) {
  if (typeof cc !== 'string' || !/^[A-Z]{2}$/.test(cc)) return null;
  const language = locale();
  if (Intl.DisplayNames && !regionNames.has(language)) {
    regionNames.set(language, new Intl.DisplayNames([language], { type: 'region', fallback: 'none' }));
  }
  const name = regionNames.get(language)?.of(cc);
  const flag = flagCodes.has(cc) && svgSymbol('/flags.svg#flag-' + cc, 'flag-svg');
  return element('span', { class: 'country-badge' + (flag ? '' : ' country-fallback'), title: name },
    flag, text('span', cc, 'mono'), name && (showName || !flag) && text('span', '· ' + name, 'country-name'));
}

function peerChannel(ip) {
  if (ip === '127.0.0.1' || ip === '::1') return 'peerLoopback';
  if (ip && ip === state.suiNetIP) return 'peerSui';
  return '';
}

function rescueAddress(value, suiNetIP) {
  const ip = String(value || '').trim().toLowerCase();
  if (!ip) return false;
  if (ip === String(suiNetIP || '').trim().toLowerCase()) return true;
  if (ip === '::1' || ip.startsWith('fd7a:115c:a1e0:')) return true;
  const octets = ip.split('.');
  if (octets.length !== 4 || octets.some((part) => !/^\d+$/.test(part) || Number(part) > 255)) return false;
  const [first, second] = octets.map(Number);
  return first === 127 || first === 10 || (first === 172 && second >= 16 && second <= 31)
    || (first === 192 && second === 168) || (first === 100 && second >= 64 && second <= 127);
}

function sourceWithCountry(label, country, ip, whitelisted) {
  const channel = peerChannel(ip);
  return element('span', { class: 'source-country' }, label, countryBadge(country),
    channel && element('span', { class: 'peer-chip', title: t(channel + 'Title') }, t(channel)),
    whitelisted === true && text('span', t('whitelist'), 'peer-chip trusted-peer'));
}

function ipButton(ip, classes = 'ip-button') {
  return button(ip, () => diagnose(ip), { kind: classes, title: t('diag') });
}

function accessList(rows, { actions = false, inspectIP = true, emptyLabel = 'empty',
  changed = () => {}, activeBans, unbanned } = {}) {
  if (!rows.length) return empty(emptyLabel);
  const rowActions = (row) => div('row-actions',
    button(t('diag'), () => diagnose(row.ip), { kind: 'button small', glyph: 'search' }),
    button(t('allow'), () => trustedDialog({ source: row.ip, changed }), { kind: 'button small' }),
    button(t('deny'), () => blockSource(row.ip, changed), { kind: 'button small soft-danger' }));
  const time = row => code((actions && state.traffic.mode !== 'live') || !inspectIP
    ? timestamp(row.last_seen) : clock(row.last_seen));
  const source = (row) => sourceWithCountry(inspectIP ? ipButton(row.ip) : code(row.ip), row.country, row.ip, row.whitelisted);
  const service = (row) => serviceBadge(row.service, ['npm', 'npm-fallback', 'npm-error'].includes(row.source));
  const desktop = table(['time', 'source', 'service', 'status', ...(actions ? ['action'] : [])],
    rows.map((row) => [time(row), source(row), service(row),
      activityStatus(row), ...(actions ? [rowActions(row)] : [])]), 'desktop-only access-table');
  const mobile = div('mobile-only card-stream', rows.map((row) => {
    const ban = activeBans?.get(row.ip);
    return element('article', { class: 'access-card' },
      div('between access-meta', time(row), activityStatus(row)),
      div('access-path', source(row), icon('arrow'), service(row)),
      ban && div('between event-ban', badge(t('pool.' + ban.kind), 'amber'), ttl(ban),
        button(t('unban'), () => operate('unban', { ip: row.ip }, () => unbanned(row.ip)),
          { kind: 'button small accent', glyph: 'unlock' })),
      actions && rowActions(row));
  }));
  return div('access-list', desktop, mobile);
}

function updateWhenLive(container, refresh) {
  let pending;
  refreshFeed = () => {
    if (pending) return;
    pending = setTimeout(() => {
      pending = undefined;
      if (container.isConnected && !container.contains(document.activeElement)) refresh();
    }, 1600);
  };
  screenCleanups.push(() => clearTimeout(pending));
}

function openHistory({ ip = '', access = '', interval = null } = {}) {
  state.trafficMode = 'history';
  state.traffic = { mode: '30d', ip, service: '', access, interval, hideLocal: false, whitelistOnly: false };
  go('traffic');
}

function inspectBucket(point, span) {
  const start = point.bucket;
  if (start < now() - 30 * 86400) { notify(t('archived')); return; }
  openHistory({ interval: { start, end: start + span } });
}

function sparkline(values) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', 'sparkline');
  svg.setAttribute('viewBox', '0 0 112 36');
  svg.setAttribute('preserveAspectRatio', 'none');
  const min = Math.min(...values);
  const range = Math.max(...values) - min;
  const points = values.map((v, i) => [i * 112 / Math.max(1, values.length - 1),
    range ? 33 - (v - min) / range * 30 : 32]);
  const path = document.createElementNS(svg.namespaceURI, 'path');
  path.setAttribute('d', points.map(([x, y], i) => {
    if (!i) return 'M0 ' + y;
    const [lastX, lastY] = points[i - 1];
    const mid = (x + lastX) / 2;
    return `C${mid} ${lastY} ${mid} ${y} ${x} ${y}`;
  }).join(' '));
  svg.append(path);
  return svg;
}

function readings(hits, blocked) {
  return [hits, hits - blocked, blocked, hits ? blocked / hits : 0];
}

function metricsFor(stats, data) {
  const values = readings(data.total_requests, data.blocked_total);
  const rows = data.trend.map(row => readings(row.hits, row.blocked));
  const indicators = [['requests', 'traffic', 'blue'], ['allowed', 'shield', 'teal'],
    ['blocked', 'block', 'red'], ['rate', 'radar', 'amber']];
  const notes = indicators.map(([key]) => text('p', t(key + 'Hint')));
  stats.replaceChildren(...indicators.map(([key, glyph, tone], i) =>
    div('metric ' + tone, div('metric-top', icon(glyph), text('h2', t(key))),
      div('metric-reading', text('strong', i === 3 ? percent(values[i]) : number(values[i])),
        sparkline(rows.map(row => row[i]))), notes[i])));

  // Archived totals cannot cover two 90-day windows. Missing baselines are not zero.
  // Compare only finished buckets against the same part of the preceding period.
  const completed = data.trend.slice(0, -1);
  if (data.window === '90d' || !completed.length) return;
  const interval = data.window === '24h' ? 'hour' : 'day';
  const span = interval === 'hour' ? 3600 : 86400;
  const start = data.start - data.trend.length * span;
  const end = start + completed.length * span;
  const summarize = points => readings(points.reduce((sum, row) => sum + row.hits, 0),
    points.reduce((sum, row) => sum + row.blocked, 0));
  request('analytics', { query: { interval, group: 'total', start, end, limit: completed.length } })
    .then(previous => {
      if (!stats.isConnected || previous.length !== completed.length) return;
      const current = summarize(completed);
      const prior = summarize(previous);
      const spanLabel = completed.length + (interval === 'hour' ? 'h' : 'd');
      notes.forEach((note, i) => {
        if (i === 3 ? !prior[0] || !current[0] : !prior[i]) return;
        const delta = current[i] - prior[i];
        const change = i === 3 ? t('points', { value: number(Math.abs(delta) * 100, { maximumFractionDigits: 2 }) })
          : percent(Math.abs(delta) / prior[i]);
        note.title = t('compareHint');
        note.replaceChildren(t('vsPrevious', { span: spanLabel }), text('strong', (delta > 0 ? '↗ ' : delta < 0 ? '↘ ' : '') + change));
      });
    }).catch(() => { /* Keep the metric definitions when the comparison is unavailable. */ });
}

function breakdown(data) {
  const entries = [...data.mitigation_share].sort((a, b) => b.hits - a.hits);
  const svg = (name, attrs) => {
    const item = document.createElementNS('http://www.w3.org/2000/svg', name);
    for (const [key, value] of Object.entries(attrs)) item.setAttribute(key, value);
    return item;
  };
  const bar = svg('svg', { viewBox: '0 0 1000 10', preserveAspectRatio: 'none' });
  const donut = svg('svg', { viewBox: '0 0 120 120' });
  let offset = 0;
  for (const { share, category } of entries) {
    if (!share) continue;
    const tone = categories[category];
    bar.append(svg('rect', { class: 'fill-' + tone, x: offset * 1000, width: share * 1000, height: 10 }));
    donut.append(svg('circle', { class: tone, cx: 60, cy: 60, r: 49, pathLength: 100,
      'stroke-dasharray': share * 100 + ' 100', 'stroke-dashoffset': -offset * 100, transform: 'rotate(-90 60 60)' }));
    offset += share;
  }
  return div('mitigation-body', element('div', { class: 'stacked-bar', 'aria-hidden': 'true' }, bar),
    data.blocked_total > 0 && element('div', { class: 'ring', 'aria-hidden': 'true' }, donut,
      div('', text('strong', percent(entries[0].share)), text('small', t('category.' + entries[0].category)))),
    div('breakdown-list', entries.map(({ category, hits, share }) =>
      div('breakdown-line', dot(categories[category]), text('span', t('category.' + category)),
        code(number(hits)), code(percent(share))))));
}

function overview(container) {
  const range = segments(windows, state.overviewWindow, key => { state.overviewWindow = key; render(); },
    t('period'), 'period');
  const status = div('inline edge-health');
  const asOf = text('span', '', 'as-of');
  const stats = div('metric-list');
  const trend = div('chart-body');
  const share = div('');
  const count = text('span', '', 'muted');
  const subnets = div('');
  const stacks = div('stack-mini-grid');
  const storage = div('quota-hint');
  const events = div('');
  const feedChoices = [['', 'all'], ['true', 'blockedOnly']];
  const feedFilter = segments(feedChoices, state.feedAccess, access => {
    if (state.feedAccess === access) return;
    state.feedAccess = access;
    feedChoices.forEach(([key], i) => feedFilter.children[i].setAttribute('aria-pressed', key === access));
    refresh(true);
  }, t('status'), 'choice');
  const details = button(t('viewTraffic'), () => openHistory({ access: state.feedAccess }),
    { kind: 'text-link compact-link', glyph: 'arrow' });
  container.append(
    div('page-title', div('inline', text('h1', t('overview')), status), div('page-controls', asOf, range)),
    stats, div('dashboard',
      panel('trend', trend, { className: 'trend-panel', accessory: div('legend',
        div('inline', dot('blue'), t('requests')), div('inline', dot('red'), t('blocked'))) }),
      panel('mitigation', share, { className: 'mitigation-panel', accessory: count }),
      panel('liveFeed', events, { className: 'overview-live', hint: 'redacted', accessory: div('inline', feedFilter, details) }),
      div('overview-details',
        panel('topSubnets', subnets, { hint: 'topCaption',
          accessory: navLink('radar', 'viewRadar', 'overview', 'text-link compact-link') }),
        panel('core', div('', stacks, storage), {
          accessory: navLink('audit', 'viewStacks', 'overview', 'text-link compact-link') }))));
  watchStatus(status, (key, critical) => {
    const indicator = badge(t(key), key === 'active' ? 'teal' : critical ? 'red' : 'amber', 'shield');
    status.replaceChildren(indicator);
    if (key === 'statusUnknown') status.append(button('', refreshStatus,
      { kind: 'icon-button', glyph: 'refresh', title: t('refresh') }));
  });
  const cells = [trend, share, subnets, storage];
  cells.forEach(busy);
  const fetchOverview = async () => {
    try { return await request('overview', { query: { window: state.overviewWindow } }); }
    catch (error) {
      for (const cell of cells) {
        cell.removeAttribute('aria-busy');
        cell.replaceChildren(empty('unavailable', 'info'));
      }
      throw error;
    }
  };
  load(stats, fetchOverview, data => {
    for (const cell of cells) cell.removeAttribute('aria-busy');
    asOf.textContent = t('asOf', { time: clock(data.end) });
    storage.replaceChildren(quotaBlock(data));
    metricsFor(stats, data);
    const canvas = element('canvas', { class: 'trend-canvas', tabindex: '0', 'aria-label': t('chartAxes') });
    const announce = element('span', { class: 'sr-only', 'aria-live': 'polite' });
    trend.replaceChildren(canvas, announce);
    if (!data.total_requests) trend.append(text('span', t('chartEmpty'), 'chart-empty'));
    const span = data.window === '24h' ? 3600 : 86400;
    const peak = data.trend.reduce((best, row) => row.blocked > best.blocked ? row : best, { blocked: 0 });
    if (peak.blocked) {
      trend.append(div('between peak-strip', div('inline', dot('red'), t('peak'), code(stamp(peak.bucket)),
        text('strong', number(peak.blocked))), peak.bucket < now() - 30 * 86400 ? text('small', t('archived'))
        : button(t('peakDetails'), () => inspectBucket(peak, span), { kind: 'text-link', glyph: 'arrow' })));
    }
    screenCleanups.push(trendChart(canvas, announce, data.trend, data.window, point => inspectBucket(point, span)));
    count.textContent = t('mitigatedTotal') + ' ' + number(data.blocked_total);
    share.replaceChildren(breakdown(data));
    subnets.replaceChildren(data.top_subnets.length
      ? table(['subnet', 'mainCategory', 'hits'], data.top_subnets.map(row =>
        [sourceWithCountry(button(row.cidr, () => openHistory({ ip: row.cidr, access: 'true',
          interval: { start: Math.max(data.start, data.end - 30 * 86400), end: data.end + 1 } }),
          { kind: 'ip-button', title: t('subnetRecords') }), row.country),
        badge(t('category.' + row.category), categories[row.category]), code(number(row.hits))]), 'subnet-table')
      : empty());
  });
  load(stacks, () => request('stacks'), data => {
    observeStacks(data);
    const visible = data.filter(stack => stack.running ?? stack.installed);
    stacks.replaceChildren(...(visible.length ? visible.map(stack => {
      const [label, tone] = stackState(stack);
      return div('stack-mini', icon('server'), div('', text('strong', serviceName(stack.service)),
        div('inline mini-status', dot(tone), t(label))),
      stack.installed && stack.url && externalService(stack, t('openService')));
    }) : [empty('noRunningStacks', 'server')]));
  });
  const refresh = (initial = false) => {
    if (initial) events.replaceChildren(div(''));
    // An in-flight response for the old filter can only update a detached list.
    const list = events.firstElementChild;
    load(list, () => request('search', { query: { limit: 8, blocked: state.feedAccess } }),
      data => list.replaceChildren(accessList(data.items)), initial);
  };
  refresh(true);
  updateWhenLive(events, refresh);
}


function traffic(container) {
  const controls = segments([['inbound', 'inboundLive'], ['history', 'trafficRecords']], state.trafficMode,
    (mode) => { if (state.trafficMode !== mode) { state.trafficMode = mode; render(); } },
    t('trafficMode'), 'traffic-modes');
  container.append(titleBlock('traffic', controls));
  if (state.trafficMode === 'inbound') inboundTraffic(container);
  else trafficHistory(container);
}

function inboundName(source) {
  const label = t('inbound.' + source);
  return label === 'inbound.' + source ? serviceName(source) : label;
}

function inboundRow(row) {
  const tone = { ok: 'teal', info: 'blue', warn: 'amber', deny: 'red' }[row.severity] || 'muted';
  const service = row.source === 'npm' && (row.service || row.summary.match(/(?:^|\s)service=(\S+)/)?.[1]);
  return element('article', { class: 'inbound-row' },
    div('inbound-time', code(clock(row.ts))),
    div('inbound-source', service ? serviceBadge(service, true) : inboundName(row.source)),
    div('inbound-status', badge(row.badge.trim(), tone)),
    div('inbound-peer', sourceWithCountry(row.peer ? ipButton(row.peer) : code('—'), row.country, row.peer, row.whitelisted)),
    text('p', row.summary, 'inbound-summary'),
    div('inbound-count', row.count > 1 && code('×' + number(row.count))));
}

function inboundSummaryTemplate(summary) {
  return summary
    .replace(/^(\[[A-Z]+\]\s+)?\[?\d{4}[-/]\d{2}[-/]\d{2}(?: - |[ T])\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\]?\s*/, '$1')
    .replace(/^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+/, '')
    .replace(/\b(port|pid)(?:=|\s+)\d+\b/g, '$1 *')
    .replace(/(from\s+\[[0-9a-f:.]+\]):\d+\b/gi, '$1:*')
    .replace(/(from\s+[0-9a-f:.]+):\d+\b/gi, '$1:*')
    .replace(/\[(?:\d+\s+)?\d+ms\]/gi, '[*]')
    .replace(/\|\s*\d+(?:\.\d+)?\s*(?:ns|[µμu]s|ms|s)\s*\|/g, '| * |');
}

function foldInbound(previous, row, enabled) {
  const key = JSON.stringify([row.source, row.service || '', row.peer, row.severity, row.badge.trim(), row.is_deny,
    row.whitelisted, inboundSummaryTemplate(row.summary)]);
  const same = enabled && previous?.key === key && row.ts >= previous.ts && row.ts - previous.firstTs <= 10;
  return { ...row, key, firstTs: same ? previous.firstTs : row.ts, count: same ? previous.count + 1 : 1 };
}

function normalLocalInbound(row) {
  if (row.is_deny || !['ok', 'info'].includes(row.severity) || ['f2b', 'fw'].includes(row.source)) return false;
  const codes = row.summary.matchAll(/(?:\bstatus[=: ]+|\bHTTP\/[\d.]+\s+|\|\s*|"\s+)([1-5]\d\d)\b/gi);
  const statuses = [row.badge.trim(), ...Array.from(codes, (match) => match[1])];
  if (statuses.some((status) => /^\d{3}$/.test(status) && !/^[23]\d\d$/.test(status))) return false;
  if (/\b(?:warn(?:ing)?|alert|error|err|crit(?:ical)?|emerg|fatal|den(?:y|ied)|reject(?:ed)?|block(?:ed)?|drop(?:ped)?|fail(?:ed|ure)?|ban(?:ned)?|refused|unauthorized|forbidden)\b|reality.{0,20}invalid|invalid.{0,20}reality|告警|警告|异常|拒绝|拦截|封禁|失败/i.test(row.badge + ' ' + row.summary)) return false;
  const routineSui = row.source === 'sui' && /\b(?:inbound|outbound)(?:\s+packet)?\s+connection\s+(?:from|to)\b|\bmatch\b.*=>/i.test(row.summary);
  return routineSui || Boolean(peerChannel(row.peer) || row.service === 'vpskit-shield'
    || /\b(?:svc|service)=vpskit-shield\b/.test(row.summary));
}

function validInboundIP(value) {
  if (!value) return true;
  if (!value.includes(':')) {
    const parts = value.split('.');
    return parts.length === 4 && parts.every((part) => /^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255);
  }
  if (!/^[a-f0-9:.]{2,45}$/i.test(value)) return false;
  try { return Boolean(new URL(location.protocol + '//[' + value + ']/').hostname); } catch { return false; }
}

function inboundTraffic(container) {
  const filter = state.inbound;
  const online = element('p', { class: 'inbound-online', role: 'status' });
  const rows = div('inbound-list');
  const headings = ['time', 'inboundService', 'status', 'inboundPeer', 'inboundSummary', 'frequency'];
  const header = div('inbound-row inbound-header',
    headings.map((key, i) => text('span', t(key), 'inbound-' + ['time', 'source', 'status', 'peer', 'summary', 'count'][i])));
  const waiting = div('inbound-wait', empty('inboundEmpty'));
  const error = element('p', { class: 'form-error', role: 'alert' });
  const recent = [];
  let foldWindow = [];
  let closeInbound;
  let liveSources = [];
  let streamStatus = 'connecting';
  let hasSources = false;

  function showStatus() {
    let message = t(streamStatus);
    if (streamStatus === 'live' && hasSources) {
      const labels = liveSources.map(inboundName).join(' · ');
      message = labels ? t('inboundOnline', { sources: labels }) : t('inboundOffline');
    }
    online.replaceChildren(dot(streamStatus === 'live' && liveSources.length ? 'teal' : 'amber'), message);
  }

  function disconnect() {
    closeInbound?.();
    closeInbound = undefined;
    liveSources = [];
    hasSources = false;
  }

  function connect() {
    disconnect();
    if (filter.paused || document.hidden || !filter.sources.size) {
      streamStatus = !filter.sources.size ? 'inboundChoose' : 'inboundPaused';
      showStatus();
      return;
    }
    closeInbound = subscribeInbound({
      sources: [...filter.sources], ip: filter.ip, denyOnly: filter.denyOnly, whitelistOnly: filter.whitelistOnly,
      onStatus: (value) => { streamStatus = value; if (value !== 'live') hasSources = false; showStatus(); },
      onSources: (sources) => { liveSources = sources; hasSources = true; showStatus(); },
      onInbound: (row) => {
        if (filter.whitelistOnly && row.whitelisted !== true) return;
        recent.push(row);
        if (recent.length > maxInboundRows) recent.shift();
        showRow(row);
      },
    });
  }

  function showRow(row) {
    if (filter.hideLocal && normalLocalInbound(row)) {
      return;
    }
    const cutoff = row.ts - 15;
    foldWindow = foldWindow.filter((item) => item.ts >= cutoff);
    const previous = filter.fold && [...foldWindow].reverse().find((item) => item.key === JSON.stringify([row.source,
      row.service || '', row.peer, row.severity, row.badge.trim(), row.is_deny, row.whitelisted,
      inboundSummaryTemplate(row.summary)]) && row.ts >= item.ts && row.ts - item.ts <= 15);
    const group = foldInbound(previous, row, filter.fold);
    if (group.count > 1) {
      previous.node.querySelector('.inbound-time').replaceChildren(code(clock(group.ts)));
      previous.node.querySelector('.inbound-count').replaceChildren(code('×' + number(group.count)));
      previous.node.querySelector('.inbound-summary').textContent = group.summary;
      const npmChip = previous.node.querySelector('.via-npm');
      if (npmChip) npmChip.setAttribute('title', t('viaNpmTitle'));
      previous.count = group.count;
      previous.ts = group.ts;
      // A later event can fold into an older row after an interleaved event.
      // Keep the folded group newest-first in the DOM as its timestamp moves.
      previous.node.remove();
      rows.prepend(previous.node);
    } else {
      group.node = inboundRow(group);
      rows.prepend(group.node);
      foldWindow.push(group);
    }
    if (rows.childElementCount > maxInboundRows) rows.lastElementChild.remove();
    waiting.hidden = true;
  }

  function redraw() {
    rows.replaceChildren();
    foldWindow = [];
    waiting.hidden = false;
    recent.forEach(showRow);
  }

  function clear() {
    recent.length = 0;
    redraw();
  }

  const change = () => { clear(); connect(); };
  const sourceToggles = (sources) => sources.map((source) =>
    toggle(inboundName(source), filter.sources.has(source), (enabled) => {
      if (enabled) filter.sources.add(source);
      else filter.sources.delete(source);
      change();
    }));
  const extraPicker = element('div', { class: 'inbound-sources inbound-extras', id: 'inbound-extras',
    hidden: !filter.showExtras }, sourceToggles(extraInbound));
  const extras = button('', () => {
    filter.showExtras = !filter.showExtras;
    extraPicker.hidden = !filter.showExtras;
    showExtras();
  }, { kind: 'segment' });
  extras.setAttribute('aria-controls', 'inbound-extras');
  function showExtras() {
    const label = (filter.showExtras ? '− ' : '+ ') + t('inboundExtras', { count: extraInbound.length });
    extras.textContent = label;
    extras.setAttribute('aria-label', label);
    extras.setAttribute('aria-expanded', filter.showExtras);
  }
  showExtras();
  const sourcePicker = element('div', { class: 'inbound-sources', role: 'group', 'aria-label': t('inboundSources') },
    sourceToggles(coreInbound), extras);
  const ip = searchForm(t('inboundIP'), filter.ip, (value) => {
    error.textContent = validInboundIP(value) ? '' : t('inboundIPError');
    if (!error.textContent && filter.ip !== value) {
      filter.ip = value;
      change();
    }
  });
  const denied = toggle(t('blockedOnly'), filter.denyOnly, (value) => { filter.denyOnly = value; change(); });
  const trusted = toggle(t('whitelistOnly'), filter.whitelistOnly, (value) => { filter.whitelistOnly = value; change(); });
  const quiet = toggle(t('hideLocal'), filter.hideLocal, (value) => { filter.hideLocal = value; redraw(); });
  const fold = toggle(t('peakFold'), filter.fold, (value) => { filter.fold = value; redraw(); });
  const pause = button('', () => {
    filter.paused = !filter.paused;
    showPause();
    connect();
  });
  function showPause() {
    const label = t(filter.paused ? 'inboundResume' : 'inboundPause');
    pause.setAttribute('aria-label', label);
    pause.textContent = label;
  }
  showPause();
  container.append(panel('inboundLive', div('', div('traffic-filters',
    sourcePicker, extraPicker, div('inbound-filters', ip, denied, trusted, quiet, fold, pause, button(t('inboundClear'), clear)),
    error, online), header, waiting, rows), { glyph: 'traffic' }));
  watchStatus(rows, (_key, _critical, ipChanged) => {
    if (ipChanged && recent.length) redraw();
  });
  const resumeVisible = () => { if (document.hidden || !closeInbound) connect(); };
  document.addEventListener('visibilitychange', resumeVisible);
  window.addEventListener('pagehide', disconnect);
  window.addEventListener('pageshow', resumeVisible);
  screenCleanups.push(() => {
    disconnect();
    document.removeEventListener('visibilitychange', resumeVisible);
    window.removeEventListener('pagehide', disconnect);
    window.removeEventListener('pageshow', resumeVisible);
  });
  connect();
}

function trafficHistory(container) {
  const filter = state.traffic;
  const controls = segments([['live', 'liveSSE'], ...windows.slice(0, 2), ['30d', 'all30']], filter.interval ? null : filter.mode,
    (mode) => { filter.mode = mode; filter.interval = null; render(); }, t('period'), 'period');
  const query = div('traffic-filters');
  const rows = div('traffic-results');
  const footer = div('traffic-footer');
  const quota = div('quota-box');
  let cursor;
  let dataRows = [];
  let loading = false;
  let paged = false;
  let queryGeneration = 0;
  let activeBans = new Map();
  const choose = (key, value) => { filter[key] = value; render(); };
  const status = labelSelect([['', t('statusCode')], ...['1xx', '2xx', '3xx', '4xx', '5xx',
    '000', '200', '204', '304', '401', '403', '404', '429', '444', '451', '499', '500', '502', '503'].map(value => [value, value])], filter.status || '');
  status.setAttribute('aria-label', t('statusCode'));
  status.addEventListener('change', () => choose('status', status.value));
  const tags = segments([['', 'all'], ...services.map(service => [service, 'service.' + service])], filter.service,
    value => choose('service', value), t('service'), 'chips service-tags');
  tags.id = 'service-tags';
  const picker = button(filter.service ? serviceName(filter.service) : t('allServices') + ' · ' + services.length, () => {
    const expanded = picker.getAttribute('aria-expanded') !== 'true';
    tags.classList.toggle('expanded', expanded);
    picker.setAttribute('aria-expanded', expanded);
  }, { kind: 'button service-picker', glyph: 'chevron' });
  picker.setAttribute('aria-expanded', 'false');
  picker.setAttribute('aria-controls', tags.id);
  query.append(div('filter-row', searchForm(t('ipSearch'), filter.ip, (value) => choose('ip', value)),
    segments([['', 'all'], ['false', 'allowed'], ['true', 'blockedOnly']], filter.access,
      (value) => choose('access', value), t('status'), 'choice'),
    div('inbound-filters',
      toggle(t('whitelistOnly'), filter.whitelistOnly, (value) => choose('whitelistOnly', value)),
      toggle(t('hideLocal'), filter.hideLocal, value => choose('hideLocal', value))), status, picker), tags);
  if (filter.interval) {
    const { start, end } = filter.interval;
    query.prepend(button(stamp(start) + ' – ' + stamp(end), () => { filter.interval = null; render(); },
      { kind: 'button small time-filter', glyph: 'x', title: t('clearInterval') }));
  }
  query.prepend(controls);
  container.append(panel('trafficRecords', div('', query, rows, footer),
    { glyph: 'traffic', accessory: filter.mode === 'live' ? streamBadge() : null }), quota);

  function drawRows() {
    rows.replaceChildren(accessList(dataRows, {
      actions: true, emptyLabel: 'noMatches', changed: () => fetchRows(), activeBans,
      unbanned: (ip) => { activeBans.delete(ip); drawRows(); },
    }));
  }

  async function refreshBans() {
    try {
      const entries = await request('bans');
      const updated = new Map();
      for (const ban of entries) {
        if (ban.expiry !== -1 && ban.expiry <= now()) continue;
        const previous = updated.get(ban.ip);
        if (!previous || (previous.expiry !== -1 && (ban.expiry === -1 || ban.expiry > previous.expiry))) {
          updated.set(ban.ip, ban);
        }
      }
      activeBans = updated;
    } catch {
      activeBans.clear();
    }
    if (rows.isConnected && dataRows.length && !rows.contains(document.activeElement)) drawRows();
  }

  async function fetchRows({ more = false, initial = false } = {}) {
    if (loading || (more && !cursor)) return;
    loading = true;
    const generation = ++queryGeneration;
    if (initial) busy(rows);
    if (more) for (const control of footer.querySelectorAll('button')) control.disabled = true;
    try {
      const days = { live: 1, '24h': 1, '7d': 7, '30d': 30 }[filter.mode];
      const data = await request('search', { query: {
        start: filter.interval?.start ?? (now() - days * 86400), end: filter.interval?.end,
        ip: filter.ip, service: filter.service, blocked: filter.access, status: filter.status,
        before: more ? cursor.join(',') : undefined, limit: 35,
        whitelist_only: filter.whitelistOnly || undefined, hide_local: filter.hideLocal || undefined,
      } });
      if (!rows.isConnected || generation !== queryGeneration) return;
      if (more) paged = true;
      const visible = filter.whitelistOnly ? data.items.filter((row) => row.whitelisted === true) : data.items;
      dataRows = more ? [...dataRows, ...visible] : visible;
      cursor = data.next;
      drawRows();
      footer.replaceChildren(text('span', t('entries', { number: number(dataRows.length) }), 'muted'),
        cursor ? button(t('next'), () => fetchRows({ more: true }), { glyph: 'arrow' }) : null);
    } catch (error) {
      if (!rows.isConnected) return;
      if (more && dataRows.length) {
        notify(errorText(error), true);
        for (const control of footer.querySelectorAll('button')) control.disabled = false;
      } else rows.replaceChildren(failure(error, () => fetchRows({ initial: true })));
    } finally { loading = false; rows.removeAttribute('aria-busy'); }
  }
  void fetchRows({ initial: true });
  if (filter.mode === 'live') {
    void refreshBans();
    const timer = setInterval(refreshBans, 15000);
    screenCleanups.push(() => clearInterval(timer));
    updateWhenLive(rows, () => { if (!paged) void fetchRows(); });
  }
  load(quota, () => request('overview', { query: { window: '24h' } }), (data) => {
    quota.replaceChildren(quotaBlock(data));
    const suiNetIP = data.sui_net_ip || null;
    if (suiNetIP !== state.suiNetIP) {
      state.suiNetIP = suiNetIP;
      if (dataRows.length) drawRows();
    }
  });
}

async function blockSource(source, changed) {
  if (await confirmAction(t('blockIP', { source }), t('blockHint'), true)) {
    await operate('blacklist.add', { source, days: 30 }, changed);
  }
}

function trustedDialog({ entry, source = '', notice = '', changed = () => {} } = {}) {
  const { dialog, body } = createDialog(t(entry ? 'editTrusted' : 'addTrusted'));
  const src = input({ value: entry?.source ?? source, maxlength: 253, required: true, spellcheck: 'false',
    placeholder: '203.0.113.8' });
  const isPermanent = Boolean(entry && entry.expiry === null);
  const left = Math.ceil((entry?.expiry - now()) / 86400);
  const days = input({ type: 'number', value: left > 0 ? Math.min(365, left) : 7, min: 1, max: 365,
    required: true, disabled: isPermanent });
  const permanent = input({ type: 'checkbox', checked: isPermanent });
  permanent.addEventListener('change', () => {
    days.disabled = permanent.checked;
    if (!days.disabled && !days.value) days.value = '7';
  });
  const note = input({ type: 'text', maxlength: 200, value: entry?.note ?? '' });
  const existingScopes = new Set(entry ? (entry.scopes || (entry.scope === 'source-exempt' ? ['web', 'web_drop'] : ['web'])) : []);
  const web = input({ type: 'checkbox', checked: existingScopes.has('web') });
  const webDrop = input({ type: 'checkbox', checked: existingScopes.has('web_drop') });
  const firewall = input({ type: 'checkbox', checked: existingScopes.has('firewall') });
  webDrop.addEventListener('change', () => { if (webDrop.checked) web.checked = true; });
  web.addEventListener('change', () => { if (!web.checked) webDrop.checked = false; });
  const error = element('p', { class: 'form-error', role: 'alert' });
  const submit = button(t('save'), null, { type: 'submit', kind: 'button primary wide', glyph: 'check' });
  const form = element('form', { class: 'form' }, labelField(t('sourceField'), src),
    element('label', { class: 'checkbox-line' }, permanent, t('validPermanently')), labelField(t('days'), days),
    labelField(t('note'), note),
    element('fieldset', { class: 'scope-options' }, text('legend', t('whitelistScopes')),
      element('label', { class: 'checkbox-line' }, web, t('scopeWeb')),
      element('label', { class: 'checkbox-line' }, webDrop, t('scopeWebDrop')),
      element('label', { class: 'checkbox-line' }, firewall, t('scopeFirewall'))),
    error, submit);
  submitForm(form, submit, error, async () => {
    const scopes = [web.checked && 'web', webDrop.checked && 'web_drop', firewall.checked && 'firewall'].filter(Boolean);
    if (!scopes.length) throw Object.assign(new Error(t('scopeRequired')), { code: 'invalid' });
    const needsFresh = firewall.checked || existingScopes.has('firewall');
    const operation = entry ? 'whitelist.edit' : 'whitelist.add';
    const payload = {
      ...(entry ? { old_source: entry.source } : {}), source: src.value.trim(),
      ...(!permanent.checked ? { days: Number(days.value) } : {}),
      scopes, note: note.value.trim(),
    };
    if (needsFresh) {
      const verified = await freshOtpDialog(t('fresh2fa'), async (totp_code) => {
        await write(operation, { ...payload, totp_code });
      });
      if (!verified) return;
    } else await write(operation, payload);
    dialog.close();
    changed();
    notify(t('saved'));
  }, (failure) => failure.code === 'invalid' ? failure.message : errorText(failure));
  body.append(notice && text('p', notice, 'form-hint'), form);
  dialog.showModal();
}

function freshOtpDialog(title, onVerify) {
  return new Promise((resolve) => {
    const { dialog, body } = createDialog(title, t('fresh2faPrompt'));
    const digits = otp();
    const error = element('p', { class: 'form-error', role: 'alert' });
    const submit = button(t('confirm'), null, { type: 'submit', kind: 'button primary wide' });
    const form = element('form', { class: 'form' }, digits.node, text('p', t('stepReplay'), 'muted'), error, submit);
    submitForm(form, submit, error, async () => {
      if (!/^\d{6}$/.test(digits.code())) throw Object.assign(new Error(t('fresh2fa')), { code: 'invalid' });
      const code = digits.code();
      if (onVerify) await onVerify(code);
      resolve(code);
      dialog.close();
    }, (failure) => {
      digits.reset();
      if (failure.code === 'cancelled') return '';
      if (failure.code === 'invalid' && failure.message === t('fresh2fa')) return t('fresh2fa');
      return errorText(failure);
    });
    body.append(form);
    dialog.addEventListener('close', () => resolve(false), { once: true });
    dialog.showModal();
    digits.reset();
  });
}

function remaining(seconds) {
  if (seconds >= 86400) return number(seconds / 86400, { maximumFractionDigits: 1, style: 'unit', unit: 'day', unitDisplay: 'short' });
  return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map((value) => String(value).padStart(2, '0')).join(':');
}

function ttl(ban) {
  const content = div('ttl');
  if (ban.expiry < 0) return div('ttl', badge(t('permanent'), 'red'), gauge(1, 1, t('permanent'), 'red'));
  const value = text('span', '', 'mono');
  const max = ban.duration || Math.max(1, Math.ceil(ban.expiry - now()));
  const bar = gauge(0, max, t('expiry'), 'amber');
  content.append(value, bar);
  const update = () => {
    const seconds = Math.max(0, Math.ceil(ban.expiry - now()));
    value.textContent = seconds ? t('remaining', { time: remaining(seconds) }) : t('expired');
    bar.value = Math.min(max, seconds);
  };
  update();
  ttlUpdates.set(content, update);
  return content;
}

function radar(container) {
  const filter = state.radar;
  const tabs = segments([['dynamic', 'dynamic'], ['trusted', 'trusted'], ['blacklist', 'blacklist']], filter.mode,
    (value) => { filter.mode = value; filter.search = ''; render(); }, t('radar'), 'view-tabs');
  const content = div('radar-content');
  container.append(titleBlock('radar'), tabs, content);
  const redraw = () => { if (content.isConnected) render(); };
  const search = searchForm(t('banSearch'), filter.search, (value) => { filter.search = value; redraw(); });
  const matches = (value) => !filter.search || value.toLowerCase().includes(filter.search.toLowerCase());
  if (filter.mode === 'dynamic') {
    const rows = div('radar-results');
    const filters = segments([['all', 'all'], ...pools.map((name) => [name, 'pool.' + name])], filter.pool,
      (value) => { filter.pool = value; redraw(); }, t('pool'), 'chips');
    const refresh = () => load(rows, () => request('bans', { query: {
      ip: filter.search.trim() || undefined,
      pool: filter.pool !== 'all' ? filter.pool : undefined,
    } }), (data) => {
      const selected = data;
      if (!selected.length) { rows.replaceChildren(empty('noMatches', 'radar')); return; }
      const actions = (ban) => div('row-actions',
        button(t('diag'), () => diagnose(ban.ip), { kind: 'button small', glyph: 'search' }),
        button(t('unban'), () => operate('unban', { ip: ban.ip }, refresh), { kind: 'button small accent', glyph: 'unlock' }));
      rows.replaceChildren(
        table(['source', 'pool', 'expiry', 'action'], selected.map((ban) => [
          sourceWithCountry(ipButton(ban.ip), ban.country), badge(t('pool.' + ban.kind), 'amber'), ttl(ban), actions(ban),
        ]), 'desktop-only'),
        div('card-stream mobile-only', selected.map((ban) =>
          element('article', { class: 'access-card ban-card' },
            div('between', sourceWithCountry(ipButton(ban.ip), ban.country), badge(t('pool.' + ban.kind), 'amber')), ttl(ban), actions(ban)))));
    });
    content.append(panel('dynamic', div('', div('traffic-filters', search, filters), rows), {
      glyph: 'radar', accessory: button('', refresh, { kind: 'icon-button', glyph: 'refresh', title: t('refresh') }),
    }));
    refresh();
  } else if (filter.mode === 'trusted') {
    const rows = div('policy-list');
    const refresh = () => load(rows, () => request('whitelist', { query: { q: filter.search.trim() || undefined } }), (data) =>
      rows.replaceChildren(policyRows(data, true, refresh)));
    const add = button(t('addTrusted'), () => trustedDialog({ changed: refresh }), { kind: 'button primary', glyph: 'plus' });
    const self = button(t('allowSelf'), async () => {
      self.disabled = true;
      try {
        const { client_ip: ip, sui_net_ip: suiNetIP } = await request('status');
        const rescue = rescueAddress(ip, suiNetIP);
        trustedDialog({
          source: rescue ? '' : ip,
          notice: rescue ? t('allowSelfRescue', { ip }) : undefined,
          changed: refresh,
        });
      } catch (error) { if (state.authenticated) notify(errorText(error), true); }
      finally { self.disabled = false; }
    }, { glyph: 'shield' });
    content.append(panel('trusted', div('', div('traffic-filters', div('filter-row', search, div('row-actions', self, add))), rows),
      { glyph: 'shield' }));
    refresh();
  } else {
    const candidates = div('policy-list');
    const entries = div('policy-list');
    const ledger = div('policy-list');
    const refresh = () => {
      load(candidates, () => request('suggestions'), (data) => {
        const items = data.filter((row) => row.cidr.endsWith('/24') && matches(row.cidr));
        candidates.replaceChildren(items.length ? div('record-list', items.map((row) => div('record',
          div('record-title', sourceWithCountry(code(row.cidr), row.country), text('small', t('eligible', { number: number(row.distinct_ips) }))),
          badge(number(row.hits) + ' · ' + t('hits'), 'amber'),
          button(t('deny'), async () => {
            if (await confirmAction(t('blockIP', { source: row.cidr }), t('autoHint'), true)) {
              await operate('blacklist.auto', { source: row.cidr }, refresh);
            }
          }, { kind: 'button small soft-danger', glyph: 'block' })))) : empty('noCandidates', 'network'));
      });
      load(entries, () => request('blacklist', { query: { q: filter.search.trim() || undefined } }), (data) =>
        entries.replaceChildren(policyRows(data, false, refresh)));
      load(ledger, () => request('history', { query: { limit: 100 } }), (data) =>
        ledger.replaceChildren(historyRows(data.filter((row) => matches(row.target || '')))));
    };
    const auto = button(t('autoBlock'), async () => {
      if (await confirmAction(t('autoBlock'), t('autoHint'), true)) await operate('blacklist.auto', {}, refresh);
    }, { glyph: 'network', kind: 'button primary' });
    const clear = button(t('autoClear'), async () => {
      if (await confirmAction(t('autoClear'), t('clearHint'), true)) await operate('blacklist.clear_auto', {}, refresh);
    }, { glyph: 'x', kind: 'button soft-danger' });
    content.append(panel('suggestions', div('', div('traffic-filters', div('filter-row', search, div('row-actions', auto, clear))), candidates),
      { glyph: 'network' }), panel('blacklistCurrent', entries, { glyph: 'block' }), panel('ledger', ledger, { glyph: 'audit' }));
    refresh();
  }
}

function policyRows(rows, trusted, refresh) {
  if (!rows.length) return empty('noMatches');
  return div('record-list', rows.map((row) => div('record',
    div('record-title', sourceWithCountry(code(row.source), row.country),
      text('small', row.expiry ? stamp(row.expiry) : t('permanent')),
      trusted && row.note && text('small', row.note, 'record-note')),
    trusted && (row.scopes || [row.scope]).map((scope) => badge(t('scope.' + scope), scope === 'firewall' ? 'violet' : 'teal')),
    row.expiry && row.expiry <= now() && badge(t('expired'), 'muted'),
    div('row-actions', trusted && button(t('edit'), () => trustedDialog({ entry: row, changed: refresh }),
      { kind: 'button small' }), button(t('remove'), async () => {
      if (await confirmAction(t('removeSource', { source: row.source }))) {
        const needsFresh = trusted && (row.scopes || [row.scope]).includes('firewall');
        const operation = trusted ? 'whitelist.del' : 'blacklist.del';
        const payload = { source: row.source, ...(trusted ? { scopes: row.scopes || [row.scope] } : {}) };
        if (needsFresh) {
          const verified = await freshOtpDialog(t('fresh2fa'), async (totp_code) => {
            await write(operation, { ...payload, totp_code });
          });
          if (!verified) return;
          refresh();
          notify(t('saved'));
        } else await operate(operation, payload, refresh);
      }
    }, { glyph: 'x', kind: 'button small' })))));
}

function historyRows(rows) {
  if (!rows.length) return empty();
  const action = (row) => t('operation.' + row.action) === 'operation.' + row.action
    ? row.action : t('operation.' + row.action);
  const result = (row) => badge(t(row.result), row.result === 'applied' ? 'teal' : row.result === 'failed' ? 'red' : 'amber');
  const isAudit = !Object.hasOwn(rows[0], 'target');
  const id = (row) => '#' + row.id;
  const target = (row) => sourceWithCountry(code(row.target || '—'), row.country);
  const desk = table(['serial', 'time', 'action', isAudit ? 'operation' : 'sourceField', 'status'],
    rows.map((row) => [code(id(row)), code(stamp(row.ts)), action(row),
      isAudit ? code(row.operation ? '#' + row.operation : '—') : target(row), result(row)]), 'desktop-only');
  return div('', desk, div('mobile-only card-stream', rows.map((row) => element('article', { class: 'access-card' },
    div('between access-meta', code(id(row) + ' · ' + stamp(row.ts)), result(row)),
    div('between', text('strong', action(row)), !isAudit && target(row))))));
}

function diagnose(ip) {
  const { dialog, body } = createDialog(t('diagTitle'), t('diagDesc'), 'diagnosis');
  const region = element('span');
  const heading = div('diagnosis-ip', icon('network'), sourceWithCountry(code(ip), null, ip), region);
  const layers = div('diagnosis-layers');
  const trail = div('diagnosis-trail');
  const previous = div('diagnosis-priors');
  const blockHint = element('p', { id: 'permanent-block-hint', class: 'permanent-block-hint', role: 'status' });
  let blockDisabled = true;
  const permanent = button(t('permanentBlock'), async () => {
    permanent.disabled = true;
    try {
      if (await confirmAction(t('blockIP', { source: ip }), t('permanentBlockHint'), true)) {
        await operate('blacklist.add', { source: ip, note: 'shield-diagnose-permanent' }, updated);
      }
    } finally { permanent.disabled = blockDisabled; }
  }, { kind: 'button danger', glyph: 'block', disabled: true });
  permanent.setAttribute('aria-describedby', blockHint.id);
  const updated = () => { show(); refreshFeed?.(); };
  const show = () => {
    blockDisabled = permanent.disabled = true;
    blockHint.textContent = t('blockDisabled.unavailable');
    load(layers, () => request('diagnose', { query: { ip } }), (data) => {
      const label = countryBadge(data.country, true);
      region.replaceChildren(...(label ? [label] : []));
      blockDisabled = permanent.disabled = data.block_disabled !== '';
      blockHint.textContent = blockDisabled ? t('blockDisabled.' + (data.block_disabled || 'unavailable')) : '';
      const states = { blocked: 'red', unavailable: 'muted', expired: 'amber', observation: 'blue',
        exempt: 'teal', clear: 'teal', allowed: 'teal', observed: 'blue' };
      layers.replaceChildren(...Array.from({ length: Math.max(5, data.layers?.length || 0) }, (_, index) => {
        const item = data.layers?.[index] || { state: 'unavailable' };
        const detail = [
          item.country && code(item.country), item.scope && t('scope.' + item.scope), item.gateway && t('gateway'),
          ...(item.bans || []).map((ban) => badge(t('pool.' + ban.kind), 'amber')),
          ...(item.blacklist || []).map(code), item.drop && code(item.drop),
          item.count && t('entries', { number: number(item.count) }),
        ];
        return div('layer', text('span', index + 1, 'layer-number mono'),
          div('', text('strong', t('layer.' + (index + 1))), div('layer-detail', detail)),
          badge(t('layerState.' + item.state), states[item.state] || 'muted'));
      }));
    });
    load(trail, () => request('search', { query: { ip, start: now() - 30 * 86400, limit: 20 } }),
      (data) => trail.replaceChildren(accessList(data.items, { inspectIP: false })));
    load(previous, () => request('priors', { query: { target: ip } }), (data) => {
      const total = ['ban', 'blacklist.add', 'blacklist.auto', 'fail2ban'].reduce((sum, key) => sum + (data[key] || 0), 0);
      previous.replaceChildren(icon('audit'), text('strong', t('priors')), badge(t('priorsCount', { number: number(total) }), 'blue'));
    });
  };
  const action = (method, data) => async (event) => {
    const control = event.currentTarget;
    control.disabled = true;
    try {
      await operate(method, data, updated);
    } finally { control.disabled = false; }
  };
  const fresh2faRequired = (error) => error?.status === 401 &&
    (error.code === 'fresh_2fa' || /fresh 2fa/i.test(error.message || ''));
  const unbanAllow = async (event) => {
    const control = event.currentTarget;
    const payload = { ip, days: 7 };
    control.disabled = true;
    try {
      try {
        await write('unban.whitelist', payload);
        updated();
        notify(t('saved'));
      } catch (error) {
        if (!fresh2faRequired(error)) {
          if (error.code !== 'cancelled' && state.authenticated) notify(errorText(error), true);
          return;
        }
        const verified = await freshOtpDialog(t('fresh2fa'), async (totp_code) => {
          await write('unban.whitelist', { ...payload, totp_code });
        });
        if (verified) {
          updated();
          notify(t('saved'));
        }
      }
    } finally { control.disabled = false; }
  };
  const fullHistory = button(t('all30'), () => {
    dialog.close();
    openHistory({ ip });
  }, { kind: 'plain', glyph: 'arrow' });
  body.append(heading, layers, previous,
    panel('trail', trail, { glyph: 'traffic', className: 'inset-panel', accessory: fullHistory }));
  dialog.append(div('sticky-actions', blockHint, div('dialog-actions',
    button(t('unbanOnly'), action('unban', { ip }), { glyph: 'unlock' }),
    button(t('unbanAllow'), unbanAllow, { kind: 'button primary', glyph: 'shield' }),
    permanent)));
  dialog.showModal();
  show();
}

function regions(container) {
  const content = div('region-content');
  container.append(titleBlock('regions'), content);
  const show = () => load(content, () => request('geo'), (data) => {
    let mode = data.mode === 'global' ? 'global'
      : data.mode === 'allow-only' && data.allowed.length === 1 && data.allowed[0] === 'CN' ? 'cn' : 'custom';
    let strategy = data.mode === 'allow-only' ? 'allow' : 'deny';
    const selections = {
      allow: new Set(data.mode === 'allow-only' ? data.allowed : []),
      deny: new Set(data.denied),
    };
    const geo = div('geo-body');
    const sites = div('sites-body');
    const probeMap = Object.fromEntries(data.probes.map((probe) => [probe.name, probe]));
    const probes = div('probe-steps', ['allow', 'deny', 'unknown', 'switch'].map((key) => {
      const probe = probeMap[key];
      const verified = Boolean(data.published && (key === 'switch' || probe));
      return div('probe-step', div('probe-result', icon(verified ? 'check' : 'clock'),
        text('strong', key === 'switch' ? t('probe.switch') : probe ? String(probe.status) : '—', key === 'switch' ? '' : 'mono')),
      text('small', key === 'switch' ? t(verified ? 'applied' : 'unverified')
        : data.published && !probe ? t('noProbe') : t('probe.' + key)),
      probe?.country && code(probe.country), verified && text('span', '', 'probe-verified'));
    }));
    const currentKey = mode === 'cn' ? 'geoCN' : mode === 'global' ? 'geoGlobal' : 'geoCustom';
    const choices = [['cn', 'geoCN', 'shield'], ['global', 'geoGlobal', 'regions'], ['custom', 'geoCustom', 'radar']];
    const paint = () => {
      const modes = div('mode-grid', choices.map(([key, label, glyph]) => {
        const node = button('', () => { mode = key; paint(); }, { kind: 'mode-card', title: t(label) });
        node.setAttribute('aria-pressed', key === mode);
        node.append(div('between', div('mode-icon', icon(glyph)), text('span', '', 'radio-mark')),
          text('strong', t(label)), text('span', t(label + 'Hint'), 'mode-hint'));
        return node;
      }));
      const custom = div('countries');
      if (mode === 'custom') {
        const selected = selections[strategy];
        const summary = text('span', '', 'muted');
        const list = element('div', { class: 'country-list', role: 'group', 'aria-label': t('countries') });
        const names = new Intl.DisplayNames([locale()], { type: 'region' });
        const filter = input({ type: 'search', class: 'control', 'aria-label': t('countrySearch'), placeholder: t('countrySearch') });
        const update = () => { summary.textContent = t('countriesSelected', { number: number(selected.size) }); };
        function drawCountries() {
          const query = filter.value.trim().toLowerCase();
          list.replaceChildren(...data.countries.filter((cc) => (cc + ' ' + names.of(cc)).toLowerCase().includes(query)).map((cc) => {
            const field = input({ type: 'checkbox', checked: selected.has(cc), value: cc });
            field.addEventListener('change', () => {
              if (field.checked) selected.add(cc); else selected.delete(cc);
              update();
            });
            return element('label', { class: 'country-option' }, field, code(cc), text('span', names.of(cc)));
          }));
        }
        filter.addEventListener('input', drawCountries);
        custom.append(segments([['allow', 'onlySelected'], ['deny', 'denySelected']], strategy,
          (key) => { strategy = key; paint(); }, t('geoCustom'), 'choice'),
        div('between country-tools', filter, summary), list);
        drawCountries();
        update();
      }
      const submit = button(t('geoApply'), async () => {
        const values = [...selections[strategy]].sort();
        if (mode === 'custom' && !values.length && strategy === 'allow') { notify(t('countriesRequired'), true); return; }
        const method = mode === 'global' || (mode === 'custom' && !values.length) ? 'geo.reset'
          : mode === 'cn' || strategy === 'allow' ? 'geo.allow-only' : 'geo.set-deny';
        const fields = method === 'geo.reset' ? {} : { countries: mode === 'cn' ? ['CN'] : values };
        if (await confirmAction(t('geoConfirm'), t('geoConfirmHint'))) {
          submit.disabled = true;
          try { await operate(method, fields, show); }
          finally { submit.disabled = false; }
        }
      }, { glyph: 'check', kind: 'button primary' });
      geo.replaceChildren(modes, mode === 'custom' ? custom : '', div('panel-actions', submit));
    };
    let stackOptions = {};
    const refreshSites = () => load(sites, () => request('sites'), (result) => {
      stackOptions = result.stacks || {};
      sites.replaceChildren(div('sites-note', text('p', t('sitesHint')), command('include /etc/vpskit-edge/ordinary.conf;')),
        result.items.length ? div('record-list', result.items.map((site) => div('record',
          div('record-title site-host', externalService(site, site.host) || code(site.host),
            site.service && text('small', serviceName(site.service))),
          badge(t('role.' + site.role), site.role === 'admin' ? 'muted' : 'blue'),
          site.role !== 'admin' && div('row-actions',
            button(t('bindService'), () => siteDialog(refreshSites, stackOptions, site), { kind: 'button small' }),
            button(t('remove'), async () => {
              if (await confirmAction(t('removeSource', { source: site.host }))) {
                await operate('site.del', { host: site.host, role: site.role }, refreshSites);
              }
            }, { kind: 'button small', glyph: 'x' }))))) : empty());
    });
    content.replaceChildren(panel('geoPolicy', geo, { glyph: 'regions', accessory: badge(t(currentKey), 'teal') }),
      panel('sites', sites, { glyph: 'network', accessory: button(t('addSite'), () => siteDialog(refreshSites, stackOptions),
        { kind: 'button primary', glyph: 'plus' }) }),
      panel('probes', probes, { glyph: 'traffic', accessory: badge(t(data.published ? 'applied' : 'unverified'), data.published ? 'teal' : 'amber') }));
    paint();
    refreshSites();
  });
  show();
}

function siteDialog(refresh, stacks, site) {
  const { dialog, body } = createDialog(t(site ? 'bindService' : 'addSite'));
  const host = input({ required: true, maxlength: 253, spellcheck: 'false', placeholder: 'status.example.com',
    value: site?.host, readonly: Boolean(site) });
  const knownRole = site && site.role !== 'other';
  const role = labelSelect(['status', 'api', 'sub'].map((key) => [key, t('role.' + key)]), knownRole ? site.role : 'status');
  role.disabled = Boolean(knownRole);
  const stack = labelSelect([['', t('noBinding')], ...Object.entries(stacks).map(([id, service]) =>
    [id, (service === 'cpa' ? t('cpaBinding') : serviceName(service)) + ' (' + id + ')'])], site?.stack || '');
  stack.required = Boolean(site);
  const submit = button(t('save'), null, { type: 'submit', kind: 'button primary wide', glyph: 'check' });
  const error = element('p', { class: 'form-error', role: 'alert' });
  const form = element('form', { class: 'form' }, labelField(t('hosts'), host), labelField(t('role'), role),
    labelField(t(site ? 'bindService' : 'optionalBinding'), stack), error, submit);
  submitForm(form, submit, error, async () => {
    await write('site.add', { host: host.value.trim(), role: role.value, ...(stack.value ? { stack: stack.value } : {}) });
    dialog.close();
    refresh();
    notify(t('saved'));
  });
  body.append(form);
  dialog.showModal();
}

function audit(container) {
  const stacks = div('stack-grid');
  let stackRows = [];
  const stackToggle = button('', () => {
    state.showStoppedStacks = !state.showStoppedStacks;
    paintStacks();
  }, { kind: 'button small' });
  stackToggle.hidden = true;
  function paintStacks() {
    const unknown = stackRows.every((stack) => stack.running === null);
    const running = stackRows.filter((stack) => unknown ? stack.installed : stack.running === true);
    const hidden = stackRows.length - running.length;
    stackToggle.hidden = hidden === 0;
    stackToggle.textContent = state.showStoppedStacks ? t('hideStoppedStacks')
      : t('showStoppedStacks', { count: number(hidden) });
    stackToggle.setAttribute('aria-expanded', state.showStoppedStacks && hidden > 0);
    const visible = state.showStoppedStacks ? stackRows : running;
    stacks.replaceChildren(...(visible.length ? visible.map((stack) => {
      const [label, tone] = stackState(stack);
      return div('stack-card', div('between', div('metric-icon', icon('server')), badge(t(label), tone)),
        text('h3', serviceName(stack.service)), code(stack.id),
        div('between stack-uid', text('span', t('isolation')), stack.uid ? code(stack.uid) : text('small', t('noIsolation'))),
        stack.installed && stack.url && externalService(stack, t('openService')));
    }) : [empty('noRunningStacks', 'server')]));
  }
  const checks = div('checks');
  const coverage = div('check-unit');
  let auditVersion = 0;
  coverage.hidden = true;
  const paintCoverage = (data) => {
    coverage.hidden = !data;
    const { unreadable_npm_files: unreadable = [], ...counts } = data || {};
    const gaps = Object.entries(counts);
    coverage.replaceChildren(div('between', text('strong', t('logCoverage')),
      div('inline', badge(t(gaps.length ? 'warn' : 'pass'), gaps.length ? 'amber' : 'teal'),
        counts.unparsed_npm_lines > 0 && button(t('clearUnparsed'), () =>
          operate('collector.clear_unparsed', {}, refresh), { kind: 'button small' }))),
    ...gaps.map(([key, count]) => div('', text('small', t('collector.' + key, { count: number(count) }),
      'collector-gap'), key === 'unreadable_npm_streams' && unreadable.length > 0 &&
      text('small', t('collectorFiles', { files: unreadable.join(t('fileSeparator')) }), 'collector-files'))));
  };
  const entries = div('audit-log');
  const verified = div('');
  const verify = () => load(verified, () => request('audit'), ({ valid }) => {
    setIssue('audit', valid ? null : 'auditInvalid', null, true);
    verified.replaceChildren(badge(t(valid ? 'auditValid' : 'auditInvalid'), valid ? 'teal' : 'red', valid ? 'check' : 'info'));
  });
  const refresh = () => {
    const version = ++auditVersion;
    const gapsVersion = coverageVersion;
    load(stacks, () => request('stacks'), (data) => {
      observeStacks(data);
      stackRows = data;
      paintStacks();
    });
    load(checks, () => request('compliance'), (data) => {
      checks.replaceChildren(...data.items.map((item) => div('check-unit',
        div('between', div('inline', icon(item.state === 'pass' ? 'check' : 'info', item.state === 'pass' ? 'teal' : 'amber'),
          text('strong', t('check.' + item.id))), badge(t(item.state), item.state === 'pass' ? 'teal' : 'amber')),
        item.detail && text('small', item.detail, 'check-detail'),
        item.id === 'storage' && quotaBlock(item))), coverage);
      if (version === auditVersion) {
        observeCollector(data, gapsVersion);
        paintCoverage(data.collector_gaps);
      }
    });
    load(entries, () => request('audit-log'), (data) => entries.replaceChildren(historyRows(data)));
    verify();
  };
  updateCoverage = (gaps) => {
    if (!gaps) { refresh(); return; }
    auditVersion += 1;
    paintCoverage(gaps);
  };
  const commands = [enrollmentCommand, 'sudo vpskit --shield ssh status', 'sudo vpskit --shield ssh reset-password',
    'sudo vpskit --shield ssh reset-2fa', 'sudo vpskit --shield ssh revoke-sessions', 'sudo vpskit --shield ssh unlock'];
  container.append(titleBlock('audit', button(t('refresh'), refresh, { glyph: 'refresh' })),
    panel('stackMatrix', stacks, { glyph: 'server', hint: 'stackHint', accessory: stackToggle }),
    panel('compliance', checks, { glyph: 'shield' }),
    panel('auditChain', entries, { glyph: 'audit', hint: 'auditRetention', accessory: verified }),
    panel('recoverySSH', div('commands', commands.map(command)), { glyph: 'terminal' }));
  refresh();
}

configureAPI({ askForUnlock: stepDialog, onExpired: expireSession, onWindow: renderWindow });
setInterval(() => {
  renderWindow();
  for (const [element, update] of ttlUpdates) {
    if (element.isConnected) update();
    else ttlUpdates.delete(element);
  }
}, 1000);
window.addEventListener('popstate', render);
async function start() {
  try {
    await request('auth/session', { allowUnauthorized: true });
    startSession();
  } catch {
    await checkEnrollment();
  }
}
void start();
