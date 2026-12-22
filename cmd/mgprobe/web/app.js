'use strict';
// The page asks the program what is going on and shows one of the screens. With #demo-<name> in the address it
// shows that screen from made-up data and asks nothing: this is how the screens are reviewed without a run.
const $ = (id) => document.getElementById(id);
const screens = ['start', 'running', 'done', 'unusable', 'error', 'lost'];
const file = 'Отчёт проверки сети.txt';
const demos = {
  start: { state: 'idle' },
  found: { state: 'idle', found: { tools: ['winws', 'amneziavpn'], tunnel: true } },
  running: { state: 'running', stage: 'tls', done: 212, total: 520, elapsed_s: 118, limit_s: 335, text: 'www.youtube.com: способ split1, лицо chrome: открылось' },
  done: { state: 'done', where: 'beside' },
  temp: { state: 'done', where: 'temp' },
  home: { state: 'done', where: 'home' },
  slept: { state: 'done', where: 'beside', found: { slept: true } },
  netlost: { state: 'done', where: 'beside', found: { lost_at_s: 96, mobile: true } },
  nocontrol: { state: 'done', where: 'beside', found: { no_control: true } },
  unusable: { state: 'done', where: 'beside', found: { tools: ['winws'], driver: true } },
  error: { state: 'error', error: 'runtime error: index out of range [3] with length 3' },
  lost: null,
  already: { state: 'running', stage: 'dns', done: 30, total: 520, elapsed_s: 9, limit_s: 335, text: 'DNS discord.com: адреса из DoH' },
};
const demo = location.hash.startsWith('#demo-') ? location.hash.slice(6) : '';
let shown = '', misses = 0, timer = 0, place = '';

function show(name) {
  if (name === shown) return;
  if (name === 'lost' && place === 'temp') { // started from inside the archive: nothing lies beside the program
    $('gone').textContent = 'Страница больше не видит программу. Похоже, она запущена прямо из архива, и найти отчёт будет непросто. Распакуйте архив целиком и запустите проверку ещё раз.';
  }
  shown = name;
  for (const s of screens) $('s-' + s).hidden = s !== name;
  const h = $('s-' + name).querySelector('h1');
  h.tabIndex = -1;
  h.focus({ preventScroll: true });
  scrollTo(0, 0);
}

// plural picks the Russian form for a count: 1 минута, 2 минуты, 5 минут.
function plural(n, one, few, many) {
  const d = n % 10, h = n % 100;
  return n + ' ' + (d === 1 && h !== 11 ? one : d >= 2 && d <= 4 && (h < 12 || h > 14) ? few : many);
}

function foundText(f) {
  const parts = [];
  if (f.tools && f.tools.length) parts.push('запущено: ' + f.tools.join(', '));
  if (f.tunnel) parts.push('интернет идёт через VPN');
  if (f.driver) parts.push('работает драйвер WinDivert, его держит программа обхода');
  return parts.join('; ');
}

// unusableTexts says why a finished run does not count and what to do about it.
function unusableTexts(f) {
  if (f.slept) return ['Во время проверки компьютер засыпал.', 'Не закрывайте крышку ноутбука и запустите проверку ещё раз.'];
  if (f.lost_at_s) {
    if (f.mobile) {
      return ['Сеть перестала отвечать на ' + f.lost_at_s + '-й секунде. Возможно, оператор ограничил связь из-за проверки.',
        'Не повторяйте её сегодня: сохраните этот отчёт и отправьте.'];
    }
    return ['Во время проверки пропал интернет: сеть перестала отвечать на ' + f.lost_at_s + '-й секунде.',
      'Убедитесь, что интернет работает, и повторите.'];
  }
  if (f.no_control) {
    return ['Не открылся ни один из обычных сайтов: Википедия, Microsoft и Яндекс.',
      'Похоже, нет интернета или он идёт только через прокси. Проверьте подключение и запустите проверку ещё раз.'];
  }
  return ['Во время проверки ' + foundText(f) + '.',
    'Отчёт показывает работу этих программ, а не вашу сеть. Выключите их и запустите проверку ещё раз.'];
}

const stages = { env: 'Смотрим, не мешает ли что-то проверке', dns: 'Узнаём адреса сайтов', speed: 'Измеряем скорость загрузки' };

function render(st) {
  if (st.where) place = st.where;
  $('ver').textContent = st.version ? 'Версия ' + st.version + '.' : '';
  if (st.state === 'idle') {
    const f = st.found;
    $('found').hidden = !f;
    $('clean').hidden = !!f;
    $('anyway').hidden = !f;
    $('start').textContent = f ? 'Всё выключено, проверить' : 'Начать проверку';
    if (f) $('found-text').textContent = 'Сейчас ' + foundText(f) + '. Закройте эти программы и отключите VPN.';
    show('start');
  } else if (st.state === 'running') {
    const pct = st.total ? Math.floor(st.done * 100 / st.total) : 0;
    $('stage').textContent = stages[st.stage] || 'Пробуем открыть сервисы разными способами';
    $('bar').firstElementChild.style.width = pct + '%';
    $('bar').setAttribute('aria-valuenow', pct);
    $('line').textContent = st.text || '';
    $('passed').textContent = 'прошло ' + Math.floor(st.elapsed_s / 60) + ':' + String(st.elapsed_s % 60).padStart(2, '0');
    // What is left, from the pace so far; never more than the limit the program keeps to. Early on the pace says
    // nothing yet.
    let left = 'Обычно это от 1 до 7 минут';
    if (pct >= 10 && st.elapsed_s >= 20) {
      const s = Math.min(st.elapsed_s * (st.total - st.done) / st.done, st.limit_s - st.elapsed_s);
      left = s < 50 ? 'Осталось меньше минуты' : 'Осталось примерно ' + plural(Math.round(s / 60), 'минута', 'минуты', 'минут');
    }
    $('left').textContent = left;
    show('running');
  } else if (st.state === 'done' && st.found) {
    [$('why').textContent, $('fix').textContent] = unusableTexts(st.found);
    // After a mobile line went away there is nothing to repeat today: only the report to save.
    const once = Boolean(st.found.lost_at_s && st.found.mobile);
    $('fix-title').textContent = once ? 'Сохраните отчёт и отправьте' : 'Исправьте и повторите';
    $('retry').hidden = once;
    $('asis').className = once ? 'go' : 'soft';
    show('unusable');
  } else if (st.state === 'done') {
    const name = 'Файл «' + (st.file || file) + '»';
    $('done-title').textContent = st.where ? 'Готово, отчёт сохранён' : 'Проверка закончена';
    $('where').textContent = st.where === 'beside' ? name + ' лежит в папке рядом с программой. Тот же файл можно сохранить кнопкой ниже.'
      : st.where === 'home' ? name + ' лежит в вашей домашней папке (в Finder нажмите Shift+Command+H). Тот же файл можно сохранить кнопкой ниже.'
      : st.where === 'temp' ? 'Файл записан во временную папку, найти его там непросто. Сохраните его кнопкой ниже.'
      : 'Записать файл рядом с программой не получилось. Сохраните его кнопкой ниже.';
    show('done');
  } else {
    $('error').textContent = st.error || '';
    show('error');
  }
}

async function poll() {
  clearTimeout(timer);
  let st;
  try {
    const r = await fetch('api/state', { cache: 'no-store' });
    if (!r.ok) throw new Error(r.status);
    st = await r.json();
    misses = 0;
  } catch (e) {
    if (++misses >= 3) return show('lost'); // the program is gone: nothing more to ask
    timer = setTimeout(poll, 1000);
    return;
  }
  render(st);
  timer = setTimeout(poll, st.state === 'running' ? 1000 : 5000);
  return st;
}

async function start(force) {
  if (!force) {
    const st = await poll();
    if (st && st.state === 'idle' && st.found) { // still there: the warning stays, now up to date, and says so
      $('found').classList.remove('nudge');
      void $('found').offsetWidth;
      $('found').classList.add('nudge');
      $('found').scrollIntoView({ block: 'center' });
    }
    if (!st || st.state !== 'idle' || st.found) return;
  }
  const link = document.querySelector('input[name=link]:checked');
  const filter = document.querySelector('input[name=filter]:checked');
  await fetch('api/start', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ provider: $('provider').value, city: $('city').value, link: link ? link.value : '', filter: filter ? filter.value : '' }),
  }).catch(() => {});
  poll(); // a refusal means a run is already on: the page shows it
}

async function again() {
  await fetch('api/again', { method: 'POST' }).catch(() => {});
  poll();
}

async function copy() {
  const b = $('copy');
  try {
    const text = await (await fetch('api/report')).text();
    try {
      await navigator.clipboard.writeText(text);
    } catch (e) { // an old browser: the selection way
      const t = document.createElement('textarea');
      t.value = text;
      document.body.append(t);
      t.select();
      const ok = document.execCommand('copy');
      t.remove();
      if (!ok) throw e;
    }
    b.textContent = 'Скопировано';
  } catch (e) {
    b.textContent = 'Не получилось, сохраните файл';
  }
  setTimeout(() => { b.textContent = 'Скопировать текст'; }, 2500);
}

$('already').hidden = location.hash !== '#already' && demo !== 'already';
if (demo) {
  if (demos[demo]) render(Object.assign({ version: '8', limit_s: 405 }, demos[demo]));
  else show('lost');
} else {
  $('form').addEventListener('submit', (e) => { e.preventDefault(); start(false); });
  $('anyway').addEventListener('click', () => start(true));
  $('copy').addEventListener('click', copy);
  for (const b of document.querySelectorAll('.again')) b.addEventListener('click', again);
  addEventListener('pagehide', () => navigator.sendBeacon('api/bye'));
  document.addEventListener('visibilitychange', () => { if (!document.hidden && shown !== 'lost') poll(); });
  poll();
}
