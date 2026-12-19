import {useEffect, useMemo, useRef, useState, FormEvent} from 'react';
import {createRoot} from 'react-dom/client';
import qrcode from 'qrcode-generator';
import {Links, Monitor, Pages, Scope, titles} from './monitor';

type Computer = {hostid: string; name: string; host: string; view: boolean; control: boolean; kind: 'computer' | 'mobile'};
type Enrollment = {payload: string; expires: number};
type Account = {username: string; computers: Computer[]; pages: Pages; expires: number};
type Mode = 'view' | 'control';
type Target = {pc: Computer; mode: Mode};
type RFB = EventTarget & {
  viewOnly: boolean; scaleViewport: boolean; disconnect(): void; focus(): void;
  sendCredentials(value: {password: string}): void;
};

async function request<T>(action: string, data: object = {}, signal?: AbortSignal): Promise<T> {
  const result = await fetch('/api/' + action, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data), signal
  });
  if (!result.ok) throw new Error(result.status === 401
    ? (action === 'login' ? 'Проверьте логин и пароль. Вход с LDAP, SSO и MFA портал не поддерживает.' : 'Сеанс завершён. Войдите снова.')
    : result.status === 403 ? 'Нет доступа. Проверьте права роли.'
    : result.status === 429 ? 'Слишком много попыток. Подождите 30 секунд.'
    : result.status === 503 && action === 'monitor' ? 'История ClickHouse недоступна. Проверьте подключение и права чтения.'
    : 'Сервис недоступен. Проверьте подключение к базе данных Zabbix.');
  return result.status === 204 ? undefined as T : result.json();
}

function Desktop({target, close}: {target: Target; close: () => void}) {
  const screen = useRef<HTMLDivElement>(null);
  const remote = useRef<RFB | null>(null);
  const [status, setStatus] = useState('Подключение…');
  const [password, setPassword] = useState(false);
  const [connected, setConnected] = useState(false);
  const {pc, mode} = target;
  useEffect(() => {
    const controller = new AbortController();
    const {signal} = controller;
    async function open() {
      const library = '/novnc/core/rfb.js';
      const {default: Client} = await import(library);
      const {token} = await request<{token: string}>('connect', {hostid: pc.hostid, mode}, signal);
      if (signal.aborted) return;
      const rfb: RFB = new Client(screen.current, 'wss://' + location.host + '/rdgw/ws',
        {wsProtocols: ['binary', 'zabbix.' + token]});
      remote.current = rfb;
      rfb.viewOnly = mode === 'view';
      rfb.scaleViewport = true;
      let failure = '';
      rfb.addEventListener('connect', () => {
        setConnected(true);
        setStatus('Подключено');
        if (!rfb.viewOnly) rfb.focus();
      }, {signal});
      rfb.addEventListener('credentialsrequired', event => {
        const types = (event as CustomEvent).detail.types;
        if (types.length === 1 && types[0] === 'password') setPassword(true);
        else {
          failure = 'Сервер запросил неподдерживаемый способ входа.';
          rfb.disconnect();
        }
      }, {signal});
      rfb.addEventListener('securityfailure', () => { failure = 'Ошибка авторизации VNC.'; }, {signal});
      rfb.addEventListener('disconnect', () => {
        remote.current = null;
        setConnected(false);
        setPassword(false);
        setStatus(failure || (pc.kind === 'mobile'
          ? 'Соединение закрыто. Запустите сеанс в приложении на телефоне и подтвердите его на экране.'
          : 'Соединение закрыто. Проверьте агент и подтверждение на компьютере.'));
      }, {signal});
    }
    open().catch(error => {
      if (!signal.aborted) setStatus(error instanceof TypeError ? 'Не удалось загрузить клиент VNC.' : error.message);
    });
    return () => { controller.abort(); remote.current?.disconnect(); remote.current = null; };
  }, [pc, mode]);

  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const field = e.currentTarget.elements.namedItem('password') as HTMLInputElement;
    remote.current?.sendCredentials({password: field.value});
    field.value = '';
    setPassword(false);
  }
  return <section className="desktop">
    <header><strong>{pc.name || pc.host}</strong><span>{mode === 'view' ? 'Просмотр' : 'Управление'}</span>
      <button onClick={close}>Завершить сеанс</button></header>
    <div className="screen" ref={screen}/>
    {!connected && <p role="status">{status}</p>}
    {password && <form className="card overlay" onSubmit={submit}>
      <label>Пароль VNC<input name="password" type="password" autoComplete="off" autoFocus required/></label>
      <button className="primary">Подключиться</button><button type="button" onClick={close}>Отмена</button>
    </form>}
  </section>;
}

// QR code of the enrollment link, drawn as SVG (no external requests; the link holds a one-time token).
function Qr({text}: {text: string}) {
  // Built once per payload (the dialog re-renders every second); an oversized payload must not blank the page.
  const path = useMemo(() => {
    try {
      const code = qrcode(0, 'L');
      code.addData(text, 'Byte');
      code.make();
      const n = code.getModuleCount();
      const cells: string[] = [];
      for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (code.isDark(y, x)) cells.push(`M${x + 4} ${y + 4}h1v1h-1z`);
      return {n, d: cells.join('')};
    } catch {
      return null;
    }
  }, [text]);
  if (!path) return <p role="alert">Не удалось построить QR-код: данные регистрации слишком длинные.</p>;
  return <svg role="img" aria-label="QR-код регистрации устройства" viewBox={`0 0 ${path.n + 8} ${path.n + 8}`} width="260" height="260"
    shapeRendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path d={path.d} fill="#000"/></svg>;
}

function Enroll({pc, close}: {pc: Computer; close: () => void}) {
  const [data, setData] = useState<Enrollment | null>(null);
  const [error, setError] = useState('');
  const [left, setLeft] = useState(0);
  // null: not chosen yet. A replacement revokes the key of the phone enrolled on this host.
  const [replace, setReplace] = useState<boolean | null>(null);
  useEffect(() => {
    if (replace === null) return;
    const controller = new AbortController();
    request<Enrollment>('mobile/enroll', {hostid: pc.hostid, replace}, controller.signal)
      .then(setData, e => { if (!controller.signal.aborted) setError((e as Error).message); });
    return () => controller.abort();
  }, [pc, replace]);
  useEffect(() => {
    if (!data) return;
    const tick = () => setLeft(Math.max(0, data.expires * 1000 - Date.now()));
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [data]);
  const expired = !!data && left <= 0;
  return <section className="card overlay" aria-label="Регистрация устройства">
    <h1>Регистрация: {pc.name || pc.host}</h1>
    {error && <p role="alert">{error}</p>}
    {replace === null && <>
      <p>Если на этом хосте уже зарегистрирован телефон, новый код не сработает — выберите замену.
        При замене старый телефон сразу отключается и больше не сможет подключиться.</p>
      <button className="primary" onClick={() => setReplace(false)}>Новый телефон</button>
      <button onClick={() => setReplace(true)}>Заменить телефон</button>
    </>}
    {replace !== null && !data && !error && <p role="status">Создаём код…</p>}
    {replace && data && <p role="alert">Код замены: после сканирования прежний телефон будет отключён.</p>}
    {data && !expired && <>
      <Qr text={data.payload}/>
      <small>Отсканируйте камерой телефона с установленным приложением. Код одноразовый, действует ещё
        {' '}{Math.floor(left / 60000)}:{String(Math.floor(left / 1000) % 60).padStart(2, '0')}. Не передавайте его другим.</small>
    </>}
    {expired && <p role="alert">Код истёк. Закройте окно и создайте новый.</p>}
    <button onClick={close}>Закрыть</button>
  </section>;
}

function App() {
  const [account, setAccount] = useState<Account | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [target, setTarget] = useState<Target | null>(null);
  const [enrolling, setEnrolling] = useState<Computer | null>(null);
  const [scope, open] = useState<Scope>({page:'computers'});
  async function load(login?: object, initial = false) {
    setBusy(true); setError('');
    try {
      if (login) {
        open({page:'computers'});
        setQuery('');
        await request('login', login);
      }
      const data = await request<Account>('computers');
      setAccount(data);
      if ((initial || login) && !data.computers.length) {
        if (data.pages['monitoring.hosts']) open({page:'hosts'});
        else if (data.pages['monitoring.problems']) open({page:'problems'});
      }
    } catch (e) {
      setAccount(null);
      if (!initial) setError((e as Error).message);
    } finally { setBusy(false); }
  }
  useEffect(() => { void load(undefined, true); }, []);
  useEffect(() => {
    if (!account) return;
    const timeout = setTimeout(() => {
      setTarget(null); setEnrolling(null); setAccount(null); setError('Сеанс завершён. Войдите снова.');
    }, Math.min(1800000, Math.max(0, account.expires * 1000 - Date.now())));
    return () => clearTimeout(timeout);
  }, [account]);
  async function logout() {
    setTarget(null); setEnrolling(null); setAccount(null); setBusy(true); setQuery('');
    try { await request('logout'); }
    catch { setError('Сервер не подтвердил выход. Закройте браузер.'); }
    finally { setBusy(false); }
  }
  function login(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.currentTarget));
    e.currentTarget.reset();
    void load(data);
  }
  const visible = account?.computers.filter(pc =>
    (pc.name + ' ' + pc.host).toLowerCase().includes(query.trim().toLowerCase())) || [];
  if (target) return <Desktop target={target} close={() => setTarget(null)}/>;
  return <>
    <header><b>Zabbix</b><span>Мониторинг и доступ</span>
      {account && <><span className="user">{account.username}</span><button disabled={busy} onClick={logout}>Выйти</button></>}
    </header>
    {!account ? <form className="card" onSubmit={login}>
      <h1>Вход в Zabbix</h1>
      <label>Имя пользователя<input name="username" autoComplete="username" required/></label>
      <label>Пароль<input name="password" type="password" autoComplete="current-password" required/></label>
      {error && <p role="alert">{error}</p>}
      <button className="primary" disabled={busy}>{busy ? 'Проверяем…' : 'Войти'}</button>
      <small>Для MFA и единого входа откройте основной интерфейс Zabbix.</small>
    </form> : <>
      <nav aria-label="Разделы">
        {(['computers','hosts','problems','events'] as const).map(page =>
          (page === 'computers' || account.pages[page === 'hosts' ? 'monitoring.hosts' : 'monitoring.problems']) &&
          <button key={page} disabled={busy} aria-current={page === scope.page ? 'page' : undefined}
            onClick={() => open({page})}>{titles[page]}</button>)}
      </nav>
      {scope.page !== 'computers' ? <Monitor key={scope.page + (scope.host?.hostid || '')}
        pages={account.pages} scope={scope} open={open} request={request}/> : <section className="list">
      <h1>Компьютеры и устройства <small>{visible.length}</small></h1>
      <div className="toolbar"><input type="search" aria-label="Поиск" placeholder="Поиск по имени или хосту"
        value={query} onChange={e => setQuery(e.target.value)}/>
        <button disabled={busy} onClick={() => load()}>Обновить</button></div>
      {!visible.length && <p>{query ? 'Совпадений нет.' : 'Нет доступных устройств. Проверьте тег device=computer или device=mobile и права роли.'}</p>}
      {visible.map(pc => <article key={pc.hostid}><div><strong>{pc.name || pc.host}</strong><small>{pc.host}{pc.kind === 'mobile' && ' · Android'}</small></div>
        {!busy && <Links host={{hostid:pc.hostid, name:pc.name || pc.host}} pages={account.pages} open={open}/>}
        {pc.kind === 'mobile' && pc.control && <button disabled={busy} onClick={() => setEnrolling(pc)}>Зарегистрировать</button>}
        {pc.view && <button disabled={busy} onClick={() => setTarget({pc, mode:'view'})}>Просмотр</button>}
        {pc.control && <button disabled={busy} className="primary" onClick={() => setTarget({pc, mode:'control'})}>Управление</button>}
      </article>)}
    </section>}
    {enrolling && <Enroll pc={enrolling} close={() => setEnrolling(null)}/>}</>}
  </>;
}

createRoot(document.getElementById('root')!).render(<App/>);
