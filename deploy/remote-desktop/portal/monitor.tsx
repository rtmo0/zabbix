import {useEffect, useState} from 'react';

export type Page = 'computers' | 'hosts' | 'problems' | 'events' | 'latest';
export type Scope = {page: Page; host?: {hostid: string; name: string}};
export type Pages = Record<string, boolean>;
export const titles = {computers:'Устройства', hosts:'Хосты', problems:'Проблемы', events:'События', latest:'Последние данные'};
type Host = {hostid: string; name: string; host: string; status: string; maintenance_status: string;
  active_available: string; interfaces: {type: string; available: string}[]};
type Item = {itemid: string; name: string; name_resolved: string; lastclock: string; lastvalue: string; units: string; state: string};
type Incident = {eventid: string; name: string; severity: string; acknowledged: string; suppressed?: string;
  clock: string; value?: string; hosts?: {name: string}[]};
type Result = {rows: (Host | Incident | Item)[]; more: boolean; updated: number; source: string};
const levels = ['Без классификации','Информация','Предупреждение','Средняя','Высокая','Чрезвычайная'];
const available = ['Нет данных','Доступен','Недоступен','Частично'];
const kinds = ['','ZBX','SNMP','IPMI','JMX'];
const date = (seconds: string | number) => Number(seconds) ? new Date(Number(seconds)*1000).toLocaleString('ru-RU') : 'Нет данных';

export function Links({host, pages, open}: {host: Scope['host']; pages: Pages; open: (s: Scope) => void}) {
  return <>
    {pages['monitoring.latest_data'] && <button onClick={() => open({page:'latest',host})}>Метрики</button>}
    {pages['monitoring.problems'] && <button onClick={() => open({page:'problems',host})}>Проблемы</button>}
  </>;
}

export function Monitor({scope, pages, open, request}: {
  scope: Scope; pages: Pages; open: (s: Scope) => void;
  request: <T>(action: string, data: object, signal?: AbortSignal) => Promise<T>
}) {
  const {page,host} = scope;
  const [query, setQuery] = useState('');
  const [hours, setHours] = useState(24);
  const [refresh, setRefresh] = useState(0);
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    const controller = new AbortController();
    const {signal} = controller;
    let timer: number;
    async function load() {
      setLoading(true);
      try {
        const data = await request<Result>('monitor', {page, hostid:host?.hostid, search:query.trim(), hours}, signal);
        if (!signal.aborted) { setResult(data); setError(''); }
      } catch (e) {
        if (!signal.aborted) { setError((e as Error).message); setResult(null); }
      } finally {
        if (!signal.aborted) {
          setLoading(false);
          timer = window.setTimeout(load, 60000);
        }
      }
    }
    setResult(null);
    setError('');
    setLoading(true);
    timer = window.setTimeout(load, query ? 300 : 0);
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [page, host?.hostid, query, hours, refresh, request]);
  return <section className="list">
    <h1>{titles[page]} {host && <small> / {host.name}</small>}</h1>
    {host && <div className="scope">
      {pages['monitoring.hosts'] && <button onClick={() => open({page:'hosts'})}>Все хосты</button>}
      {pages['monitoring.latest_data'] && page !== 'latest' && <button onClick={() => open({page:'latest',host})}>Метрики</button>}
      {pages['monitoring.problems'] && page !== 'problems' && <button onClick={() => open({page:'problems',host})}>Проблемы хоста</button>}
      {pages['monitoring.problems'] && page !== 'events' && <button onClick={() => open({page:'events',host})}>События хоста</button>}
    </div>}
    <div className="toolbar">
      <input type="search" aria-label="Поиск по названию" placeholder="Поиск по названию"
        value={query} maxLength={100} onChange={e => setQuery(e.target.value)}/>
      {page === 'events' && <select aria-label="Период" value={hours} onChange={e => setHours(Number(e.target.value))}>
        <option value="1">За час</option><option value="24">За сутки</option><option value="168">За неделю</option>
      </select>}
      <button disabled={loading} onClick={() => setRefresh(n => n+1)}>Обновить</button>
    </div>
    {error && <p role="alert">{error}</p>}
    <small role="status">{loading ? 'Загрузка…' : result && (result.source + ' · ' + date(result.updated) + ' · Обновление каждую минуту')}</small>
    {result?.more && <p>Показаны первые 100 записей. Уточните поиск.</p>}
    {result?.rows.length === 0 && <p>{query ? 'Совпадений нет.' : page === 'problems' ? 'Активных проблем нет.' : 'Нет доступных данных.'}</p>}
    {result?.rows.map(row => {
      if ('hostid' in row) {
        const enabled = Number(row.status) === 0;
        return <article key={row.hostid}>
          <div><strong>{row.name}</strong><small>{row.host}</small>
            <small>{enabled ? 'Мониторинг включён' : 'Мониторинг выключен'}{Number(row.maintenance_status) === 1 && ' · Обслуживание'}</small>
            {enabled && <small>Активный агент · {available[Number(row.active_available)] || 'Нет данных'}</small>}
            {enabled && row.interfaces?.map((iface,i) => <small key={i}>{kinds[Number(iface.type)] || 'Интерфейс'} · {available[Number(iface.available)] || 'Нет данных'}</small>)}
          </div>
          <Links host={{hostid:row.hostid, name:row.name}} pages={pages} open={open}/>
        </article>;
      }
      if ('itemid' in row) return <article key={row.itemid}>
        <div><strong>{row.name_resolved || row.name}</strong><small>{date(row.lastclock)}</small></div>
        <span>{Number(row.state) === 1 ? 'Не поддерживается' : Number(row.lastclock) ? row.lastvalue + ' ' + row.units : '—'}</span>
      </article>;
      const recovered = page === 'events' && Number(row.value) === 0;
      return <article key={row.eventid}>
        <div><strong>{row.name}</strong><small>{row.hosts?.map(h => h.name).join(', ')}</small>
          <small>{date(row.clock)} · #{row.eventid}
            {Number(row.acknowledged) === 1 && ' · Подтверждено'}{Number(row.suppressed) === 1 && ' · Подавлено'}</small>
        </div>
        <span className={'level ' + (recovered ? 'ok' : 's'+row.severity)}>
          {recovered ? 'Восстановление' : levels[Number(row.severity)] || 'Проблема'}
        </span>
      </article>;
    })}
  </section>;
}
