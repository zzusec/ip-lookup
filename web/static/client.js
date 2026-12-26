'use strict';

// Loaded only on the client tab. Keep browser observations scoped to this view.
(() => {
  const unknown = '未提供';
  const yes = v => v == null ? unknown : v ? '是' : '否';
  const unit = (v, suffix) => Number.isFinite(v) ? +v.toFixed(2) + ' ' + suffix : unknown;
  const ms = n => unit(n, 'ms');
  const combine = (...parts) => parts.filter(Boolean).join(' · ') || unknown;
  const dimensions = v => v ? Math.round(v.width) + ' × ' + Math.round(v.height) : unknown;
  const read = fn => { try { return fn(); } catch { return undefined; } };
  const media = q => read(() => matchMedia(q).matches);
  const note = text => h('p', {class: 'mut client-note'}, text);
  const button = (text, action, attrs = {}) => h('button', {type: 'button', class: 'btn', onclick: action, ...attrs}, text);

  function receipt(title, rp) {
    const d = rp?.info;
    if (!d) return card(title, note('无入口明细。'));
    return card(title, kv([
      ['浏览器声明', combine(d.browser, d.app)], ['系统声明', combine(d.os, d.device)],
      ['品牌提示', d.browser_hints || unknown], ['平台提示', d.platform || unknown], ['偏好移动体验', yes(d.mobile)],
      [d.source === 'proxy' ? '反代入口' : '本站直连', combine(d.http, d.tls, d.alpn)],
      ['后端收到', rp.proto || unknown], ['加密套件', d.cipher],
      ['TLS 会话恢复', d.tls && yes(d.resumed)], ['连接复用', yes(d.reused)],
      ['TCP 往返估计', d.tcp_rtt_us && ms(d.tcp_rtt_us / 1000)],
      ['RTT 变化估计', d.tcp_rttvar_us && ms(d.tcp_rttvar_us / 1000)],
      ['请求上下文', combine(d.site, d.mode, d.dest, d.activated && '用户激活', d.purpose)],
      ['首选语言', d.language || unknown], ['接受压缩', d.encoding || unknown],
      ['隐私与省流', combine(d.gpc && 'GPC', d.save_data && '省流模式')],
    ]), d.source === 'proxy' && note('反代入口与后端是不同连接。若有 CDN，入口可能只观察到 CDN 回源。'));
  }

  function environment() {
    const hints = navigator.userAgentData;
    const fmt = read(() => Intl.DateTimeFormat(undefined, {hour: 'numeric'}).resolvedOptions()) || {};
    const conn = navigator.connection;
    const timing = read(() => performance.getEntriesByType('navigation')[0]);
    const phase = (end, start) => timing?.[start] > 0 && timing[end] > timing[start]
      ? ms(timing[end] - timing[start]) : '未分离';
    const prefs = [
      ['prefers-color-scheme: dark', '深色'], ['prefers-reduced-motion: reduce', '减少动效'],
      ['forced-colors: active', '强制颜色'], ['display-mode: standalone', '独立窗口'],
    ].filter(([q]) => media('(' + q + ')')).map(([,name]) => name);
    return {
      '设备与视口': [
        ['系统平台', hints?.platform || navigator.platform || unknown],
        ['浏览器品牌', hints?.brands?.filter(b => !/^not/i.test(b.brand)).map(b => b.brand + ' ' + b.version).join(' / ') || unknown],
        ['逻辑并发数', unit(navigator.hardwareConcurrency, '线程')], ['内存档位', unit(navigator.deviceMemory, 'GiB')],
        ['屏幕尺寸', dimensions(screen)], ['布局视口', innerWidth + ' × ' + innerHeight],
        ['可见区域', dimensions(window.visualViewport)], ['像素比', unit(devicePixelRatio, '×')],
        ['方向', screen.orientation?.type || unknown], ['触点上限', unit(navigator.maxTouchPoints, '个')],
        ['输入能力', combine(media('(any-pointer: coarse)') && '粗指针', media('(any-pointer: fine)') && '精细指针', media('(any-hover: hover)') && '支持悬停')],
        ['显示偏好', prefs.join(' · ') || '默认 / 未提供'],
      ],
      '网络与浏览器能力': [
        ['浏览器在线标记', yes(navigator.onLine)], ['网络体验等级', conn?.effectiveType || unknown],
        ['估算延迟', ms(conn?.rtt)], ['估算下行', unit(conn?.downlink, 'Mbps')], ['省流', yes(conn?.saveData)],
        ['安全上下文', yes(window.isSecureContext)], ['跨源隔离', yes(window.crossOriginIsolated)],
        ['Cookie 标记', yes(navigator.cookieEnabled)], ['WebRTC 接口', yes(!!window.RTCPeerConnection)],
        ['图形接口', combine(window.WebGLRenderingContext && 'WebGL', window.WebGL2RenderingContext && 'WebGL 2', navigator.gpu && 'WebGPU')],
        ['页面控制器', read(() => navigator.serviceWorker && yes(!!navigator.serviceWorker.controller)) ?? unknown],
      ],
      '浏览器导航与传输': [
        ['导航协议', timing?.nextHopProtocol || unknown], ['导航类型', timing?.type || unknown],
        ['DNS', phase('domainLookupEnd', 'domainLookupStart')], ['建连（含 TLS）', phase('connectEnd', 'connectStart')],
        ['TLS', phase('connectEnd', 'secureConnectionStart')],
        ['请求至首字节', phase('responseStart', 'requestStart')], ['正文传输', phase('responseEnd', 'responseStart')],
        ['页面就绪', timing?.domContentLoadedEventEnd ? ms(timing.domContentLoadedEventEnd) : unknown],
        ['传输大小', timing?.transferSize ? unit(timing.transferSize, 'B') : unknown],
        ['编码 / 解码正文', combine(unit(timing?.encodedBodySize, 'B'), unit(timing?.decodedBodySize, 'B'))],
      ],
      '语言与时间': [
        ['语言偏好', navigator.languages?.join(' · ') || navigator.language || unknown],
        ['地区格式', fmt.locale || unknown], ['本机时区', fmt.timeZone || unknown],
        ['当前偏移', unit(-new Date().getTimezoneOffset(), '分钟（相对 UTC）')],
        ['时制', fmt.hourCycle || unknown], ['日历', fmt.calendar || unknown], ['数字系统', fmt.numberingSystem || unknown],
      ],
    };
  }

  async function writeTest() {
    const key = 'ip-check-' + crypto.getRandomValues(new Uint32Array(3)).join('-');
    const result = ['localStorage','sessionStorage'].map(name => [name, read(() => {
      const store = window[name];
      try { store.setItem(key, '1'); return yes(store.getItem(key) === '1'); }
      finally { store.removeItem(key); }
    }) || '不可用']);
    const idb = await new Promise(resolve => {
      if (!window.indexedDB) return resolve(unknown);
      const req = indexedDB.open(key, 1);
      req.onerror = () => resolve('不可用');
      req.onsuccess = () => {
        req.result.close();
        const del = indexedDB.deleteDatabase(key);
        del.onsuccess = () => resolve('可用');
        del.onerror = () => resolve('清理失败');
      };
    });
    return [...result, ['IndexedDB', idb]];
  }

  async function measureSite(signal) {
    const samples = [], ips = new Set();
    for (let i = 0; i < 5 && !signal.aborted; i++) {
      const start = performance.now();
      try {
        const reply = await timed(2500, s => getJSON('/api/ip', s), signal);
        if (signal.aborted) return [];
        if (!normIP(reply.ip)) continue;
        ips.add(reply.ip);
        samples.push(performance.now() - start);
      } catch { /* show completed samples even after partial failure */ }
    }
    samples.sort((a, b) => a - b);
    const n = samples.length, mid = Math.floor(n/2);
    return [['请求成功', n + ' / 5'], ['中位耗时', n ? ms((samples[mid] + samples[n-1-mid])/2) : unknown],
      ['最大耗时差', n > 1 ? ms(samples[n - 1] - samples[0]) : unknown],
      ['本站出口', [...ips].join(' · ') || unknown]];
  }

  function locationDifference(geo) {
    return new Promise(resolve => navigator.geolocation.getCurrentPosition(({coords}) => {
      const rad = x => x * Math.PI / 180;
      const a = Math.sin(rad(coords.latitude - geo.lat) / 2) ** 2 +
        Math.cos(rad(geo.lat)) * Math.cos(rad(coords.latitude)) * Math.sin(rad(coords.longitude - geo.lon) / 2) ** 2;
      const km = 12742 * Math.asin(Math.min(1, Math.sqrt(a)));
      resolve([['与本人出口定位相距', km < 50 ? '50 km 以内' : km < 500 ? '50–500 km' : '超过 500 km'],
        ['设备误差半径', unit(Math.ceil(coords.accuracy), 'm')], ['IP 库精度半径', unit(geo.accuracy_km, 'km')]]);
    }, e => resolve([['设备定位', e.code === 1 ? '未获授权' : e.code === 3 ? '请求超时' : '不可用']]),
    {maximumAge: 0, timeout: 10000, enableHighAccuracy: false}));
  }

  window.renderClient = (signal, last, times) => {
    const navigation = read(() => JSON.parse(document.body.dataset.navigation));
    const current = last?.traffic?.request_probe;
    const env = environment();
    const action = (name, fn) => {
      const result = h('div', {'aria-live': 'polite'});
      const btn = button(name, async () => {
        btn.disabled = true;
        result.replaceChildren(spinner());
        try {
          const content = await fn();
          if (!signal.aborted) result.replaceChildren(Array.isArray(content) ? kv(content) : content);
        } catch (err) {
          if (!signal.aborted) result.replaceChildren(note(err.name === 'SecurityError' ? '受浏览器策略限制' : errText(err)));
        } finally { btn.disabled = false; }
      });
      return h('div', {class: 'client-action'}, btn, result);
    };

    const rows = Object.entries(times).map(([k,t]) => [k === 'fast' ? '快速查询' : '完整查询',
      '浏览器 ' + ms(t.total) + ' · 服务端 ' + ms(t.server)]);
    const geo = current && last?.geo;
    const bits = navigator.userAgentData;
    const extra = card('可选自查',
      note('以下项目仅在点击后运行。存储测试只写入临时测试项并清除。'),
      action('刷新本站握手（不回探 443）', async () => {
        const reply = await timed(5000, s => getJSON('/api/probe?tls=0', s), signal);
        return receipt('新请求 · ' + fmtTime(reply.queried_at), reply.request_probe);
      }),
      action('测量本站稳定性（5 次请求）', () => measureSite(signal)),
      action('测试本站存储', writeTest),
      bits?.getHighEntropyValues && action('读取系统与架构详情', async () => {
        const info = await bits.getHighEntropyValues(['architecture','bitness','platformVersion','model','fullVersionList']);
        return [['架构', combine(info.architecture, info.bitness)], ['平台版本', info.platformVersion || unknown],
          ['设备型号', info.model || unknown], ['浏览器版本', info.fullVersionList?.filter(b => !/^not/i.test(b.brand)).map(b => b.brand + ' ' + b.version).join(' / ') || unknown]];
      }),
      navigator.geolocation && Number.isFinite(geo?.lat) && Number.isFinite(geo?.lon) && (geo.lat || geo.lon) ?
        h('div', null, note('需授权设备定位。坐标只在本机与上次本人出口的 IP 定位比较，不发送给本站或地图。'),
          action('授权并比较位置', () => locationDifference(geo))) :
        note(navigator.geolocation ? '需先点击“查我的 IP”并取得出口定位，才能授权比较位置。' : '当前浏览器或连接不支持设备定位。'));

    const tests = card('按需连接检测', note('多目标联测会访问第三方出口、DNS、TCP 分类及 STUN 服务。443 核验仅针对本站所见的本人出口。'),
      h('div', {class: 'client-buttons'},
        button('多目标联测', () => runInlineProbe('paths'), {'data-probe': true}),
        button('仅核验出口 443', () => runInlineProbe('tls'), {'data-probe': true}),
        button('停止检测', clearActiveProbe, {id: 'stopProbe', hidden: true}),
        button('清空结果', clearActiveProbe)));
    out.replaceChildren(
      h('div', {class: 'client-header'}, h('div', null, h('h1', null, '我的客户端'),
        note('当前浏览器与本站连接 · 仅在本页展示本机读数，不上传设备详情。')),
        button('更新本机读数', () => showClient())),
      h('div', {class: 'probe-inline client-grid'},
        ...Object.entries(env).map(([name, items]) => card(name, kv(items),
          name === '浏览器导航与传输' && note('连接复用、缓存和计时精度会影响分段结果。建连时间包含 TLS。'),
          name === '网络与浏览器能力' && note('体验等级和速率是浏览器估计值，不代表实际接入类型。'))),
        receipt('原始页面导航', navigation),
        card('最近一次 IP 查询', rows.length ? kv(rows) : note('本页尚无查询样本。'),
          current && receipt('本人查询请求', current), note('浏览器耗时包含服务端处理，不能当作网络延迟。')),
        evidencePanel(navigation || current, '本机环境与请求证据'), extra),
      tests, h('div', {id: 'probeInlineBody', class: 'probe-inline', 'aria-live': 'polite'}));
  };
})();
