// Run against the source emitted by production/build-console.mjs --build.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const [sourceArg, playwrightModule, channel = "chromium"] = process.argv.slice(2);
const source = path.resolve(sourceArg);
const require = createRequire(path.join(source, "package.json"));
const { build } = await import(pathToFileURL(require.resolve("vite")).href);
const { chromium } = await import(pathToFileURL(path.resolve(playwrightModule)).href);
const app = path.join(source, "apps/console");
const contracts = path.join(source, "packages/contracts/src");
const harness = await fs.mkdtemp(path.join(source, "switch-test-"));
await fs.writeFile(path.join(harness, "index.html"), '<meta charset="utf-8"><div id="app"></div><script type="module" src="./main.ts"></script>');
await fs.writeFile(path.join(harness, "main.ts"), `
import {createApp} from "vue";
import {defineElysiumElements} from "@elysium/ui";
import WorldPage from "../apps/console/src/pages/WorldPage.vue";
import "../apps/console/src/styles/console.css";
defineElysiumElements();
document.querySelector("#app").className="console";
sessionStorage.setItem("elysium-os.workspace-tabs.v1", JSON.stringify({world:"dashboard"}));
createApp(WorldPage, {theme:"light",visible:true,preview:false,session:{csrfToken:"fixture",capabilities:["network.write"]}}).mount("#app");`);
await build({ root:harness, configFile:path.join(app, "vite.config.ts"), logLevel:"error",
  resolve:{alias:[
    {find:"@elysium/os-contracts/qq-faces.json",replacement:path.join(contracts,"qq-faces.json")},
    {find:"@elysium/os-contracts",replacement:path.join(contracts,"index.ts")},
  ]},
});
const server = http.createServer(async (req,res) => {
  const file = new URL(req.url,"http://localhost").pathname.slice(1) || "index.html";
  if (!/^(index\.html|assets\/[\w.-]+)$/.test(file)) {res.writeHead(404);res.end();return;}
  const bytes = await fs.readFile(path.join(harness,"dist",file));
  res.setHeader("content-type",file.endsWith(".js")?"text/javascript":file.endsWith(".css")?"text/css":"text/html");
  res.end(bytes);
});
await new Promise(resolve => server.listen(0,"127.0.0.1",resolve));
const origin = "http://127.0.0.1:" + server.address().port;
let browser;
const deferred = () => Promise.withResolvers();
const stale = deferred(), background = deferred(), ack = deferred();
const staleStarted = deferred(), backgroundStarted = deferred(), postStarted = deferred();
try {
  browser = await chromium.launch({channel,headless:true,args:["--disable-background-networking","--disable-sync"]});
  const page = await browser.newPage();
  page.setDefaultTimeout(6000);
  const problems = [], writes = [];
  let state = "JP-1", generation = 1, nextRead = "normal", nextAction = "accept", sources = 0;
  let profile = "test", revision = "1", holdProbe = false;
  let diagnostics = null;
  let listRefresh = {sourceChanged:false,providersChecked:2,providersFailed:["mitce"],
    providerErrors:{mitce:"http_403"},providersChanged:true};
  const probeStarted = deferred(), probeRelease = deferred();
  page.on("pageerror",error => problems.push(error.message));
  const members = [{name:"JP-1",type:"Hysteria2",udp:true,desktopFront:{type:"hysteria2",server:"japan.example",port:443,address:"2001:db8::2"}},{name:"JP-2",type:"Trojan",udp:true,desktopFront:{type:"trojan",server:"other.example",port:443,alias:"edge.example"}},
    {name:"WD",type:"Trojan",supported:false,status:"unavailable",unsupportedReason:"tls_skip_verify"},
    {name:"Legacy",type:"AnyTLS",supported:false,status:"unavailable",unsupportedReason:"tls_client_fingerprint"}];
  await page.route("**/*", async route => {
    const req=route.request(),url=new URL(req.url());
    if (url.origin!==origin) return route.abort();
    if (!url.pathname.startsWith("/api/")) return route.continue();
    const kind=url.pathname.split("/").at(-1);
    if (kind==="sources") {
      sources++;
      return route.fulfill({json:{schemaVersion:1,profiles:[{name:profile,kind:"yaml",revision,active:true,status:"ready",nodes:4,groups:1}]}});
    }
    if (kind==="status") return route.fulfill({json:{schemaVersion:1,active:true,enabled:true,safeMode:false,mode:"rule",profile,revision,diagnostics}});
    if (kind==="logs") return route.fulfill({json:{schemaVersion:1,world:[],core:[],kernel:null}});
    if (kind==="config") return route.fulfill({json:{schemaVersion:2,source:profile,kind:"yaml",
      revision,content:"proxies: []",remoteNodeLists:2}});
    if (kind==="task" && req.method()==="POST") {
      assert.equal(req.postDataJSON().action,"refreshResources");
      return route.fulfill({json:{schemaVersion:1,task:{id:"fixture-refresh",action:"refreshResources",
        profile,state:"succeeded",error:null,receipt:{refresh:listRefresh}}}});
    }
    if (kind==="dashboard") {
      const snapshot={schemaVersion:1,active:true,profile,revision,groups:[{name:"前置",type:"Selector",now:state,all:members}]};
      const mode=nextRead;nextRead="normal";
      if (mode==="hold-stale") {staleStarted.resolve();await stale.promise;}
      if (mode==="hold-background") {backgroundStarted.resolve();await background.promise;}
      return route.fulfill({json:snapshot});
    }
    assert.equal(kind,"action");assert.equal(req.method(),"POST");assert.equal(req.headers()["x-elysium-csrf"],"fixture");
    const {action,group,target,targets}=req.postDataJSON();
    if (action==="delay" || action==="delayGroup") {
      const staleProbe=holdProbe;
      if (staleProbe) { probeStarted.resolve(); await probeRelease.promise; }
      const results=(targets??[target]).map(name=>name==="JP-2"
        ? {name,status:"timeout",delay:null}
        : {name,status:"ok",delay:staleProbe?999:123,reusedDelay:26,hops:[name]});
      return route.fulfill({json:{schemaVersion:1,task:null,receipt:{results}}});
    }
    assert.equal(action,"select");assert.equal(group,"前置");
    writes.push(target);
    if (nextAction==="refuse") return route.fulfill({status:409,json:{error:"world_selection_changed"}});
    if (nextAction==="bad-receipt") return route.fulfill({json:{schemaVersion:1,task:null,receipt:{active:"test",group,member:"other",generation}}});
    postStarted.resolve();await ack.promise;
    state=target;
    return route.fulfill({json:{schemaVersion:1,task:null,receipt:{active:"test",group,member:target,generation:++generation}}});
  });
  await page.goto(origin);
  const tile=name=>page.locator(".world-native-member").filter({has:page.getByText(name,{exact:true})});
  const button=name=>tile(name).locator(".world-member-select");
  const selected=()=>page.locator(".world-native-member[data-selected=true] strong").allTextContents();
  await button("JP-1").waitFor();
  assert.deepEqual(await selected(),["JP-1"]);
  for (const width of [390,1440]) {
    await page.setViewportSize({width,height:900});
    const geometry = await tile("JP-1").evaluate(el=>{
      const label=el.querySelector("small"), badge=el.querySelector(".world-node-delay");
      const text=document.createRange();text.selectNodeContents(label);
      const style=getComputedStyle(label);
      const availableWidth=label.clientWidth-parseFloat(style.paddingInlineStart)-parseFloat(style.paddingInlineEnd);
      return {full:label.textContent,availableWidth,textWidth:text.getBoundingClientRect().width,
        labelEnd:label.getBoundingClientRect().right,badgeStart:badge.getBoundingClientRect().left,
        nameWidth:el.querySelector("strong").clientWidth,cardWidth:el.clientWidth};
    });
    assert.equal(geometry.full,"Hysteria2 / UDP");
    assert.ok(geometry.availableWidth>=geometry.textWidth && geometry.labelEnd<=geometry.badgeStart,JSON.stringify(geometry));
    assert.ok(geometry.nameWidth>=geometry.cardWidth-24,JSON.stringify(geometry));
  }
  const delay=name=>tile(name).locator(".world-node-delay");
  await page.getByRole("button",{name:"测试整组延迟 前置"}).click();
  await delay("JP-1").getByText("首次 123 ms",{exact:true}).waitFor();
  await delay("JP-1").getByText("复用 26 ms",{exact:true}).waitFor();
  assert.equal(await tile("JP-1").locator(".world-measured-route").count(),0);
  assert.match(await delay("JP-1").getAttribute("aria-description"),/单前置 JP-1/);
  assert.ok(await tile("JP-1").locator(".world-member-select small").evaluate(el => el.clientWidth >= el.scrollWidth));
  await delay("JP-2").getByText("超时",{exact:true}).waitFor();
  for (const [name,reason] of [["WD","订阅要求跳过证书校验"],["Legacy","不支持指定的 TLS 指纹"]]) {
    assert.equal(await button(name).isDisabled(),true);
    assert.equal(await tile(name).getByText(reason,{exact:true}).isVisible(),true);
    assert.equal(await tile(name).locator(".world-node-delay").count(),0);
  }
  const dashboardTab=page.getByRole("tab",{name:"控制面板",exact:true});
  assert.equal(await page.getByRole("tabpanel",{name:"控制面板"}).getByRole("button",{name:"刷新",exact:true}).count(),0);
  nextRead="hold-stale";
  // Hold the visible dashboard's next automatic refresh while a selection is in flight.
  await page.waitForRequest(r=>r.url().endsWith("/dashboard"),{timeout:16000});
  await staleStarted.promise;
  const initialSources=sources;
  holdProbe=true;
  await delay("JP-1").click();await probeStarted.promise;
  await button("JP-2").click();
  await postStarted.promise;
  assert.deepEqual(await selected(),["JP-1"]);
  await tile("JP-2").getByText("正在切换…").waitFor();
  nextRead="hold-background";
  const started=performance.now();ack.resolve();
  await page.locator(".world-native-member[data-selected=true] strong").filter({hasText:"JP-2"}).waitFor();
  const ackToViewMs=Math.round(performance.now()-started);
  probeRelease.resolve();holdProbe=false;
  await delay("JP-1").getByText("历史 首次 123 ms",{exact:true}).waitFor();
  assert.match(await delay("JP-1").getAttribute("title"),/单前置 JP-1/);
  await delay("JP-2").getByText("历史 超时",{exact:true}).waitFor();
  await backgroundStarted.promise;
  assert.equal(await button("JP-1").isEnabled(),true);
  stale.resolve();
  await page.waitForTimeout(180);
  assert.deepEqual(await selected(),["JP-2"]);
  const sourceRereads=sources-initialSources;
  assert.equal(sourceRereads,0);
  background.resolve();
  await delay("JP-1").click();
  await delay("JP-1").getByText("首次 123 ms",{exact:true}).waitFor();
  for(const failure of ["refuse","bad-receipt"]) {
    nextAction=failure;await button("JP-1").click();
    await page.waitForFunction(()=>!document.querySelector(".world-native-member[data-pending]"));
    assert.deepEqual(await selected(),["JP-2"]);
    await delay("JP-1").getByText("首次 123 ms",{exact:true}).waitFor();
    assert.ok((await page.getByRole("tabpanel",{name:"控制面板"}).locator(".world-feedback").innerText()).trim());
  }
  await button("JP-2").click();
  const nextDashboard=()=>page.waitForResponse(r=>r.url().endsWith("/dashboard"),{timeout:16000});
  await nextDashboard();
  await delay("JP-1").getByText("首次 123 ms",{exact:true}).waitFor();
  revision="2";await nextDashboard();
  await delay("JP-1").locator("svg").waitFor();
  await delay("JP-1").click();
  await delay("JP-1").getByText("首次 123 ms",{exact:true}).waitFor();
  await page.getByRole("tab",{name:"主页",exact:true}).click();
  profile="second";
  const reopened=nextDashboard();
  await dashboardTab.click();
  await reopened;
  await delay("JP-1").locator("svg").waitFor();
  await page.getByRole("tab",{name:"日志",exact:true}).click();
  await page.getByText("当前内核未提供建连统计。").waitFor();
  diagnostics = {version:1,instance:"fixture",failures:[],preconnect:{
    enabled:true,available:false,started:3,ready:2,claimed:1,hit:1,miss:2,expired:1,stale:0,prepareTimeout:1,prepareError:0,
  }};
  await page.getByRole("button",{name:"刷新日志",exact:true}).click();
  const stats=page.getByRole("region",{name:"建连统计"});
  await stats.getByText("尚无建连失败记录。").waitFor();
  diagnostics.failures.push({stage:"socks-auth",ingress:"transparentTcp",errors:2,timeouts:1});
  diagnostics.preconnect.hit=3;
  diagnostics.preconnect.replaced=2;
  await page.getByRole("button",{name:"刷新日志",exact:true}).click();
  await stats.getByRole("cell",{name:"SOCKS5 认证",exact:true}).waitFor();
  assert.equal(await stats.locator("dl div").filter({has:page.getByText("命中",{exact:true})}).locator("dd").innerText(),"3");
  assert.equal(await stats.locator("dl div").filter({has:page.getByText("让给其他连接",{exact:true})}).locator("dd").innerText(),"2");
  await page.getByRole("button",{name:"World 服务",exact:true}).click();
  assert.equal(await stats.count(),0);
  await page.getByRole("tab",{name:"订阅",exact:true}).click();
  const updateLists=page.getByRole("button",{name:"更新节点列表",exact:true});
  await updateLists.click();
  const sourcesTab=page.getByRole("tabpanel",{name:"订阅"});
  await sourcesTab.getByText(/更新失败的列表：mitce（HTTP 403）。已应用有变化的节点列表/).waitFor();
  listRefresh={sourceChanged:false,providersChecked:2,providersFailed:[],providersChanged:false,
    refreshError:"profile_validation"};
  await updateLists.click();
  await sourcesTab.getByText(/刷新后的配置未通过校验，原配置继续使用/).waitFor();
  await page.getByText("桌面代理节点直连",{exact:true}).click();
  await page.getByLabel("电脑的局域网 IP").fill("192.0.2.20");
  const picker=sourcesTab.locator(".os-select").filter({hasText:"直连的前置节点"});
  await picker.locator("button.os-select__value").click();
  await page.getByRole("option",{name:"JP-1",exact:true}).click();
  await sourcesTab.getByText(/保存后允许这台电脑直连固定入口 \[2001:db8::2\]:443/).waitFor();
  await page.getByRole("button",{name:"加入配置草稿"}).click();
  const yaml=page.getByRole("textbox",{name:"YAML 配置"});
  assert.match(await yaml.inputValue(),/elysium-desktop-fronts:.*192\.0\.2\.20.*JP-1.*japan\.example/);
  assert.match(await yaml.inputValue(),/2001:db8::2/);
  assert.match(await yaml.inputValue(),/proxies: \[\]/);
  await page.getByRole("button",{name:"移除 192.0.2.20 JP-1"}).click();
  assert.doesNotMatch(await yaml.inputValue(),/192\.0\.2\.20/);
  await picker.locator("button.os-select__value").click();
  await page.getByRole("option",{name:"JP-2",exact:true}).click();
  await sourcesTab.getByText(/核对入口别名 edge\.example:443/).waitFor();
  await page.getByRole("button",{name:"加入配置草稿"}).click();
  assert.match(await yaml.inputValue(),/alias[^\n]*edge\.example/);
  await page.getByRole("button",{name:"移除 192.0.2.20 JP-2"}).click();
  assert.deepEqual(writes,["JP-2","JP-1","JP-1"]);
  assert.deepEqual(problems,[]);
  console.log(JSON.stringify({browser:browser.version(),ackToViewMs,pendingRefreshBlocked:true,staleRefreshDiscarded:true,
    sourceRereads,refusalPreservesSelection:true,mismatchedReceiptRefused:true,disabledReasons:2,probeHistory:true,
    staleProbeDiscarded:true,sameRevisionRetained:true,otherProfilesIsolated:true,providerReceipts:true,protocolWidths:[390,1440]}));
} finally {
  stale.resolve();background.resolve();ack.resolve();
  await browser?.close();
  await new Promise(resolve=>server.close(resolve));
}
