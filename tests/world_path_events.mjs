// node tests/world_path_events.mjs <production-build-dir> <playwright-module> <result.json>
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [work, driver, output] = process.argv.slice(2);
const { chromium } = await import(pathToFileURL(path.resolve(driver)).href);
const receipt = JSON.parse(await readFile(path.join(work,"console.json")));
const assets = path.join(work,receipt.dir);
for (const [file,expected] of Object.entries(receipt.assets)) {
  assert.equal(createHash("sha256").update(await readFile(path.join(assets,file))).digest("hex"),expected);
}
const origin = "http://127.0.0.1:41975";
const profile = "Test";
const ids = ["n0000000000000001","n0000000000000002","n0000000000000003","n0000000000000004"];
const labels = { [ids[0]]:"Japan | 07", [ids[1]]:"webshare-东京静态ip", [ids[2]]:"Japan | 02" };
const group = {name:"Front",type:"Selector",now:"Japan | 02",all:[{name:"Japan | 02",type:"Trojan",udp:true}]};
const base = {version:1,instance:"sample",failures:[{ingress:"transparentTcp",stage:"policy",errors:2,timeouts:0}],
  preconnect:{enabled:true,available:false,started:3,ready:2,claimed:1,hit:1,miss:1,expired:0,stale:0,prepareTimeout:0,prepareError:0},
  recentDials:[{connectionId:"19",route:"trojan",landing:true,ageMs:2400,totalUs:9134,standby:"hit",result:"ok",resetPhase:"relay",resetAgeMs:500}]};
const policy = [{ingress:"socks",count:0},{ingress:"transparentTcp",count:17},{ingress:"transparentUdp",count:0}];
const policyDetails = [
  {ingress:"transparentTcp",reason:"missing-domain",count:16},
  {ingress:"transparentTcp",reason:"rule",count:1},
];
const history = [
  {id:"9",connectionId:"19",ageMs:500,kind:"tcp-reset",ingress:"transparentTcp",phase:"relay",reason:"connection-reset",path:{kind:"chain",front:ids[0],landing:ids[1]}},
  {id:"8",connectionId:"17",ageMs:1400,kind:"udp-error",ingress:"transparentUdp",phase:"udp-route",reason:"front-udp-disabled",path:{kind:"single",front:ids[2]}},
  {id:"7",ageMs:2300,kind:"udp-error",ingress:"transparentUdp",phase:"udp-transfer",reason:"io-error",path:{kind:"single",front:ids[3]}},
];
const files = {".html":"text/html; charset=utf-8",".js":"text/javascript",".css":"text/css",".jpg":"image/jpeg",".svg":"image/svg+xml"};
const outcomes=[];
const browser=await chromium.launch({channel:"msedge",headless:true,args:["--no-proxy-server","--disable-background-networking"]});
try {
  for (const width of [1440,390]) {
    const page=await browser.newPage({viewport:{width,height:900},reducedMotion:"reduce"});
    const errors=[];
    page.on("pageerror",e=>errors.push(e.message));
    let version="detailed";
    await page.addInitScript(()=>{
      sessionStorage.setItem("elysium-os.workspace.v1",JSON.stringify({version:1,application:"world",opened:["world"],systemTab:"general",scrollY:0}));
      sessionStorage.setItem("elysium-os.workspace-tabs.v1",JSON.stringify({world:"dashboard"}));
    });
    await page.route("**/*",async route=>{
      const url=new URL(route.request().url());
      if(url.origin!==origin) return route.abort();
      const ok=data=>route.fulfill({json:{schemaVersion:1,...data}});
      const legacy=version==="legacy";
      switch(url.pathname){
        case "/api/v1/auth/session": return ok({enabled:true,authenticated:true,username:"fixture",capabilities:["system.read","network.read","network.write"],csrfToken:"fixture",expiresAt:null});
        case "/api/v1/world/status": return ok({enabled:true,active:true,safeMode:false,mode:"rule",revision:"1",profile,
          ...(legacy?{}:{diagnosticNodeLabels:labels}),diagnostics:legacy?base:{...base,policyRejects:policy,
            ...(version==="detailed"?{policyRejectDetails:policyDetails}:{}),recentPathEvents:history}});
        case "/api/v1/world/sources":return ok({profiles:[{name:profile,revision:"1",active:true,kind:"yaml",nodes:1,groups:1,status:"ready"}]});
        case "/api/v1/world/dashboard":return ok({active:true,mode:"rule",profile,revision:"1",groups:[group],nodes:[],rules:[],proxyProviders:[],ruleProviders:[]});
        case "/api/v1/world/logs":return ok({world:[],kernel:null,core:["10:00 · World 代理链路连接失败"],
          ...(legacy?{}:{policyRejects:[{ingress:"transparentTcp",count:11,firstSeen:"10:00:00",lastSeen:"10:01:00"}]})});
      }
      const file=url.pathname==="/"?"index.html":url.pathname.slice(1);
      if(!Object.hasOwn(receipt.assets,file))return route.fulfill({status:404,body:""});
      return route.fulfill({contentType:files[path.extname(file)],body:await readFile(path.join(assets,file))});
    });
    const go=()=>page.goto(origin);
    const logs=page.getByRole("tabpanel",{name:"日志"});
    const tab=page.getByRole("tab",{name:"日志",exact:true});
    const section=logs.locator("details.world-path-events");
    await go();
    await page.locator(".world-recent-dials > summary").click();
    const dial=page.getByRole("table",{name:"近期代理 TCP 连接"}).locator("tbody tr").first();
    assert((await dial.innerText()).includes("前置 Japan | 07 → 落地 webshare-东京静态ip"));
    await tab.click();
    await logs.getByRole("heading",{name:"策略拒绝",exact:true}).waitFor();
    const reasons=logs.locator("details.world-policy-reasons");
    await reasons.locator("summary").click();
    const rejected=await reasons.getByRole("listitem").allInnerTexts();
    assert.deepEqual(rejected,[
      "透明 TCP · 缺少域名，可能命中的规则出口不同 · 16 次",
      "透明 TCP · 规则明确拒绝 · 1 次",
    ]);
    assert((await logs.getByRole("table",{name:"建连失败阶段"}).innerText()).includes("策略处理失败"));
    await logs.locator(".world-log-policy summary").click();
    assert((await logs.locator(".world-log-policy").innerText()).includes("11 次"));
    assert(!(await logs.locator(".world-log-lines").innerText()).includes("策略拒绝"));
    assert.equal(await section.locator("table").count(),0);
    await section.locator("summary").click();
    const rows=logs.getByRole("table",{name:"近期线路事件"}).locator("tbody tr");
    await rows.last().waitFor();
    const visible=await rows.allInnerTexts();
    assert.equal(visible.length,3);
    assert(visible[0].includes("前置 Japan | 07 → 落地 webshare-东京静态ip") && visible[0].includes("观察到 TCP 连接重置"));
    assert(visible[1].includes("单前置 Japan | 02") && visible[1].includes("前置节点未启用 UDP"));
    assert(visible[2].includes("单前置 "+ids[3]));
    assert((await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth))<=1,"viewport overflow "+width);
    version="totals";
    await page.reload();
    await tab.click();
    await logs.getByRole("heading",{name:"策略拒绝",exact:true}).waitFor();
    assert.equal(await reasons.count(),0);
    version="legacy";
    await page.reload();
    await tab.click();
    await logs.getByRole("table",{name:"建连失败阶段"}).waitFor();
    assert((await logs.getByRole("table",{name:"建连失败阶段"}).innerText()).includes("策略拒绝或选路失败"));
    assert.equal(await section.count(),0);
    assert.equal(await logs.getByRole("heading",{name:"策略拒绝",exact:true}).count(),0);
    assert.deepEqual(errors,[]);
    outcomes.push({width,rows:visible.length,legacy:true,independentRejects:true,policyRejectReasons:true,matchedResetConnection:true,unknownNodePreserved:true,overflow:false});
    await page.close();
  }
  const result={browser:browser.version(),assets:receipt.dir,verifiedFiles:Object.keys(receipt.assets).length,outcomes};
  await writeFile(output,JSON.stringify(result,null,2)+"\n");
  console.log(JSON.stringify(result));
} finally {await browser.close();}
