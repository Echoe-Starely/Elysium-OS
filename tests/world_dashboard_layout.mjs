// Exercise the complete compiled console with local, deterministic World API replies.
// Optional --baseline measures the previous compactness. --reproduce-overlap checks signed r1230.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [dist, driver, output, mode] = process.argv.slice(2);
const { chromium } = await import(pathToFileURL(path.resolve(driver)).href);
const origin = "http://127.0.0.1:41975";
const profile = "Elysium-01";
const mediaTypes = { ".html": "text/html; charset=UTF-8", ".js": "text/javascript",
  ".css": "text/css", ".jpg": "image/jpeg", ".svg": "image/svg+xml" };
const groups = [
  { name: "WD节点", names: ["Traffic: 64.31 GB / 200 GB", "Expire: 2026-12-20",
    ...["Hong Kong", "Taiwan", "Singapore", "Japan", "United States", "Canada",
      "United Kingdom", "Netherlands"].flatMap(region => Array.from({length:8},
        (_, i) => region + " | " + String(i + 1).padStart(2, "0"))).slice(0, 61)] },
  { name: "mitce节点", names: Array.from({length:44}, (_, i) => i < 39
    ? ["HK", "SG", "TW", "US"][i % 4] + "-N-住宅-" + (i + 1) : "JP-U-" + (i - 38)) },
  { name: "落地ip", names: ["日本东京静态ip", "Webshare-东京静态ip"] }
].map(({name, names}, i) => ({name, type:"Selector", now:["Japan | 07","JP-U-5","Webshare-东京静态ip"][i], all:names.map((name, j) => ({
  name, type:["Trojan", j < 39 ? "Vless" : "Hysteria2", "Socks5"][i], udp:i < 2
}))}));

async function measureLayout(page) {
  return page.evaluate(() => {
    const heading = document.querySelector(".world-dashboard-heading");
    const title = heading.querySelector("h1").getBoundingClientRect();
    const select = heading.querySelector(".os-select__value").getBoundingClientRect();
    const groupBoxes = [...document.querySelectorAll(".world-native-members")].map(list => {
      const cards = [...list.querySelectorAll(".world-native-member")];
      const boxes = cards.map(card => card.getBoundingClientRect());
      const clip = list.getBoundingClientRect();
      const group = list.closest(".world-native-group").getBoundingClientRect();
      const heights = boxes.map(box => box.height).sort((a,b) => a-b);
      return {count:cards.length, columns:boxes.filter(box => Math.abs(box.top - boxes[0].top) < 1).length,
        medianCardHeight:Math.round(heights[Math.floor(heights.length / 2)]),
        rowsWithinGroup:boxes.filter(box => Math.abs(box.left - boxes[0].left) < 1 && box.bottom <= clip.bottom + 1).length,
        allWithinGroup:boxes.every(box => box.top >= clip.top - 1 && box.bottom <= clip.bottom + 1
          && box.right <= group.right + 1 && box.left >= group.left - 1),
        fullWidth:group.width, left:group.left, top:group.top, bottom:group.bottom};
    });
    return {width:innerWidth, titleMid:(title.top + title.bottom)/2, selectMid:(select.top + select.bottom)/2,
      titleRight:title.right, selectLeft:select.left, selectRight:select.right,
      pageOverflow:Math.max(0, document.documentElement.scrollWidth - innerWidth), groups:groupBoxes};
  });
}

async function groupPositions(panel) {
  return panel.locator(".world-native-group").evaluateAll(cards => cards.map(card => {
    const {left,right,top,bottom} = card.getBoundingClientRect();
    return {name:card.querySelector("h2").textContent, left,right,top,bottom};
  }));
}

function overlappingPairs(rects) {
  return rects.flatMap((a, i) => rects.slice(i + 1).filter(b =>
    Math.min(a.right,b.right) - Math.max(a.left,b.left) > 1 &&
    Math.min(a.bottom,b.bottom) - Math.max(a.top,b.top) > 1
  ).map(b => [a.name,b.name]));
}

function settleLayout(page) {
  return page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));
}

async function savePreconnect(page, panel, label) {
  await page.getByRole("tab",{name:"订阅",exact:true}).click();
  const editor = page.getByRole("tabpanel",{name:"订阅"});
  const toggle = editor.getByRole("combobox",{name:"落地预连接",exact:true});
  await toggle.waitFor();
  if (mode !== "--reproduce-overlap") {
    assert.equal(await editor.getByRole("combobox",{name:/预连接/}).count(),1);
    assert.equal(await editor.getByText(/两个开关都开启/).count(),0);
    await editor.getByText(/Trojan、Hysteria2 或 AnyTLS 前置.*HTTP 或 SOCKS5 落地节点/).waitFor();
  }
  await toggle.click();
  await page.getByRole("option",{name:label,exact:true}).click();
  if (mode !== "--reproduce-overlap") assert.equal(await editor.getByRole("combobox",{name:/预连接/}).count(),1);
  const saved = page.waitForResponse(r => new URL(r.url()).pathname === "/api/v1/world/import");
  await editor.getByRole("button",{name:"保存配置",exact:true}).click();
  assert.equal((await saved).status(),200);
  await editor.getByText("配置已保存",{exact:true}).waitFor();
  // The visible grid can finish its first resize before the router replies
  // with the new revision. Exercise that ordering deterministically.
  const release = Promise.withResolvers();
  await page.route("**/api/v1/world/dashboard", async route => {
    await release.promise;
    await route.fallback();
  }, {times:1});
  const requested = page.waitForRequest(r => new URL(r.url()).pathname === "/api/v1/world/dashboard");
  const refreshed = page.waitForResponse(r => new URL(r.url()).pathname === "/api/v1/world/dashboard");
  // On the return trip, Rules can read the new dashboard while its tab is hidden.
  const tab = label === "关闭" ? "控制面板" : "规则";
  await page.getByRole("tab",{name:tab,exact:true}).click();
  await requested;
  await settleLayout(page);
  release.resolve();
  await (await refreshed).finished();
  await settleLayout(page);
  if (tab === "规则") {
    const visibleRefresh = page.waitForResponse(r => new URL(r.url()).pathname === "/api/v1/world/dashboard");
    await page.getByRole("tab",{name:"控制面板",exact:true}).click();
    await (await visibleRefresh).finished();
  }
  await panel.locator(".world-native-group").last().waitFor();
  await settleLayout(page);
}

async function run(browser, width, height) {
  const context = await browser.newContext({viewport:{width,height}, reducedMotion:"reduce"});
  try {
    const page = await context.newPage();
    const pageErrors = [];
    page.on("pageerror", err => pageErrors.push(err.message));
    await page.addInitScript(() => {
      localStorage.setItem("elysium-os.interface.theme","dark");
      sessionStorage.setItem("elysium-os.workspace.v1",JSON.stringify({
        version:1,application:"world",opened:["world"],systemTab:"general",scrollY:0}));
      sessionStorage.setItem("elysium-os.workspace-tabs.v1",JSON.stringify({world:"dashboard"}));
    });
    const dashboardGroups = structuredClone(groups);
    let activeProfile = profile;
    let generation = 1;
    let revision = "1";
    const legacy = width === 390 ? null : width > 1440;
    const oldField = legacy == null ? "" : "elysium-anytls-preconnect: " + legacy + " # saved by earlier versions\n";
    let yaml = "elysium-socks5-preconnect: true\n" + oldField + "proxies: []\n";
    await page.route("**/*", async route => {
      const req = route.request();
      const url = new URL(req.url());
      if (url.origin !== origin) return route.abort();
      const ok = data => route.fulfill({json:{schemaVersion:1,...data}});
      switch (url.pathname) {
        case "/api/v1/auth/session": return ok({enabled:true,authenticated:true,username:"fixture",
          capabilities:["network.read","network.write","system.read"],csrfToken:"fixture",expiresAt:null});
        case "/api/v1/world/status": return ok({enabled:true,active:true,safeMode:false,mode:"rule",profile:activeProfile,revision});
        case "/api/v1/world/sources": return ok({profiles:[profile,"wd"].map(name => ({
          name,revision,active:name === activeProfile,kind:"yaml",nodes:107,groups:3,status:"ready"}))});
        case "/api/v1/world/config": return ok({schemaVersion:2,source:profile,revision,kind:"yaml",content:yaml});
        case "/api/v1/world/validate": return ok({valid:true});
        case "/api/v1/world/import": {
          assert.equal(url.searchParams.get("source"),profile);
          assert.equal(url.searchParams.get("revision"),revision);
          const expected = yaml.replace(/elysium-socks5-preconnect: (true|false)/,
            "elysium-socks5-preconnect: " + (revision !== "1"));
          assert.equal(req.postData(),expected);
          yaml = expected;
          revision = String(Number(revision) + 1);
          return ok({task:{id:"layout-save-"+revision,action:"import",profile,state:"succeeded",error:null}});
        }
        case "/api/v1/world/dashboard": return ok({active:true,mode:"rule",profile:activeProfile,revision,
          groups:activeProfile === profile ? dashboardGroups : dashboardGroups.slice(0,1),
          nodes:[],rules:[],proxyProviders:[],ruleProviders:[]});
        case "/api/v1/world/task": {
          const {action,source,revision,failure} = req.postDataJSON();
          assert.equal(action,"apply");
          assert.deepEqual([revision,failure],["1","block"]);
          assert.ok([profile,"wd"].includes(source));
          activeProfile = source;
          return ok({task:{id:"layout-apply",action:"apply",profile:source,state:"succeeded",error:null}});
        }
        case "/api/v1/world/action": {
          const {action,group,targets,target} = req.postDataJSON();
          if (action === "delay" || action === "delayGroup") return ok({task:null,receipt:{
            results:(targets ?? [target]).map(name => group === "mitce节点" && name.startsWith("HK")
              ? {name,status:"timeout",delay:null,hops:[name]}
              : {name,status:"ok",delay:202,reusedDelay:56,hops:group === "落地ip" ? ["Japan | 07",name] : [name]})}});
          assert.equal(action,"select");
          const selected = dashboardGroups.find(row => row.name === group);
          assert.ok(selected.all.some(row => row.name === target));
          selected.now = target;
          return ok({task:null,receipt:{active:activeProfile,group,member:target,generation:++generation}});
        }
      }
      const asset = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
      if (!/^(index\.html|assets\/[\w.-]+)$/.test(asset)) return route.fulfill({status:404,body:""});
      return route.fulfill({contentType:mediaTypes[path.extname(asset)], body:await fs.readFile(path.join(dist,asset))});
    });
    await page.goto(origin);
    const panel = page.getByRole("tabpanel",{name:"控制面板"});
    const cards = panel.locator(".world-native-group");
    await cards.last().waitFor({timeout:10000}).catch(async cause => {
      throw new Error((await page.locator("body").innerText()).slice(0,1000) + "\n" + pageErrors.join("\n"),{cause});
    });
    const first = cards.first();
    await first.getByRole("button",{name:"测试整组延迟 WD节点"}).click();
    await first.getByText(/已测 63 个，63 个可达/).waitFor();
    await cards.nth(1).getByRole("button",{name:"测试整组延迟 mitce节点"}).click();
    await cards.nth(1).getByText(/已测 44 个，34 个可达/).waitFor();
    await cards.last().getByRole("button",{name:"测试整组延迟 落地ip"}).click();
    await cards.last().getByText(/已测 2 个，2 个可达/).waitFor();
    await cards.last().getByText("前置 Japan | 07 → 落地 Webshare-东京静态ip",{exact:true}).last().waitFor();
    await panel.getByRole("heading",{name:"控制面板",exact:true}).scrollIntoViewIfNeeded();
    const measurements = await measureLayout(page);
    assert.deepEqual(measurements.groups.map(group => group.count),[63,44,2]);
    if (mode !== "--baseline") {
      assert.equal(await panel.getByRole("button",{name:"刷新",exact:true}).count(),0);
      assert.ok(measurements.groups.every(group => group.allWithinGroup),JSON.stringify(measurements));
      assert.ok(measurements.pageOverflow <= 1,JSON.stringify(measurements));
      if (width >= 1024) {
        assert.ok(Math.abs(measurements.titleMid - measurements.selectMid) < 18,JSON.stringify(measurements));
        assert.ok(measurements.selectLeft > measurements.titleRight && measurements.selectRight >= width * .85);
      }
    }
    await page.screenshot({path:path.join(output,"panel-" + width + ".png"),animations:"disabled"});
    const last = first.locator(".world-native-member").last();
    const choose = last.locator(".world-member-select");
    await choose.click();
    await page.waitForFunction(() => document.querySelector(".world-native-group .world-native-member:last-child .world-member-select")
      ?.getAttribute("aria-pressed") === "true");
    await first.getByRole("button",{name:"收起 WD节点"}).click();
    await first.getByRole("button",{name:"展开 WD节点"}).click();
    await choose.waitFor();
    assert.equal(await choose.getAttribute("aria-pressed"),"true");
    const picker = panel.getByRole("combobox",{name:"当前配置",exact:true});
    await picker.click();
    await page.getByRole("option",{name:"wd",exact:true}).click();
    await cards.nth(1).waitFor({state:"detached"});
    assert.equal((await picker.innerText()).trim(),"wd");
    await picker.click();
    await page.getByRole("option",{name:profile,exact:true}).click();
    await cards.nth(2).waitFor();
    assert.equal(await choose.getAttribute("aria-pressed"),"true");
    if (mode !== "--baseline") {
      measurements.legacyAnyTlsField = legacy;
      measurements.saves = [];
      for (const label of ["关闭","开启"]) {
        await savePreconnect(page,panel,label);
        const afterSave = await groupPositions(panel);
        const probe = first.getByRole("button",{name:"测试整组延迟 WD节点"});
        if (mode === "--reproduce-overlap" && label === "开启") {
          const overlaps = overlappingPairs(afterSave);
          assert.ok(overlaps.length,JSON.stringify(afterSave));
          await probe.scrollIntoViewIfNeeded();
          const coveringGroup = await probe.evaluate(button => {
            const {x,y,width,height} = button.getBoundingClientRect();
            const hit = document.elementFromPoint(x + width/2,y + height/2);
            return hit.closest(".world-native-group")?.querySelector("h2")?.textContent;
          });
          assert.equal(coveringGroup,"落地ip");
          measurements.saves.push({label,revision,afterSave,overlaps,coveringGroup});
          await page.screenshot({path:path.join(output,"overlap-"+revision+"-"+width+".png"),animations:"disabled"});
          continue;
        }
        await probe.click();
        await first.getByText(/已测 63 个，63 个可达/).waitFor();
        await settleLayout(page);
        const rects = await groupPositions(panel);
        const overlaps = overlappingPairs(rects);
        measurements.saves.push({label,revision,afterSave,rects,overlaps});
        if (mode === "--reproduce-overlap") {
          assert.ok(overlaps.length,JSON.stringify(rects));
          await page.screenshot({path:path.join(output,"overlap-"+revision+"-"+width+".png"),animations:"disabled"});
          continue;
        }
        assert.deepEqual(overlappingPairs(afterSave),[],JSON.stringify(afterSave));
        assert.deepEqual(overlaps,[],JSON.stringify(rects));
        assert.deepEqual(rects.map(row => row.name),groups.map(row => row.name));
        if (width > 1060) {
          assert.ok(Math.abs(rects[2].top - rects[0].bottom - 12) < 1,JSON.stringify(rects));
          assert.ok(rects[0].right < rects[1].left && rects[0].left === rects[2].left);
        } else {
          assert.ok(rects.slice(1).every((b,i) => b.top >= rects[i].bottom && b.left === rects[i].left));
        }
        if (width === 1440 && label === "开启") {
          await panel.getByRole("heading",{name:"控制面板",exact:true}).scrollIntoViewIfNeeded();
          await page.screenshot({path:path.join(output,"after-save-"+width+".png"),animations:"disabled"});
        }
        for (const [i, group] of dashboardGroups.entries()) {
          const index = (i === 0 ? 2 : 0) + (label === "关闭" ? 0 : 1);
          const member = cards.nth(i).locator(".world-member-select").nth(index);
          await member.click();
          await page.waitForFunction(el => el.getAttribute("aria-pressed") === "true", await member.elementHandle());
          assert.equal(group.now,group.all[index].name);
        }
      }
    }
    assert.deepEqual(pageErrors,[]);
    return measurements;
  } finally {
    await context.close();
  }
}

await fs.mkdir(output,{recursive:true});
const browser = await chromium.launch({channel:"msedge",headless:true,args:["--disable-background-networking"]});
try {
  const results = [];
  const sizes = mode === "--reproduce-overlap" ? [[1440,900]] : [[2560,1440],[1920,1080],[1440,900],[768,1024],[390,844]];
  for (const [width,height] of sizes) results.push(await run(browser,width,height));
  await fs.writeFile(path.join(output,"layout.json"),JSON.stringify({browser:browser.version(),results},null,2)+"\n");
  console.log(results.map(r => [r.width, r.groups[0].columns, r.groups[0].medianCardHeight, r.groups[0].allWithinGroup]));
} finally {
  await browser.close();
}
