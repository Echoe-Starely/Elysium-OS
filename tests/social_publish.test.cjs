const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {test} = require("node:test");

const program = fs.readFileSync(path.join(__dirname, "../platform/openwrt/package/elysiumd/files/chat_social_publish.js"), "utf8");
const identity = "1234";
const item = {itemId:"BV1ab411c7p8", targetUid:"5678", text:"local fixture", message:"recommendation"};
const publishedId = "9007199254741003";
const page = "https://www.bilibili.com/video/" + item.itemId + "/";

function fixture(name) {
    const prev = [];
    const posts = [];
    let verifiedMention = true;
    let mine = identity;
    function comment(body) {
        return {oid:"123",mid:identity,rpid_str:publishedId,ctime:Math.floor(Date.now()/1000),
            content:{message:body,members:verifiedMention ? [{mid:item.targetUid}] : []}};
    }
    async function fetch(url, options) {
        const target = new URL(url);
        assert.equal(options.credentials, "include");
        assert.equal(options.redirect, "error");
        assert.equal(target.origin, "https://api.bilibili.com");
        let data;
        switch (target.pathname) {
        case "/x/web-interface/nav": data = {isLogin:true,mid:mine}; break;
        case "/x/web-interface/view": data = {bvid:item.itemId,aid:123}; break;
        case "/x/web-interface/card": data = {card:{mid:item.targetUid,name:"Fixture Owner"}}; break;
        case "/x/polymer/web-dynamic/v1/feed/space": {
            const cursor = Number(target.searchParams.get("offset") || "0");
            data = {items:prev.slice(cursor,cursor+20),has_more:prev.length>cursor+20,offset:String(cursor+20)};
            break;
        }
        case "/x/v2/reply": {
            const start = (Number(target.searchParams.get("pn")) - 1) * 20;
            data = {replies:prev.slice(start,start+20),page:{count:prev.length}}; break;
        }
        case "/x/v2/reply/reply": data = {root:prev.find(row => row.rpid_str === target.searchParams.get("root"))}; break;
        case "/x/dynamic/feed/create/dyn": {
            assert.equal(options.method,"POST");
            const body = JSON.parse(options.body).dyn_req.content.contents[0].raw_text;
            posts.push(body);
            prev.push({id_str:publishedId, modules:{module_author:{mid:identity,pub_ts:Math.floor(Date.now()/1000)},
                                                   module_dynamic:{desc:{text:body}}}});
            data = {dyn_id_str:publishedId}; break;
        }
        case "/x/v2/reply/add": {
            assert.equal(options.method,"POST");
            assert.equal(options.body.get("csrf"), "a".repeat(32));
            if (name === "mention") assert.equal(JSON.parse(options.body.get("at_name_to_mid"))["Fixture Owner"], item.targetUid);
            posts.push(options.body.get("message"));
            prev.push(comment(posts.at(-1)));
            data = {rpid_str:publishedId,reply:prev.at(-1)}; break;
        }
        default: assert.fail("unexpected endpoint " + target.pathname);
        }
        return new Response(JSON.stringify({code:0,data}));
    }
    const publish = vm.runInNewContext(program, {location:new URL(page), document:{cookie:"bili_jct="+"a".repeat(32)},
                                                   fetch, URLSearchParams, AbortSignal, TextDecoder});
    return {call:(op,plan) => publish(op,name,item,identity,plan), posts, prev,
        changeAccount:() => {mine="4321";}, dropMention:() => {verifiedMention=false;}};
}

for (const name of ["comment","share","mention"]) {
    test(name + " validates account, content and platform receipt with read-only reconciliation", async () => {
        const f = fixture(name);
        const plan = await f.call("prepare");
        assert.equal(f.posts.length,0);
        const receipt = await f.call("submit",plan);
        assert.equal(receipt.id,publishedId);
        assert.equal((await f.call("reconcile",plan)).id,publishedId);
        assert.equal(f.posts.length,1);
        assert.equal(await f.call("reconcile",{...plan,before:[publishedId]}),null);
        f.changeAccount();
        assert.equal(await f.call("submit",plan),null);
        assert.equal(f.posts.length,1);
    });
}
test("an accepted plain-text comment cannot confirm a mention of the intended UID", async () => {
    const f = fixture("mention");
    const plan = await f.call("prepare");
    f.dropMention();
    const hint = await f.call("submit",plan);
    assert.equal(hint.pendingId, publishedId);
    assert.equal(await f.call("reconcile",{...plan, ...hint}),null);
    f.prev[0].content.members = [{mid:item.targetUid}];
    assert.equal((await f.call("reconcile",{...plan, ...hint})).id,publishedId);
    assert.equal(f.posts.length,1);
});

for (const name of ["comment","share"]) {
    test(name+" reads beyond the first page and never submits during receipt recovery", async () => {
        const f = fixture(name);
        const plan = await f.call("prepare");
        await f.call("submit",plan);
        f.prev.unshift(...Array.from({length:72},() => ({ctime:plan.started,modules:{module_author:{pub_ts:plan.started}}})));
        const cursor = await f.call("reconcile",plan);
        assert.ok(cursor.cursor);
        assert.equal((await f.call("reconcile",{...plan,...cursor})).id,publishedId);
        assert.equal(f.posts.length,1);
    });
}
test("later identical text and conflicting rows on different pages cannot confirm an old write", async () => {
    const f = fixture("comment");
    const plan = await f.call("prepare");
    await f.call("submit",plan);
    f.prev[0].ctime = plan.started + 121;
    assert.equal(await f.call("reconcile",plan),null);
    f.prev[0].ctime = plan.started;
    f.prev.push(...Array.from({length:22},() => ({ctime:plan.started})),{...f.prev[0],rpid_str:"345"});
    assert.equal((await f.call("reconcile",plan)).ambiguous,true);
    assert.equal(f.posts.length,1);
});
