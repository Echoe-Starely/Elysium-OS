// Fixed Bilibili account operations. Web credentials stay in the Firefox content context.
(async function publish(operation, name, item, identity, plan) {
    const origin = "https://www.bilibili.com";
    if (location.origin !== origin || location.pathname.split("/")[2] !== item.itemId) return null;
    const id = value => {
        if (typeof value === "number" && !Number.isSafeInteger(value)) return "";
        const result = String(value ?? "");
        return /^[1-9]\d{0,19}$/.test(result) ? result : "";
    };
    const deadline = AbortSignal.timeout(6500);
    async function api(path, options = {}) {
        const response = await fetch("https://api.bilibili.com" + path, {
            ...options, credentials: "include", redirect: "error", cache: "no-store", signal: deadline
        });
        if (!response.ok || !response.body) throw Error("response");
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let bytes = 0, text = "";
        while (true) {
            const part = await reader.read();
            if (part.done) break;
            bytes += part.value.length;
            if (bytes > 1024 * 1024) { await reader.cancel(); throw Error("response"); }
            text += decoder.decode(part.value, {stream:true});
        }
        const json = JSON.parse(text + decoder.decode(), (key, value, context) =>
            typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value)
                ? (context?.source || null) : value);
        if (!json || !Number.isInteger(json.code)) throw Error("response");
        return json;
    }
    function commentMatch(row, target) {
        if (!row) return [];
        const rid = id(row.rpid_str || row.rpid);
        const atUsers = row.content?.members;
        const correctMention = name !== "mention" || (Array.isArray(atUsers) &&
            atUsers.some(member => id(member.mid) === item.targetUid));
        return rid && correctMention && id(row.oid) === target.aid && id(row.mid) === identity &&
            row.content?.message === target.body ? [{id:rid, time:Number(row.ctime)}] : [];
    }
    async function matches(target, cursor = "") {
        if (name === "share") {
            const endpoint = "/x/polymer/web-dynamic/v1/feed/space?host_mid=" + identity;
            const data = await api(endpoint + (cursor ? "&offset="+encodeURIComponent(cursor) : ""));
            if (data.code !== 0 || !Array.isArray(data.data?.items)) return null;
            const rows = data.data.items.slice(0, 40).flatMap(row => {
                const {module_author: author, module_dynamic: content} = row.modules || {};
                const body = content?.desc?.text ?? content?.major?.opus?.summary?.text;
                const rid = id(row.id_str);
                return rid && id(author?.mid) === identity && body === target.body ?
                    [{id:rid, time:Number(author.pub_ts)}] : [];
            });
            const next = String(data.data.offset || "");
            const older = data.data.items.length > 0 && data.data.items.every(row => {
                const time = row.modules?.module_author?.pub_ts;
                return Number.isFinite(time) && time < target.started;
            });
            return {rows, older, next:data.data.has_more && /^[\w/+=:-]{1,160}$/.test(next) && next !== cursor ? next : ""};
        }
        const page = /^\d{1,5}$/.test(cursor) ? Number(cursor) : 1;
        const data = await api("/x/v2/reply?type=1&sort=0&pn="+page+"&ps=20&oid=" + target.aid);
        if (data.code !== 0 || !data.data) return null;
        const rows = data.data.replies ?? [];
        if (!Array.isArray(rows)) return null;
        const count = data.data.page?.count;
        const more = Number.isSafeInteger(count) ? page * 20 < count : rows.length >= 20;
        return {rows:rows.slice(0, 20).flatMap(row => commentMatch(row, target)),
                older:rows.length > 0 && rows.every(row => Number.isFinite(row.ctime) && row.ctime < target.started),
                next:more && rows.length && page < 99999 ? String(page + 1) : ""};
    }
    const nav = await api("/x/web-interface/nav");
    if (nav.code !== 0 || nav.data?.isLogin !== true || id(nav.data.mid) !== identity) return null;
    if (operation === "prepare") {
        const view = await api("/x/web-interface/view?bvid=" + item.itemId);
        if (view.code !== 0 || view.data?.bvid !== item.itemId || !id(view.data.aid)) return null;
        const target = {aid:id(view.data.aid), body:item.text || "", started:Math.floor(Date.now()/1000)};
        if (name === "share") target.body = (item.message ? item.message + "\n" : "") + origin + "/video/" + item.itemId + "/";
        if (name === "mention") {
            const card = await api("/x/web-interface/card?mid=" + item.targetUid);
            const user = card.data?.card;
            if (card.code !== 0 || id(user?.mid) !== item.targetUid || typeof user.name !== "string" ||
                    !user.name.trim() || user.name.length > 64 || /[\r\n@]/.test(user.name)) return null;
            target.mentionName = user.name;
            target.body = "@" + user.name + " " + item.text;
        }
        if (!target.body || target.body.length > 1000) return null;
        const existing = await matches(target);
        return existing && {...target, before:existing.rows.map(row => row.id)};
    }
    if (operation === "reconcile") {
        if (plan.ambiguous) return null;
        if (name !== "share" && plan.pendingId) {
            const detail = await api("/x/v2/reply/reply?type=1&pn=1&ps=1&oid=" + plan.aid + "&root=" + plan.pendingId);
            if (detail.code === 0 && commentMatch(detail.data?.root, plan).some(row => row.id === plan.pendingId)) {
                return {id:plan.pendingId};
            }
        }
        let cursor = plan.cursor || "";
        let candidate = plan.candidate || "";
        for (let page = 0; page < 3; page++) {
            const listing = await matches(plan, cursor);
            if (!listing) return null;
            const found = listing.rows.filter(row => plan.pendingId ? row.id === plan.pendingId :
                !plan.before.includes(row.id) && Number.isFinite(row.time) &&
                row.time >= plan.started && row.time <= plan.started + 120);
            if (plan.pendingId && found.length) return {id:plan.pendingId};
            for (const row of found) {
                if (candidate && row.id !== candidate) return {ambiguous:true};
                candidate = row.id;
            }
            cursor = listing.next;
            if (!cursor || !plan.pendingId && listing.older) {
                return candidate ? {id:candidate} : plan.cursor ? {cursor:""} : null;
            }
        }
        return {cursor,candidate};
    }
    if (operation !== "submit") return null;
    const csrf = document.cookie.split(/;\s*/).find(field => field.startsWith("bili_jct="))?.slice(9);
    if (!csrf || !/^[a-f0-9]{32}$/i.test(csrf)) return {rejected:true};
    if (name === "share") {
        const result = await api("/x/dynamic/feed/create/dyn?csrf="+encodeURIComponent(csrf), {
            method:"POST", headers:{"Content-Type":"application/json"},
            body:JSON.stringify({dyn_req:{scene:1, content:{contents:[{type:1,biz_id:"",raw_text:plan.body}]},
                                         meta:{app_meta:{from:"create.dynamic.web",mobi_app:"web"}}}})
        });
        return result.code === 0 ? {id:id(result.data?.dyn_id_str || result.data?.dyn_id)} : {rejected:true};
    }
    const body = new URLSearchParams({type:"1",oid:plan.aid,message:plan.body,plat:"1",csrf});
    if (name === "mention") body.set("at_name_to_mid", JSON.stringify({[plan.mentionName]: item.targetUid}));
    const result = await api("/x/v2/reply/add", {method:"POST",body});
    if (result.code !== 0) return {rejected:true};
    const reply = result.data?.reply;
    const published = id(result.data?.rpid_str || result.data?.rpid || reply?.rpid_str || reply?.rpid);
    if (reply && (id(reply.oid) !== plan.aid || id(reply.mid) !== identity || reply.content?.message !== plan.body)) {
        return published ? {pendingId:published} : null;
    }
    // Posting a comment and delivering a real mention are separate observations.
    if (name === "mention" && !reply?.content?.members?.some(member => id(member.mid) === item.targetUid)) {
        return published ? {pendingId:published} : null;
    }
    return published ? {id:published} : null;
})
