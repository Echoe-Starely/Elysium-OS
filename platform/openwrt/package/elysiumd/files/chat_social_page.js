// Invoked in Firefox's content context with a fixed operation and canonical item ID.
(function observe(platform, operation, itemId) {
    const x = platform === "x";
    const origin = x ? "https://x.com" : "https://www.bilibili.com";
    if (operation === "signedOut" && !x && location.origin === "https://passport.bilibili.com") {
        return location.pathname.startsWith("/login") && Boolean(document.querySelector(
            '.login-scan-box,.login-tab-wp,.login-pwd-wp,input[type="password"],[class*="login-qrcode"]'));
    }
    if (location.origin !== origin) return null;
    const text = (element, max = 500) => (element?.innerText || element?.textContent || "").trim().slice(0, max);
    function address(anchor, expectedOrigin, path) {
        if (!anchor) return null;
        try {
            const url = new URL(anchor.href, location.href);
            return url.origin === expectedOrigin && !url.username && !url.password && url.pathname.match(path);
        } catch { return null; }
    }
    if (operation === "signedOut") {
        if (!x) return Boolean(document.querySelector('.header-login-entry,.header-login-entry__btn'));
        return Boolean(document.querySelector('[data-testid="loginButton"]')) ||
            (location.pathname === "/i/flow/login" && Boolean(document.querySelector(
                'input[autocomplete="username"],input[type="password"],[data-testid="LoginForm_Login_Button"]')));
    }
    if (!x && operation === "accountStatus") {
        return fetch("https://api.bilibili.com/x/web-interface/nav", {credentials:"include", redirect:"error",
            cache:"no-store", signal:AbortSignal.timeout(2000)}).then(async response => {
            if (!response.ok || !response.body) return null;
            const reader = response.body.getReader(), decoder = new TextDecoder();
            let raw = "", bytes = 0;
            while (true) {
                const chunk = await reader.read();
                if (chunk.done) break;
                bytes += chunk.value.length;
                if (bytes > 65536) { await reader.cancel(); return null; }
                raw += decoder.decode(chunk.value, {stream:true});
            }
            const result = JSON.parse(raw + decoder.decode());
            const uid = result.data?.mid;
            if (result.code === -101 || result.code === 0 && result.data?.isLogin === false) return {signedOut:true};
            if (typeof uid === "number" && !Number.isSafeInteger(uid)) return null;
            return result.code === 0 && result.data?.isLogin === true && /^[1-9]\d{0,19}$/.test(String(uid))
                ? {identity:String(uid)} : null;
        }).catch(() => null);
    }
    if (operation === "identity") {
        if (x) {
            const link = document.querySelector('a[data-testid="AppTabBar_Profile_Link"]');
            const name = address(link, origin, /^\/([a-z0-9_]{1,15})\/?$/i);
            return name && document.querySelector('[data-testid="SideNav_AccountSwitcher_Button"]') ?
                name[1].toLowerCase() : null;
        }
        for (const link of document.querySelectorAll(
            '.header-entry-mini a[href*="space.bilibili.com"], a.header-entry-mini[href], .header-avatar-wrap[href], .header-avatar-wrap a[href]')) {
            const uid = address(link, "https://space.bilibili.com", /^\/([1-9]\d{0,18})\/?$/);
            if (uid) return uid[1];
        }
        return null;
    }
    // Text, images and timestamps inside an embedded quote belong to its own author.
    function ownElements(card, selector) {
        return [...card.querySelectorAll(selector)].filter(node => {
            const group = node.parentElement?.closest('article[data-testid="tweet"],div[role="link"]');
            return !group || group === card || !card.contains(group);
        });
    }
    function postBody(card) {
        const stamp = ownElements(card, "a[href*='/status/'] time")[0];
        const m = address(stamp?.closest("a"), origin, /^\/([a-z0-9_]{1,15})\/status\/(\d{1,20})\/?$/i);
        if (!m) return null;
        let body = text(ownElements(card, '[data-testid="tweetText"]')[0], 12000);
        if (!body) {
            const photos = ownElements(card, '[data-testid="tweetPhoto"] img');
            const descriptions = photos.map(img => (img.alt || "").trim().slice(0, 500))
                .filter(alt => alt && !/^(image|photo|图片|圖像|画像)$/i.test(alt)).slice(0, 4);
            if (photos.length) body = descriptions.length ? "图片说明：" + descriptions.join("；") : "图片帖，页面未提供图片说明。";
            else if (ownElements(card, 'video,[data-testid="videoPlayer"]').length) body = "视频帖，页面未显示正文。";
        }
        const row = {id: m[2], author: m[1], text: body, url: origin + "/" + m[1] + "/status/" + m[2]};
        const time = Date.parse(stamp.dateTime);
        if (Number.isFinite(time)) row.publishedAt = time / 1000;
        return row;
    }
    function post(card) {
        const row = postBody(card);
        if (!row) return null;
        for (const quote of card.querySelectorAll('div[role="link"], article[data-testid="tweet"]')) {
            const other = postBody(quote);
            if (other && other.id !== row.id) {
                row.quoted = other;
                if (!row.text) row.text = "引用帖，页面未显示附言。";
                break;
            }
        }
        const label = text(ownElements(card, '[data-testid="socialContext"]')[0], 180);
        if (label && /reposted|转发|轉發/i.test(label)) {
            row.kind = "repost";
            row.timelineContext = label;
        }
        return row.text ? row : null;
    }
    if (x) {
        const cards = Array.from(document.querySelectorAll('article[data-testid="tweet"]'))
            .filter(card => !card.parentElement?.closest('article[data-testid="tweet"]')).slice(0, 80);
        if (["snapshot", "scrollFollowing", "newFollowing"].includes(operation) && location.pathname === "/home") {
            const tabs = [...document.querySelectorAll('[role="tablist"] [role="tab"]')];
            const following = tabs.find(tab => /^(following|正在关注|关注中|关注|正在關注|正在跟隨|正在追蹤|フォロー中)$/i.test(text(tab)));
            if (!following) return null;
            if (following.getAttribute("aria-selected") !== "true") {
                if (operation !== "snapshot") return null;
                following.click();
                // Let the caller reload the persisted Following tab, discarding the former timeline DOM.
                return {changedTab: true};
            }
            if (operation === "newFollowing") {
                const first = cards[0];
                if (!first) return false;
                const top = first.closest('main,[role="main"]');
                const control = [...(top?.querySelectorAll('button,[role="button"]') || [])].find(button => {
                    if (button.closest('article') || !(button.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING)
                            || !button.getClientRects().length) return false;
                    const label = (button.getAttribute("aria-label") || text(button)).replace(/\s+/g, " ").trim();
                    return /^(show|see) (?:\d+ (?:new )?|new )(posts?|tweets?)$/i.test(label) ||
                        /^(?:显示|查看|顯示)\s*(?:\d+\s*[条條篇]?\s*(?:最新|新)?|最新|新)(?:帖子|贴文|貼文|推文)$/.test(label);
                });
                if (control) control.click();
                return Boolean(control);
            }
            if (operation === "scrollFollowing") {
                const tail = cards.at(-1);
                if (!tail) return null;
                const top = tail.getBoundingClientRect().top;
                tail.scrollIntoView({block:"start",behavior:"instant"});
                return Math.abs(top - tail.getBoundingClientRect().top) > 1 || Boolean(document.querySelector(
                    'main [role="progressbar"], main [aria-busy="true"]'));
            }
            const items = cards.map(post).filter(Boolean);
            return items.length || document.querySelector('[data-testid="emptyState"]') ?
                {url: origin + "/home", items} : null;
        }
        if (operation !== "material" || !new RegExp("/status/" + itemId + "/?$").test(location.pathname)) return null;
        const root = cards.find(card => post(card)?.id === itemId);
        if (!root) return null;
        const source = post(root);
        const result = {thread: [{...source, relation: "root"}], sources: [{id: itemId, url: source.url}]};
        // Replies below the requested post belong to its conversation. Some cards above it are ancestors.
        const recommendations = [...document.querySelectorAll('main h2,main [role="heading"]')].find(heading =>
            (root.compareDocumentPosition(heading) & Node.DOCUMENT_POSITION_FOLLOWING) &&
            /^(discover more|more posts|more from x|发现更多|更多帖子|探索更多|查看其他貼文)$/i.test(text(heading)));
        for (const card of cards.slice(cards.indexOf(root) + 1)) {
            if (recommendations && (recommendations.compareDocumentPosition(card) & Node.DOCUMENT_POSITION_FOLLOWING)) break;
            const row = post(card);
            if (row && row.id !== itemId) result.thread.push({...row, relation: "conversation"});
        }
        if (source.quoted) result.quoted = source.quoted;
        return result;
    }
    if (operation === "snapshot" && location.pathname === "/") {
        const items = new Map();
        for (const link of document.querySelectorAll('a[href*="/video/BV"]')) {
            const m = address(link, origin, /^\/video\/(BV[a-zA-Z0-9]{10})\/?$/);
            if (!m || items.has(m[1])) continue;
            const card = link.closest(".bili-video-card, .video-card, article");
            const heading = card?.querySelector(".bili-video-card__info--tit, h3, h2");
            const title = (heading?.title || text(heading) || link.title || text(link)).trim().slice(0, 240);
            if (title) {
                items.set(m[1], {id: m[1], title, author: text(card?.querySelector(
                    ".bili-video-card__info--author, .up-name")), url: origin + "/video/" + m[1] + "/"});
            }
            if (items.size >= 60) break;
        }
        return items.size ? {url: origin + "/", items: [...items.values()]} : null;
    }
    if (location.pathname.split("/")[2] !== itemId || !location.pathname.startsWith("/video/")) return null;
    const video = document.querySelector(".bpx-player-video-wrap video, #bilibili-player video, video");
    if (!video) return null;
    if (operation === "play") {
        video.muted = true;
        video.play().catch(() => {});
        return {at: video.currentTime};
    }
    if (operation === "playback") return {at: video.currentTime, paused: video.paused, ended: video.ended};
    if (operation === "frameTarget") {
        if (video.readyState < 2 || video.seeking || !video.videoWidth || !video.getClientRects().length) return null;
        return {element: video, at: video.currentTime};
    }
    if (operation === "seek") {
        const fraction = arguments[3];
        if (!Number.isFinite(fraction) || fraction <= 0 || fraction >= 1 ||
            !Number.isFinite(video.duration) || video.duration < 4) return null;
        const seconds = video.duration * fraction;
        video.currentTime = seconds;
        return {at:seconds};
    }
    if (operation === "captions") {
        // Some Bilibili players render their own captions instead of exposing native TextTracks.
        return (async () => {
            const deadline = AbortSignal.timeout(4500);
            async function json(url, credentials) {
                const response = await fetch(url, {credentials, redirect:"error", signal:deadline});
                if (!response.ok || !response.body) return null;
                const reader = response.body.getReader(), decoder = new TextDecoder();
                let count = 0, body = "";
                while (true) {
                    const part = await reader.read();
                    if (part.done) break;
                    count += part.value.length;
                    if (count > 1024 * 1024) { await reader.cancel(); return null; }
                    body += decoder.decode(part.value, {stream:true});
                }
                return JSON.parse(body + decoder.decode());
            }
            const api = "https://api.bilibili.com";
            const view = await json(api + "/x/web-interface/view?bvid=" + itemId, "include");
            const aid = view?.data?.aid;
            if (view?.code !== 0 || view.data?.bvid !== itemId || !Number.isSafeInteger(aid) || aid <= 0) return null;
            const params = new URLSearchParams({oid:String(aid),pid:String(aid),context_ext:'{"video_type":1}',
                type:"1",cur_production_type:"0",preferred_language:"ai-zh",playlist_switch:"0"});
            const metadata = await json(api + "/x/v2/subtitle/web/view?" + params, "include");
            const tracks = metadata?.data?.subtitle?.subtitles;
            if (metadata?.code !== 0 || !Array.isArray(tracks)) return null;
            for (const track of tracks.slice(0, 8)) {
                if (typeof track.subtitle_url !== "string") continue;
                const url = new URL(track.subtitle_url, origin);
                if (url.protocol !== "https:" || url.port || url.username || url.password ||
                    !/(^|\.)(?:hdslb\.com|bilibili\.com|biliimg\.com)$/.test(url.hostname)) continue;
                const response = await json(url.href, "omit");
                if (!Array.isArray(response?.body)) continue;
                const subtitles = response.body.slice(0, 650).flatMap(cue =>
                    Number.isFinite(cue.from) && Number.isFinite(cue.to) && typeof cue.content === "string" &&
                    cue.content.trim() ? [{start:cue.from,end:cue.to,content:cue.content.slice(0, 500)}] : []);
                if (subtitles.length) return {subtitles,language:String(track.lan || "").slice(0,32)};
            }
            return null;
        })();
    }
    if (operation !== "material" || video.readyState < 2 || video.seeking || !video.videoWidth) return null;
    const result = {subtitles: [], frames: [], sources: [{id: itemId, url: origin + "/video/" + itemId + "/"}]};
    for (const track of Array.from(video.textTracks || [])) {
        if (track.kind !== "subtitles" && track.kind !== "captions") continue;
        if (track.mode === "disabled") track.mode = "hidden";
        for (const cue of Array.from(track.cues || []).slice(0, 400)) {
            if (typeof cue.text === "string" && cue.text.trim()) {
                result.subtitles.push({start: cue.startTime, end: cue.endTime, content: cue.text.slice(0, 1000)});
            }
        }
        if (result.subtitles.length) { result.language = track.language; break; }
    }
    try {
        const canvas = document.createElement("canvas");
        canvas.width = Math.min(480, video.videoWidth);
        canvas.height = Math.max(1, Math.min(480, Math.round(canvas.width * video.videoHeight / video.videoWidth)));
        canvas.getContext("2d").drawImage(video, 0, 0, canvas.width, canvas.height);
        const dataUrl = canvas.toDataURL("image/jpeg", 0.72);
        if (dataUrl.startsWith("data:image/jpeg;base64,") && dataUrl.length < 348000) {
            result.frames.push({at: video.currentTime, dataUrl});
        }
    } catch { /* Cross-origin pixels may be unreadable. Keep only the available evidence. */ }
    return result;
})
