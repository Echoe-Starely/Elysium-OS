"""Run the production observer against local DOM, video and subtitle fixtures in headless Chromium."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

FILES = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files"
EDGE = Path(os.environ.get("ProgramFiles(x86)", "/none")) / "Microsoft/Edge/Application/msedge.exe"
BROWSER = next((str(p) for p in (shutil.which("chromium"), shutil.which("google-chrome"), EDGE)
                if p and Path(p).is_file()), None)

FIXTURE = """
const check = (value, name) => { if (!value) throw new Error(name); };
const location = new URL("https://x.com/home");
const body = html => document.getElementById("fixture").innerHTML = html;
const article = (id, name) => '<article data-testid="tweet"><a href="https://x.com/'+name+'/status/'+id+
  '"><time datetime="2024-03-01T00:00:00Z"></time></a><div data-testid="tweetText">visible '+id+'</div></article>';
body('<a data-testid="AppTabBar_Profile_Link" href="https://x.com/Reader"></a><i data-testid="SideNav_AccountSwitcher_Button"></i>');
const identity = observe("x", "identity");
check(identity === "reader", "authenticated identity");
document.querySelector("a").href = "https://x.com.invalid/reader";
check(!observe("x","identity"), "foreign profile link");
body('<div role="tablist"><button role="tab" aria-selected="true">For you</button><button role="tab" aria-selected="false">Following</button></div>'+article("123","Alice"));
check(observe("x", "snapshot").changedTab, "following selection must precede capture");
document.querySelectorAll("button")[1].setAttribute("aria-selected","true");
check(observe("x","snapshot").items[0].id === "123", "following DOM");
const quotedArticle = document.querySelector("article");
quotedArticle.insertAdjacentHTML("beforeend", '<div role="link">'+article("500","QuotedUser")+'</div>');
quotedArticle.insertAdjacentHTML("afterbegin", '<div data-testid="socialContext">Reader reposted</div>');
const repost = observe("x","snapshot").items;
check(repost.length === 1 && repost[0].id === "123" && repost[0].text === "visible 123" &&
    repost[0].quoted.id === "500" && repost[0].quoted.author === "QuotedUser" &&
    repost[0].kind === "repost" && repost[0].timelineContext === "Reader reposted", "distinct repost and embedded quote");
quotedArticle.querySelector('[data-testid="tweetText"]').remove();
check(observe("x","snapshot").items[0].text !== "visible 500", "quote text never attributed to the enclosing author");
quotedArticle.insertAdjacentHTML("beforeend", '<div data-testid="tweetPhoto"><img alt="工艺图纸"></div>');
check(observe("x","snapshot").items[0].text.includes("工艺图纸"), "accessible media-only post");
const refresh=document.createElement("button");
refresh.textContent="Show 3 new posts";
refresh.onclick=()=>refresh.dataset.clicked="yes";
document.querySelector("article").before(refresh);
check(observe("x","newFollowing") && refresh.dataset.clicked==="yes","new Following items");
location.pathname="/Alice/status/123";
body(article("123","Alice") + article("124","Bob") + '<h2>Discover more</h2>' + article("125","Elsewhere"));
const thread=observe("x","material","123").thread;
check(thread.length===2 && thread[1].author==="Bob","conversation material");
location.href="https://www.bilibili.com/";
body('<a class="header-avatar-wrap" href="https://space.bilibili.com/12345"></a>'+
  '<article><a href="https://www.bilibili.com/video/BV1ab411c7p8/"></a><h3>Local video</h3></article>'+
  '<article><a href="https://other.invalid/video/BV1ab411c7p9/">offsite</a></article>');
check(observe("bilibili","identity")==="12345","Bilibili avatar identity");
const items=observe("bilibili","snapshot").items;
check(items.length===1 && items[0].title==="Local video","Bilibili discovery");
location.pathname="/video/BV1ab411c7p8/";
body('<video></video>');
const video=document.querySelector("video");
const track=video.addTextTrack("captions","English","en");
track.mode="hidden";
track.addCue(new VTTCue(0,1,"local subtitle"));
// The local fixture supplies decoded-player metadata. No external stream is opened.
Object.defineProperties(video,{readyState:{value:3},videoWidth:{value:160},videoHeight:{value:90}});
const material=observe("bilibili","material","BV1ab411c7p8");
check(material.subtitles[0].content==="local subtitle","native text-track cue");
check(!observe("bilibili","material","BV1ab411c7p9"),"unrelated video");
location.href="https://www.bilibili.com.invalid/";
check(!observe("bilibili","snapshot"),"foreign document");
"""


@unittest.skipUnless(BROWSER, "Chromium or Edge is required for actual DOM fixture checks")
class PageTests(unittest.TestCase):
    def test_browser_dom_observations(self):
        observer = (FILES / "chat_social_page.js").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            html = Path(tmp) / "fixture.html"
            html.write_text('<meta charset=utf-8><main id=fixture></main><output id=result></output>'
                            '<script>try {const observe=' + observer + ";\n" + FIXTURE +
                            'document.querySelector("output").textContent="PASS"} catch(e) {'
                            'document.querySelector("output").textContent="FAIL "+e.message}</script>', encoding="utf-8")
            proc = subprocess.run([BROWSER, "--headless", "--disable-gpu", "--no-first-run",
                                   "--disable-background-networking", "--disable-component-update",
                                   "--host-resolver-rules=MAP * ~NOTFOUND", "--proxy-server=http://127.0.0.1:9",
                                   "--user-data-dir=" + str(Path(tmp) / "profile"), "--dump-dom", html.as_uri()],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=50)
            result = re.search(r'<output id="result">([^<]*)</output>', proc.stdout.decode("utf-8", errors="replace"))
            self.assertEqual(result.group(1) if result else "No DOM returned (exit %d)" % proc.returncode, "PASS")


if __name__ == "__main__":
    unittest.main()
