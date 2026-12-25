"""Private profile WebDriver transport and frame-bound input for the native Firefox engine."""
import base64
import contextlib
import json
import os
import secrets
import socket
import stat
import struct
import subprocess
import time

MAX = 8*1024*1024
SIZE = (960,720)
KEYS = {"Enter":"\ue007","Tab":"\ue004","Backspace":"\ue003","Delete":"\ue017","Escape":"\ue00c",
        "ArrowLeft":"\ue012","ArrowUp":"\ue013","ArrowRight":"\ue014","ArrowDown":"\ue015"}
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"
# Marionette serializes elements as native stable references. Replacing a
# visually identical field therefore invalidates the old authorization for input.
SURFACE = """
const visible = el => {const r=el.getBoundingClientRect(),s=getComputedStyle(el);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'};
let budget=300;
function controlsIn(doc,depth){
 const out=[];
 for(const el of doc.querySelectorAll('a[href],input:not([type=hidden]),button,select,textarea,[role=button],[contenteditable=true],iframe')){
  if(budget===0)break;
  if(!visible(el))continue;
  budget--;
  const r=el.getBoundingClientRect(),item=[el,el.tagName,el.type||'',el.disabled||false,el.readOnly||false,
    el.getAttribute('href')||'',el.getAttribute('autocomplete')||'',r.x,r.y,r.width,r.height];
  if(el.tagName==='IFRAME'&&depth<4){
   try{const sub=el.contentDocument;if(sub&&sub.location.origin===location.origin)
    item.push(sub.documentURI,sub.activeElement,sub.defaultView.performance.timeOrigin,controlsIn(sub,depth+1))}catch{}
  }
  out.push(item);
 }
 return out;
}
const controls=controlsIn(document,0);
return {uri:document.documentURI,origin:location.origin,epoch:performance.timeOrigin,width:innerWidth,height:innerHeight,
 outerWidth,outerHeight,scrollX,scrollY,active:document.activeElement,controls};
"""
INSERT = """
const root=arguments[0], allowed=arguments[1], text=arguments[2];
let doc=document;
if (doc.documentURI!==root || !allowed.includes(doc.location.origin)) return false;
for(let depth=0;depth<8;depth++){
  const el=doc.activeElement;
  if (!el || !allowed.includes(doc.location.origin)) return false;
  if(el.tagName==='IFRAME' || el.tagName==='FRAME'){
    try{ doc=el.contentDocument; }catch{return false;}
    if(!doc || !allowed.includes(doc.location.origin))return false;
    continue;
  }
  if(el.disabled || el.readOnly || !(el.tagName==='TEXTAREA'||el.isContentEditable||
    (el.tagName==='INPUT'&&['text','email','password','search','tel','url','number'].includes(el.type))))return false;
  return doc.execCommand('insertText',false,text);
}
return false;
"""
class BrowserError(Exception):
    pass


class Firefox:
    executable = "/opt/elysium/firefox/firefox"

    def __init__(self, directory, origins, proxy_port):
        self.directory = directory
        self.origins = origins
        self.proxy_port = proxy_port
        self.process = self.sock = self.stream = self.surface = self.frame_id = None
        self.seq = 0

    def start(self):
        directory = self.directory
        endpoint = directory / "elysium-control.sock"
        if os.path.lexists(endpoint):
            info = endpoint.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
                raise BrowserError("browser_identity")
            endpoint.unlink()
        prefs = {"marionette.port":0,"remote.prefs.recommended":False,"network.proxy.type":1,
                 "network.proxy.socks":"127.0.0.1","network.proxy.socks_port":self.proxy_port,
                 "network.proxy.socks_version":5,"network.proxy.socks_remote_dns":True,
                 "network.proxy.no_proxies_on":"","network.proxy.allow_hijacking_localhost":True,
                 "network.captive-portal-service.enabled":False,"network.connectivity-service.enabled":False,
                 "media.peerconnection.enabled":False,"signon.rememberSignons":False,
                 "browser.shell.checkDefaultBrowser":False,"browser.startup.homepage_override.mstone":"ignore",
                 "browser.aboutwelcome.enabled":False,"browser.cache.disk.enable":False,
                 "permissions.default.camera":2,"permissions.default.microphone":2,"permissions.default.geo":2,
                 "services.settings.server":"","app.update.auto":False,"app.normandy.enabled":False,"network.trr.mode":5,
                 "datareporting.healthreport.uploadEnabled":False,"toolkit.telemetry.enabled":False}
        args = [self.executable,"--headless","--no-remote","--marionette","--profile",str(directory)]
        args.append("about:blank")
        (directory/"user.js").write_text("".join("user_pref(%s,%s);\n"%(json.dumps(k),json.dumps(v)) for k,v in prefs.items()))
        self.process = subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,env={"HOME":str(directory),"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"})
        path = directory/"elysium-control.sock"
        self.sock = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(22)
        deadline = time.monotonic()+15
        while True:
            try:
                info = path.lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
                    raise BrowserError("browser_identity")
                self.sock.connect(str(path))
                break
            except (FileNotFoundError,ConnectionRefusedError):
                if self.process.poll() is not None or time.monotonic()>=deadline:
                    raise BrowserError("browser_unavailable") from None
                time.sleep(.05)
        self.stream = self.sock.makefile("rb")
        hello = self.receive()
        if hello.get("applicationType")!="gecko" or hello.get("marionetteProtocol")!=3:
            raise BrowserError("browser_identity")
        self.rpc("WebDriver:NewSession",{"acceptInsecureCerts":False,"pageLoadStrategy":"eager"})
        self.rpc("WebDriver:SetTimeouts",{"pageLoad":20000,"script":8500,"implicit":0})
        for _ in range(4):
            size = self.script("return [innerWidth,innerHeight,outerWidth,outerHeight]")
            if tuple(size[:2])==SIZE:
                break
            self.rpc("WebDriver:SetWindowRect",{"width":960+size[2]-size[0],"height":720+size[3]-size[1]})

    def receive(self):
        digits = bytearray()
        while len(digits)<=8:
            char = self.stream.read(1)
            if char==b":" and digits and int(digits)<=MAX:
                return json.loads(self.stream.read(int(digits)))
            if not char.isdigit():
                break
            digits.extend(char)
        raise BrowserError("browser_protocol")

    def rpc(self, method, params):
        self.seq += 1
        blob = json.dumps([0,self.seq,method,params],ensure_ascii=False).encode()
        self.sock.sendall(str(len(blob)).encode()+b":"+blob)
        response = self.receive()
        if not isinstance(response,list) or len(response)!=4 or response[:2] != [1,self.seq]:
            raise BrowserError("browser_protocol")
        if response[2]:
            err = BrowserError("browser_action")
            err.method, err.remote_error = method, response[2]
            raise err
        return response[3]

    def script(self,js,*args):
        self.rpc("WebDriver:SwitchToFrame",{"id":None})
        result = self.rpc("WebDriver:ExecuteScript",{"script":js,"args":list(args),"newSandbox":False,"sandbox":None})
        return result["value"]

    def async_script(self, js, *args):
        self.rpc("WebDriver:SwitchToFrame", {"id": None})
        result = self.rpc("WebDriver:ExecuteAsyncScript", {"script": js, "args": list(args),
                                                           "newSandbox": False, "sandbox": None})
        return result["value"]

    def visible(self, adjust=False):
        state = self.script(SURFACE)
        if not isinstance(state, dict):
            raise BrowserError("website_stale_frame")
        if state.get("origin") not in self.origins or not state.get("uri","").startswith(state["origin"]+"/"):
            raise BrowserError("website_origin")
        if (state["width"],state["height"])!=SIZE:
            if adjust:
                self.rpc("WebDriver:SetWindowRect",{"width":960+state["outerWidth"]-state["width"],
                                                    "height":720+state["outerHeight"]-state["height"]})
            raise BrowserError("website_stale_frame")
        return state

    def frame(self):
        last_error = None
        for _ in range(20):
            try:
                before = self.visible(adjust=True)
                png = self.rpc("WebDriver:TakeScreenshot",{"id":None,"full":False,"scroll":False,"hash":False})["value"]
                after = self.visible(adjust=True)
            except BrowserError as exc:
                # A navigation may replace the compositor before its first paint.
                # Only retry observation; an input operation is consumed once.
                self.surface = None
                last_error = exc
                time.sleep(.1)
                continue
            if before!=after:
                time.sleep(.04)
                continue
            if not isinstance(png,str) or len(png)>4*1024*1024-30:
                raise BrowserError("website_frame")
            header = base64.b64decode(png[:32],validate=True)
            if header[:8]!=b"\x89PNG\r\n\x1a\n" or struct.unpack("!II",header[16:24])!=SIZE:
                raise BrowserError("website_frame")
            if self.surface!=after:
                self.frame_id=secrets.token_hex(16)
            self.surface=after
            return {"width":960,"height":720,"frameId":self.frame_id,"image":"data:image/png;base64,"+png}
        self.surface = None
        raise last_error or BrowserError("website_stale_frame")

    def act(self, action):
        if action.get("type")=="refresh":
            return self.frame()
        if not self.frame_id or self.frame_id!=action.get("frameId") or self.visible()!=self.surface:
            self.surface = None
            raise BrowserError("website_stale_frame")
        uri = self.surface["uri"]
        self.surface=self.frame_id=None
        typ = action.get("type")
        if typ=="text":
            value = action.get("text")
            if (not isinstance(value,str) or not 0<len(value)<=4096 or any(ord(c)<32 for c in value)
                or not self.script(INSERT,uri,list(self.origins),value)):
                raise BrowserError("website_focus")
        elif typ in ("click","drag"):
            def move(x,y):
                if not all(type(n) in (int,float) and 0<=n<cap for n,cap in ((x,960),(y,720))):
                    raise BrowserError("browser_request")
                trusted = self.script("""
                  const el=document.elementFromPoint(arguments[0],arguments[1]);
                  if (!el||document.documentURI!==arguments[3]) return false;
                  if (!['IFRAME','FRAME'].includes(el.tagName))return true;
                  try { return !!el.contentDocument && arguments[2].includes(el.contentDocument.location.origin) } catch { return false }
                  """,x,y,list(self.origins),uri)
                if not trusted:
                    raise BrowserError("website_focus")
                return {"type":"pointerMove","duration":0,"origin":"viewport","x":int(x),"y":int(y)}
            actions = [move(action.get("x"),action.get("y")),{"type":"pointerDown","button":0}]
            if typ=="drag":
                actions.append(move(action.get("toX"),action.get("toY")))
            actions.append({"type":"pointerUp","button":0})
            self.rpc("WebDriver:PerformActions",{"actions":[{"type":"pointer","id":"mouse","parameters":{"pointerType":"mouse"},"actions":actions}]})
        elif typ=="key" and action.get("key") in KEYS:
            # A cross-origin frame may display a challenge. Never send keys into that origin.
            if not self.script("return !['IFRAME','FRAME'].includes(document.activeElement?.tagName)"):
                raise BrowserError("website_focus")
            value = KEYS[action["key"]]
            self.rpc("WebDriver:PerformActions",{"actions":[{"type":"key","id":"keys","actions":[
                {"type":"keyDown","value":value},{"type":"keyUp","value":value}]}]})
        elif typ=="scroll" and type(action.get("deltaY")) is int and abs(action["deltaY"])<=1440:
            self.rpc("WebDriver:PerformActions",{"actions":[{"type":"wheel","id":"wheel","actions":[{
                "type":"scroll","x":480,"y":360,"origin":"viewport","deltaX":0,"deltaY":action["deltaY"],"duration":0}]}]})
        else:
            raise BrowserError("browser_request")
        return self.frame()

    def close(self):
        if self.stream and self.process.poll() is None:
            # Let Firefox flush the account profile and the user's selected tab.
            with contextlib.suppress(OSError,BrowserError,EOFError,ValueError):
                self.sock.settimeout(3)
                self.rpc("Marionette:Quit",{"flags":["eAttemptQuit"]})
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self.process.wait(3)
        if self.stream:
            self.stream.close()
        if self.sock:
            self.sock.close()
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
