// Build a single independently replaceable ES module per native app. Its
// styles, images, private components and API client travel together.
import {build} from "vite";
import vue from "@vitejs/plugin-vue";
import {fileURLToPath} from "node:url";
import {mkdir, writeFile} from "node:fs/promises";
import {join} from "node:path";
const root=fileURLToPath(new URL(".",import.meta.url));
const apps={world:"WorldPage",chat:"ChatPage"};
const target=process.argv[2];
if(target&&!Object.hasOwn(apps,target))throw new Error("Unknown application");
const shared={vue:"vue","@elysium/ui":"ui",authGateway:"auth",language:"language",appearance:"appearance"};
const key=id=>id==="@elysium/ui"||id==="vue"?id:id.replaceAll("\\","/").match(/(?:^|\/)(authGateway|language|appearance)(?:\.ts)?$/)?.[1];
const hostModules={
 name:"elysium-host",enforce:"pre",
 resolveId(id){
  const name=shared[key(id)];
  if(name)return {id:"elysium-host-"+name,external:true};
 }
};
const globals=Object.fromEntries(Object.values(shared).map(n=>["elysium-host-"+n,"ElysiumHost."+n]));
for(const [id,name] of Object.entries(apps)){
 if(target&&id!==target)continue;
 const output=await build({configFile:false,root,publicDir:false,plugins:[hostModules,vue({template:{compilerOptions:{isCustomElement:t=>t.startsWith("eu-")}}})],
  define:{"process.env.NODE_ENV":JSON.stringify("production")},
  build:{write:false,cssCodeSplit:false,lib:{entry:join(root,"src/pages/"+name+".vue"),formats:["iife"],name:"ElysiumPage"},
    rollupOptions:{output:{globals}}}});
 const files=(Array.isArray(output)?output[0]:output).output;
 const chunks=files.filter(f=>f.type==="chunk");
 if(chunks.length!==1)throw Error("An application must not reference OS chunks");
 if(!chunks[0].code.includes("ElysiumHost.auth")||chunks[0].code.includes("ElysiumHost.undefined"))
  throw Error("Application does not resolve platform bindings");
 const css=files.filter(f=>f.fileName.endsWith(".css")).map(f=>f.source).join("\n");
 const dir=join(root,"dist/assets");
 await mkdir(dir,{recursive:true});
 await writeFile(join(dir,"elysium-"+id+".js"),[
  "const ElysiumHost=globalThis.__elysiumHostV1;",
  chunks[0].code,
  'const tag=document.createElement("style");tag.dataset.application="'+id+'";',
  "tag.textContent="+JSON.stringify(css)+";document.head.appendChild(tag);",
  "export default ElysiumPage.default || ElysiumPage;"
 ].join("\n"));
}
