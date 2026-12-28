import { bindStyles } from "@elysium/ui";

export function readableWallpaperInk(red:number, green:number, blue:number) {
  const linear = (value:number) => { const s=value/255; return s<=.04045?s/12.92:((s+.055)/1.055)**2.4; };
  const luminance=.2126*linear(red)+.7152*linear(green)+.0722*linear(blue);
  return (luminance+.05)/.057 > 1.05/(luminance+.05) ? "#161616" : "#ffffff";
}

/** Product-owned wallpaper sampling. No image or setting leaves this page. */
export function bindWallpaperInk(root:HTMLElement) {
  const selector=".page-heading h1,.page-heading p,.page-tabs button,.console-toolbar > span,.preview-note,.page-message,.network-action > span";
  const bindings=new Map<HTMLElement,ReturnType<typeof bindStyles>>();
  let pixels:ImageData|undefined, ratio=1, request=0, frame=0, disposed=false;
  const clear=()=>{ for(const binding of bindings.values())binding.dispose();bindings.clear(); };
  function render() {
    frame=0;
    if(!pixels||disposed)return;
    const image=pixels, targets=Array.from(root.querySelectorAll<HTMLElement>(selector));
    const scale=Math.max(innerWidth/(image.width),innerHeight/(image.width/ratio));
    const drawnWidth=image.width*scale, drawnHeight=image.height*scale;
    const left=(innerWidth-drawnWidth)/2, top=(innerHeight-drawnHeight)/2;
    const canvas=getComputedStyle(root).getPropertyValue('--os-canvas').trim()==='#171717'?23:238;
    const visible=new Set<HTMLElement>();
    const updates: Array<[HTMLElement,string]>=[];
    for(const target of targets) {
      const rect=target.getBoundingClientRect();
      if(!rect.width||!rect.height||rect.bottom<0||rect.top>innerHeight)continue;
      visible.add(target);
      // Limit samples to the text's actual line boxes rather than the full-width paragraph.
      const range=document.createRange();range.selectNodeContents(target);
      const boxes=Array.from(range.getClientRects());
      let red=0,green=0,blue=0,count=0;
      for(const box of boxes)for(let y=0;y<3;y++)for(let x=0;x<9;x++) {
        const px=Math.max(0,Math.min(image.width-1,Math.floor((box.x+box.width*(x+.5)/9-left)/scale)));
        const py=Math.max(0,Math.min(image.height-1,Math.floor((box.y+box.height*(y+.5)/3-top)/scale)));
        const i=(py*image.width+px)*4,alpha=image.data[i+3]!/255;
        red+=image.data[i]!*alpha+canvas*(1-alpha);green+=image.data[i+1]!*alpha+canvas*(1-alpha);blue+=image.data[i+2]!*alpha+canvas*(1-alpha);count++;
      }
      if(count)updates.push([target,readableWallpaperInk(red/count,green/count,blue/count)]);
    }
    for(const [target,binding] of bindings)if(!visible.has(target)){binding.dispose();bindings.delete(target);}
    for(const [target,color] of updates) {
      const styles={color,"text-shadow":color==='#161616'?"0 1px 2px #ffffff66":"0 1px 2px #00000088"};
      const binding=bindings.get(target);
      if(binding)binding.update(styles);else bindings.set(target,bindStyles(target,styles));
    }
  }
  const schedule=()=>{if(pixels&&!frame&&!disposed)frame=requestAnimationFrame(render);};
  const observer=new MutationObserver(schedule);
  function stopSampling() {
    observer.disconnect();
    window.removeEventListener('scroll',schedule);
    window.removeEventListener('resize',schedule);
    if(frame)cancelAnimationFrame(frame);
    frame=0;
    pixels=undefined;
    clear();
  }
  return {
    async update(source:string) {
      const current=++request;
      stopSampling();
      if(!source||disposed)return;
      const image=new Image();image.src=source;
      try {
        await image.decode();if(disposed||current!==request)return;
        const canvas=document.createElement('canvas');ratio=image.naturalWidth/image.naturalHeight;
        canvas.width=Math.min(192,image.naturalWidth);canvas.height=Math.max(1,Math.min(4096,Math.round(canvas.width/ratio)));
        ratio=canvas.width/canvas.height;
        const context=canvas.getContext('2d',{willReadFrequently:true});if(!context)return;
        context.drawImage(image,0,0,canvas.width,canvas.height);
        pixels=context.getImageData(0,0,canvas.width,canvas.height);
        observer.observe(root,{subtree:true,childList:true,attributes:true,attributeFilter:["hidden","class","aria-checked"]});
        window.addEventListener('scroll',schedule,{passive:true});
        window.addEventListener('resize',schedule);
        schedule();
      } catch { /* Keep theme text if the optional sampler cannot decode. */ }
    },
    refresh:schedule,
    dispose(){disposed=true;request++;stopSampling();},
  };
}
