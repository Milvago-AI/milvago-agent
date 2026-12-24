// Shows, in a finished answer, the person's own value in place of its marker. The site must
// not read it: the marker stays in the page, and the value is drawn by CSS inside a closed
// shadow tree created here. As text it could be selected or probed with `window.find()`,
// which looks into closed trees too.
(()=>{
 const STYLE=`:host{all:initial!important;display:inline!important;font-size:inherit!important;font-weight:inherit!important;line-height:inherit!important;color:inherit!important;-webkit-user-select:none!important;user-select:none!important}
slot{font-size:0}
.value{font-family:monospace;font-size:.95em;padding:0 .25em;border-radius:3px;background:rgba(255,178,36,.24);border-bottom:2px solid #D9901A;cursor:help;overflow-wrap:anywhere;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.value::before{content:attr(data-value)}
.value:focus-visible{outline:2px solid #6E8BFF;outline-offset:2px}
.tip{all:initial;position:fixed;inset:auto;box-sizing:border-box;width:max-content;max-width:min(320px,calc(100vw - 16px));margin:0;padding:12px 14px;border:1px solid #344154;border-radius:6px;background:#1B2432;color:#F4F6FA;font:400 13px/1.45 MilvagoInter,system-ui,sans-serif;z-index:2147483647}
.tip[hidden]{display:none}
.tip strong{display:block;margin-bottom:4px;font-weight:600}
.tip button{all:unset;display:block;margin-top:10px;padding:5px 10px;border:1px solid #4B5A70;border-radius:3px;font-weight:500;cursor:pointer}
.tip button:hover{border-color:#6E8BFF}
.tip button:focus-visible{outline:2px solid #6E8BFF;outline-offset:2px}
.tip[data-theme=light]{background:#FFFFFF;color:#172033;border-color:#DCE4EE}.tip[data-theme=light] button{border-color:#BFCCDC}
@media(prefers-color-scheme:light){.tip:not([data-theme=dark]){background:#FFFFFF;color:#172033;border-color:#DCE4EE}.tip:not([data-theme=dark]) button{border-color:#BFCCDC}}
@media(forced-colors:active){.value{border-bottom-color:Mark}}`;
 const MARKER=/\[[^\[\]\r\n]{1,158}\]/gu,EXCLUDED='textarea,input,select,script,style,[contenteditable]:not([contenteditable="false"])';
 function create({document,response,busy,t,theme}){
  const win=document.defaultView,shown=new Map(),hosts=new WeakSet();
  let values=new Map(),timer=null,observer=null,opened=null;
  function chip(token,value){
   const host=document.createElement('span');host.textContent=token;hosts.add(host);
   const root=host.attachShadow({mode:'closed'}),make=(name,cls)=>{const node=document.createElement(name);if(cls){node.className=cls;}return node;};
   const style=make('style');style.textContent=STYLE;
   // Kept for whatever reads the page's text (the site, the capture of answers): the marker, never the value.
   const marker=make('slot');marker.setAttribute('aria-hidden','true');
   const shownValue=make('span','value');shownValue.dataset.value=value;shownValue.tabIndex=0;shownValue.setAttribute('role','button');shownValue.setAttribute('aria-describedby','tip');
   root.append(style,marker,shownValue);
   let tip=null,leaving=null;
   function build(){
    tip=make('div','tip');tip.id='tip';tip.setAttribute('role','tooltip');tip.hidden=true;
    const title=make('strong');title.textContent=t('Information sécurisée par Milvago.');
    const text=make('span');text.textContent=t('L’IA a reçu {marker}, pas la valeur d’origine. Vous seul la voyez ici.').replace('{marker}',()=>token);
    const copy=make('button');copy.type='button';copy.textContent=t('Copier la valeur');copy.setAttribute('aria-live','polite');
    copy.addEventListener('click',event=>{
     if(!event.isTrusted){return;}
     Promise.resolve().then(()=>win.navigator.clipboard.writeText(value)).then(()=>{copy.textContent=t('Valeur copiée');},()=>{copy.textContent=t('Copie impossible');});
    });
    tip.append(title,text,copy);root.append(tip);
    // The top layer escapes a page's clipped or transformed containers.
    if('popover' in tip){tip.popover='manual';}
   }
   function open(){
    win.clearTimeout(leaving);if(opened===close){return;}opened?.();if(!tip){build();}
    tip.querySelector('button').textContent=t('Copier la valeur');
    const current=theme();if(current){tip.dataset.theme=current;}else{delete tip.dataset.theme;}
    tip.hidden=false;try{tip.showPopover?.();}catch{/* positioned above the page by its z-index */}
    const at=shownValue.getClientRects()[0]||shownValue.getBoundingClientRect(),box=tip.getBoundingClientRect();
    tip.style.left=Math.max(8,Math.min(at.left,win.innerWidth-box.width-8))+'px';
    tip.style.top=(at.bottom+6+box.height>win.innerHeight&&at.top>box.height+6?at.top-box.height-6:at.bottom+6)+'px';
    opened=close;
   }
   function close(){win.clearTimeout(leaving);if(opened===close){opened=null;}if(!tip){return;}try{tip.hidePopover?.();}catch{/* already closed */}tip.hidden=true;}
   const leave=()=>{win.clearTimeout(leaving);leaving=win.setTimeout(close,200);};
   root.addEventListener('pointerover',event=>{if(event.pointerType!=='touch'){open();}});
   host.addEventListener('pointerleave',leave);
   root.addEventListener('focusin',open);root.addEventListener('focusout',leave);
   shownValue.addEventListener('click',open);
   root.addEventListener('keydown',event=>{
    if(event.key==='Escape'&&opened===close){event.stopPropagation();close();}
    if((event.key==='Enter'||event.key===' ')&&event.target===shownValue){event.preventDefault();open();tip.querySelector('button').focus();}
   });
   return host;
  }
  // The site's own text node stays in place, cut at the first marker: a framework keeps a reference to it.
  function render(node){
   const full=node.data;let cursor=0,prefix=null;const added=[];
   for(const match of full.matchAll(MARKER)){
    const value=values.get(match[0]);if(value===undefined){continue;}
    const before=full.slice(cursor,match.index);if(prefix===null){prefix=before;}else if(before){added.push(document.createTextNode(before));}
    added.push(chip(match[0],value));cursor=match.index+match[0].length;
   }
   if(prefix===null){return;}
   if(cursor<full.length){added.push(document.createTextNode(full.slice(cursor)));}
   node.data=prefix;node.after(...added);shown.set(node,{full,prefix,added});
  }
  const intact=(node,entry)=>node.isConnected&&node.data===entry.prefix&&entry.added.every((extra,i)=>(i?entry.added[i-1]:node).nextSibling===extra);
  // A page that rewrote or removed its text has the last word: ours only leaves.
  function undo(node,entry){shown.delete(node);if(entry.added.some(extra=>hosts.has(extra))){opened?.();}for(const extra of entry.added){extra.remove();}if(node.data===entry.prefix){node.data=entry.full;}}
  function clean(){for(const [node,entry] of [...shown]){if(!intact(node,entry)){undo(node,entry);}}}
  function scan(){
   timer=null;clean();let waiting=false;
   const own=new Set([...shown.values()].flatMap(entry=>entry.added));
   if(values.size){for(const answer of document.querySelectorAll(response)){
    if(busy(answer)){waiting=true;continue;}
    const walker=document.createTreeWalker(answer,win.NodeFilter.SHOW_TEXT),found=[];
    while(walker.nextNode()){const node=walker.currentNode;if(node.data.includes('[')&&!shown.has(node)&&!own.has(node)&&!hosts.has(node.parentNode)&&!node.parentElement?.closest(EXCLUDED)){found.push(node);}}
    found.forEach(render);
   }}
   observer?.takeRecords();
   if(waiting){timer=win.setTimeout(scan,1000);}
  }
  function schedule(){clean();observer.takeRecords();if(timer===null){timer=win.setTimeout(scan,150);}}
  const hide=()=>opened?.();
  function stop(){win.clearTimeout(timer);timer=null;observer?.disconnect();observer=null;win.removeEventListener('scroll',hide,true);for(const [node,entry] of [...shown]){undo(node,entry);}}
  function set(list){
   const next=new Map((Array.isArray(list)?list:[]).filter(row=>typeof row?.token==='string'&&typeof row.value==='string').map(row=>[row.token,row.value]));
   if(next.size===values.size&&[...next].every(([token,value])=>values.get(token)===value)){return;}
   const changed=[...values].some(([token,value])=>next.get(token)!==value);values=next;
   if(changed||!values.size){stop();}
   if(!values.size){return;}
   if(!observer){observer=new win.MutationObserver(schedule);observer.observe(document,{childList:true,subtree:true,characterData:true});win.addEventListener('scroll',hide,true);}
   win.clearTimeout(timer);scan();
  }
  return Object.freeze({set,dispose(){values=new Map();stop();}});
 }
 globalThis.MilvagoRestoredView={create,markers:text=>[...new Set(text.match(MARKER)||[])].slice(0,64)};
})();
