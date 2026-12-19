'use strict';
const $ = id => document.getElementById(id);
function node(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }
const labels = {ACTIVE:'פעיל', CLOSED:'סגור', LOW:'נמוכה', MEDIUM:'בינונית', HIGH:'גבוהה', 'N/A':'לא חל', NEW:'אירוע חדש', ESCALATED:'עלייה בחומרה'};
const translate = v => labels[v] || v;
const open = new Set();
let data;
const utc = v => v ? new Date(/Z$|[+-]\d\d:\d\d$/.test(v) ? v : v+'Z').toISOString().replace('T',' ').replace(/\.\d{3}Z$/, ' UTC').replace(/Z$/, ' UTC') : '—';
const technical = (text, cls='') => { const n=node('span',text,'ltr '+cls); n.dir='ltr'; return n; };
function icon(kind) {
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
 for(const [k,v] of Object.entries({viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':'1.5','stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',class:'icon'})) svg.setAttribute(k,v);
 const paths={clock:'M12 8v4l3 2 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',total:'M4 4h16v16H4z M8 9h8 M8 13h8 M8 17h4',active:'M12 3 3 7v5c0 5 9 9 9 9s9-4 9-9V7z M12 8v5 M12 16h.01',closed:'M5 12l4 4L19 6 M21 12v8H3V4h12',watch:'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12 M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0'};
 const p=document.createElementNS(svg.namespaceURI,'path');p.setAttribute('d',paths[kind]);svg.append(p);return svg;
}
function severity(value){return node('span',translate(value),'severity-badge '+(['LOW','MEDIUM','HIGH'].includes(value)?value:'neutral'));}
function status(value){return node('span',translate(value),'status '+(value==='CLOSED'?'closed':''));}
for(const [key,label,values] of [['attack_type','סוג תקיפה',['Brute Force','SQL Injection','XSS','Command Injection','Path Traversal']],['status','מצב',['ACTIVE','CLOSED']],['severity','חומרה',['LOW','MEDIUM','HIGH','N/A']]]){
 const wrap=node('label',label,'filter'),s=node('select');s.id=key;s.setAttribute('aria-label',label);
 const all=node('option','הכול');all.value='';s.append(all);
 for(const v of values){const option=node('option',translate(v));option.value=v;s.append(option);}
 s.onchange=()=>{s.classList.toggle('selected',Boolean(s.value));updateChartSelection();if(data)renderIncidents();};wrap.append(s);$('filters').append(wrap);
}
function table(headers){const t=node('table'),head=node('thead'),tr=node('tr');for(const h of headers){const th=node('th',h);th.scope='col';tr.append(th);}head.append(tr);const body=node('tbody');t.append(head,body);return [t,body];}
function cell(row,content){const td=node('td');td.append(typeof content==='object'?content:node('span',content));row.append(td);return td;}
function renderIncidents(){
 const box=$('incidents');const focused=document.activeElement?.dataset.incident;
 const rows=data.incidents.filter(r=>['attack_type','status','severity'].every(k=>!$(k).value||$(k).value===r[k]));
 $('incident-count').textContent=rows.length+' אירועים';
 const [t,body]=table(['מזהה','סוג תקיפה','כתובת מקור','חומרה','ניסיונות','זיהוי ראשון · UTC','מצב','היסטוריה']);
 for(const r of rows){const tr=node('tr');cell(tr,technical('#'+r.id));cell(tr,technical(r.attack_type));cell(tr,technical(r.source_ip,'mono'));cell(tr,severity(r.severity));cell(tr,technical(r.total_attempts));cell(tr,technical(utc(r.first_seen),'mono'));cell(tr,status(r.status));
 const button=node('button');button.type='button';button.dataset.incident=r.id;button.setAttribute('aria-label','פרטים והיסטוריה לאירוע '+r.id);button.title='פרטים והיסטוריה';button.setAttribute('aria-expanded',String(open.has(r.id)));button.setAttribute('aria-controls','detail-'+r.id);button.append(icon('clock'));cell(tr,button);body.append(tr);
 const detail=node('tr',undefined,'detail-row');detail.id='detail-'+r.id;detail.hidden=!open.has(r.id);const td=node('td');td.colSpan=8;
 const grid=node('div',undefined,'detail-grid'),evidence=node('div'),history=node('div');
 evidence.append(node('h3','פרטי האירוע'));const meta=node('div',undefined,'metadata');
 for(const [label,value] of [['זיהוי ראשון',utc(r.first_seen)],['זיהוי אחרון',utc(r.last_seen)],['נתיב הבקשה',r.request_path||'לא זמין']]){const p=node('p',label+': ');p.append(technical(value,'mono'));meta.append(p);}evidence.append(meta,node('h3','קלט חשוד / ראיות'));
 let captured=r.evidence==='Evidence unavailable'?'אין ראיות זמינות':r.evidence;
 if(r.attack_type==='Brute Force' && captured!=='אין ראיות זמינות'){try{const value=JSON.parse(captured);if(value.login_result==='FAILED')captured='תוצאת אימות: ניסיון כניסה נכשל';}catch(e){/* Keep stored evidence as plain text. */}}
 const pre=node('pre',captured,'evidence mono');pre.dir='ltr';evidence.append(pre);
 history.append(node('h3','המצב הרשום כעת'));const current=node('p');current.append(status(r.status),node('span',' · '),severity(r.severity),node('span',' · '+r.total_attempts+' ניסיונות'));history.append(current,node('h3','היסטוריית האירוע'));
 const list=node('ol',undefined,'timeline');if(!r.history.length)history.append(node('p','אין היסטוריה מתועדת.'));
 for(const h of r.history){const li=node('li'),time=node('time');time.dateTime=h.timestamp;time.append(technical(utc(h.timestamp),'mono'));const p=node('p');p.append(node('span',translate(h.event_type)),node('span',' · '),severity(h.severity),node('span',' · '+h.total_attempts+' ניסיונות'));li.append(time,p);list.append(li);}history.append(list);grid.append(evidence,history);td.append(grid);detail.append(td);body.append(detail);
 button.onclick=()=>{if(open.has(r.id))open.delete(r.id);else open.add(r.id);detail.hidden=!open.has(r.id);button.setAttribute('aria-expanded',String(open.has(r.id)));};
 }
 if(!rows.length){const tr=node('tr'),td=cell(tr,node('div','אין אירועים התואמים למסננים שנבחרו.','empty'));td.colSpan=8;body.append(tr);}
 box.replaceChildren(t);if(focused)box.querySelector(`button[data-incident="${focused}"]`)?.focus({preventScroll:true});
}
function navigateTo(id){
 $(id).scrollIntoView({behavior:window.matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth',block:'start'});
}
function applyIncidentFilter(key='',value=''){
 for(const field of ['attack_type','status','severity']){const control=$(field);control.value=field===key?value:'';control.classList.toggle('selected',Boolean(control.value));}
 updateChartSelection();if(data)renderIncidents();navigateTo('incident-section');
}
function updateChartSelection(){
 for(const button of $('chart').querySelectorAll('.bar-category'))button.setAttribute('aria-pressed',String(button.dataset.attack===$('attack_type').value));
}
function renderStats(){
 const titles=['סך האירועים','אירועים פעילים','אירועים סגורים','כתובות במעקב פעיל'];
 titles.forEach((title,i)=>{
  let c=$('stats').children[i];
  if(!c){
   c=node('button',undefined,'card card-'+['total','active','closed','watch'][i]);c.type='button';
   const heading=node('span',undefined,'card-title'),iconWrap=node('span',undefined,'kpi-icon');
   iconWrap.append(icon(['total','active','closed','watch'][i]));heading.append(node('span',title),iconWrap);
   const indicator=node('span','↙','card-navigation');indicator.setAttribute('aria-hidden','true');
   c.append(heading,node('strong'),indicator);c.setAttribute('aria-label',title+' — '+(i===3?'מעבר לרשימת המעקב':'הצגת אירועים'));
   c.onclick=()=>i===3?navigateTo('watchlist-section'):applyIncidentFilter(i?'status':'',i===1?'ACTIVE':i===2?'CLOSED':'');
   $('stats').append(c);
  }
  c.querySelector('strong').textContent=data.stats[i];
  c.setAttribute('aria-label',title+' — '+data.stats[i]+' — '+(i===3?'מעבר לרשימת המעקב':'הצגת אירועים'));
 });
}
function renderChart(){
 const categories=['Brute Force','SQL Injection','XSS','Command Injection','Path Traversal'];
 const counts=categories.map(k=>data.distribution[k]||0),max=Math.max(1,...counts);
 const rough=max/4,power=10**Math.floor(Math.log10(rough));
 const step=Math.max(1,[1,2,5,10].map(v=>v*power).find(v=>v>=rough));
 const top=Math.ceil(max/step)*step,ticks=top/step;
 let layout=$('chart').querySelector('.bar-layout');
 if(!layout){
  layout=node('div',undefined,'bar-layout');layout.dir='ltr';
  layout.append(node('div',undefined,'bar-axis'),node('div',undefined,'bar-grid'),node('div',undefined,'bar-columns'));
  for(const category of categories){
   const button=node('button',undefined,'bar-category');button.type='button';button.dataset.attack=category;
   const plot=node('span',undefined,'bar-plot'),bar=node('span',undefined,'bar-fill');
   bar.append(node('span',undefined,'bar-count'));plot.append(bar);button.append(plot,technical(category,'bar-label'));
   button.onclick=()=>applyIncidentFilter('attack_type',category);layout.querySelector('.bar-columns').append(button);
  }
  $('chart').replaceChildren(layout);
 }
 const axis=layout.querySelector('.bar-axis'),grid=layout.querySelector('.bar-grid');axis.replaceChildren();grid.replaceChildren();
 for(let i=0;i<=ticks;i++){
  const label=node('span',i*step),line=node('span');label.style.bottom=line.style.bottom=(i/ticks*100)+'%';axis.append(label);grid.append(line);
 }
 layout.querySelectorAll('.bar-category').forEach((button,i)=>{
  button.querySelector('.bar-fill').style.height=(counts[i]/top*100)+'%';
  button.querySelector('.bar-count').textContent=counts[i];
  button.setAttribute('aria-label',categories[i]+' — '+counts[i]+' אירועים. סינון לפי סוג תקיפה');
 });
 updateChartSelection();
}
function renderWatchlist(){const box=$('watchlist');if(!data.watchlist.length){box.replaceChildren(node('div','אין כתובות ברשימת המעקב הפעילה.','empty'));return;}const [t,body]=table(['כתובת מקור','חומרה','נצפה לראשונה · UTC','נצפה לאחרונה · UTC','תפוגה · UTC']);for(const r of data.watchlist){const tr=node('tr');cell(tr,technical(r.source_ip,'mono'));cell(tr,severity(r.severity));for(const k of ['first_seen','last_seen','expires_at'])cell(tr,technical(utc(r[k]),'mono'));body.append(tr);}box.replaceChildren(t);}
async function refresh(){try{
 const response=await fetch('/api/dashboard');if(!response.ok)throw Error();data=await response.json();
 $('mode').textContent=data.test_mode?'מצב בדיקה · נתונים סינתטיים':'מסד נתונים חי · פעילות הגלאי לא אומתה';
 renderStats();
 renderChart();renderIncidents();renderWatchlist();$('refresh').replaceChildren(node('span','עודכן לאחרונה:'),technical(utc(data.refreshed)));
 }catch(e){$('refresh').textContent='הרענון נכשל. ייתכן שהנתונים המוצגים אינם עדכניים. יש לבדוק את נתיב מסד הנתונים ואת השרת.';}finally{setTimeout(refresh,5000);}}
refresh();
