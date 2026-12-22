const rules = [
 ["high","any","med","high","Critical"],["any","any","high","high","Critical"],["med","high","med","high","Critical"],["high","high","med","any","Critical"],
 ["high","any","high","any","Critical"],["med","any","high","med","High"],["high","high","low","high","High"],["med","high","med","med","High"],
 ["low","high","high","high","High"],["high","med","low","med","Low"],["med","med","low","any","Low"],["low","med","med","low","Low"],
 ["low","low","low","any","Ignore"],["low","med","low","low","Ignore"],["med","low","low","low","Ignore"],["any","any","low","low","Ignore"]
];

const trapmf=(x,a,b,c,d)=>Math.max(0,Math.min(b>a?(x-a)/(b-a):1,d>c?(d-x)/(d-c):1));
const trimf=(x,a,b,c)=>trapmf(x,a,b,b,c);
const inputMF={low:x=>trapmf(x,0,0,2,4.5),med:x=>trimf(x,2.5,5,7.5),high:x=>trapmf(x,5.5,8,10,10),any:()=>1};
const outputMF={
 Ignore:y=>trapmf(y,0,0,15,30), Low:y=>trimf(y,20,37.5,55), High:y=>trimf(y,45,65,82), Critical:y=>trapmf(y,72,85,100,100)
};

function mamdani(values){
 const memberships=values.map(v=>({low:inputMF.low(v),med:inputMF.med(v),high:inputMF.high(v),any:1}));
 const grid=[];let agg=Array(201).fill(0);const active=[];
 for(let i=0;i<201;i++)grid.push(i*.5);
 rules.forEach((r,index)=>{
  const w=Math.min(memberships[0][r[0]],memberships[1][r[1]],memberships[2][r[2]],memberships[3][r[3]]);
  if(w>0.001)active.push({rule:index+1,terms:r.slice(0,4),out:r[4],w});
  grid.forEach((y,i)=>{agg[i]=Math.max(agg[i],Math.min(w,outputMF[r[4]](y)));});
 });
 let num=0,den=0;agg.forEach((m,i)=>{num+=grid[i]*m;den+=m});
 return {score:den>1e-9?num/den:15,agg,grid,active};
}

function queueFor(score){if(score<30)return {label:"Ignore / Auto-close",cls:"ignore"};if(score<48)return {label:"L1 Monitor",cls:"monitor"};if(score<58.5)return {label:"L1 Investigate",cls:"investigate"};return {label:"Immediate Escalation",cls:"escalation"}}

const state={values:[4.4,6.8,7.2,9.2]};
const apiState={mode:"local",baseUrl:(window.SENTINEL_API_URL||"http://127.0.0.1:5000"),pending:0,available:false};
let updateTimer=null;
const scenarios=[
 {name:"Heavy IT backup",values:[6.9,6.6,1.8,6.0]},{name:"Stealth probe",values:[4.4,6.8,7.2,9.2]},
 {name:"Jitter attack",values:[5.8,5.2,6.3,8.8]},{name:"Volumetric flood",values:[8.5,8.0,8.2,9.5]}
];
let scenarioIndex=1;

function update(){
 clearTimeout(updateTimer);
 updateTimer=setTimeout(updateNow,120);
}
async function updateNow(){
 const values=[...state.values];
 let result=mamdani(values);
 let q=queueFor(result.score);

 if(apiState.mode==="api"){
  try{
   const remote=await fetchApiScore(values);
   result={...result,score:remote.score};
   q={label:remote.queue,cls:remote.queue.includes("Escalation")?"escalation":remote.queue.includes("Investigate")?"investigate":remote.queue.includes("Monitor")?"monitor":"ignore"};
   result.active=Object.entries(remote.firing_strengths||{}).map(([key,w])=>{
    const rNum=Number(key.replace("R",""));
    const def=rules[rNum-1]||["any","any","any","any","Unknown"];
    return {rule:rNum,terms:def.slice(0,4),out:def[4],w:w};
   });
   const status=document.getElementById("apiStatus");if(status)status.innerHTML=`<span></span><b>API live</b>`;
  }catch(error){
   const status=document.getElementById("apiStatus");if(status)status.innerHTML=`<span></span><b>API fallback</b>`;
   q=queueFor(result.score);
  }
 }

 for(let i=0;i<4;i++){
  const out=document.querySelector(`#x${i+1}Out`);if(out)out.textContent=values[i].toFixed(1);
 }
 const score=document.getElementById("riskScore");if(score)score.textContent=result.score.toFixed(1);
 const ring=document.getElementById("riskRing");if(ring)ring.style.setProperty("--score",`${result.score*3.6}deg`);
 const riskState=document.getElementById("riskState");if(riskState){riskState.textContent=result.score>=58.5?"Attack · Escalate":"Monitor · Evaluate"}
 const queueState=document.getElementById("queueState");if(queueState)queueState.textContent=q.label;
 const badge=document.getElementById("centroidBadge");if(badge)badge.textContent=`y* = ${result.score.toFixed(2)} · ${q.label}`;
 const ruleCountEl=document.getElementById("activeRuleCount");if(ruleCountEl)ruleCountEl.textContent=`${result.active.length} of 16 fired`;
 const crispHit=((values[0]>=6.8&&values[3]>=7.2)||(values[2]>=7.4&&values[3]>=7.5)||(values[0]>=6.8&&values[1]>=6.5));
 const mamdaniHit=result.score>=58.5;
 const verdictEl=document.getElementById("triageVerdictBar");
 if(verdictEl){
  const agree=mamdaniHit===crispHit?"Models agree":"Divergence between fuzzy & crisp";
  verdictEl.innerHTML=`<div><b>Mamdani FIS:</b> ${mamdaniHit?"Attack":"Benign"} (y* = ${result.score.toFixed(2)} · ${q.label})</div><div><b>Crisp rules:</b> ${crispHit?"Attack (threshold hit)":"Benign (below cutoff)"} · <span>${agree}</span></div>`;
 }
 drawCentroid(result);renderRules(result.active);
 if(!activeDashboard.isLive){drawMfChart("inputMfChart","input");drawMfChart("outputMfChart","output");renderPreventionView(activeDashboard);}
}

function bindSlider(containerId,prefix,copyToOverview=false){
 const container=document.getElementById(containerId);if(!container)return;
 const names=["Flow anomaly severity","Connection burst frequency","Threat-intel suspicion","Asset criticality"];
 container.innerHTML=names.map((name,i)=>`<label><div><span>${name}</span><output id="${prefix}${i+1}Out">${state.values[i].toFixed(1)}</output></div><input id="${prefix}${i+1}" type="range" min="0" max="10" step="0.1" value="${state.values[i]}"></label>`).join("");
 names.forEach((_,i)=>{const el=document.getElementById(`${prefix}${i+1}`);el.addEventListener("input",()=>{state.values[i]=Number(el.value);document.getElementById(`${prefix}${i+1}Out`).textContent=state.values[i].toFixed(1);syncOverviewSliders(i);setTriageManualMode();update()})});
}
function syncOverviewSliders(index){const el=document.getElementById(`x${index+1}`),out=document.getElementById(`x${index+1}Out`);if(el){el.value=state.values[index];out.textContent=state.values[index].toFixed(1)}}

bindSlider("triageControls","t");

for(let i=0;i<4;i++){const el=document.getElementById(`x${i+1}`);if(el)el.addEventListener("input",()=>{state.values[i]=Number(el.value);document.querySelector(`#x${i+1}Out`).textContent=state.values[i].toFixed(1);const te=document.getElementById(`t${i+1}`);if(te){te.value=el.value;document.getElementById(`t${i+1}Out`).textContent=Number(el.value).toFixed(1)}setTriageManualMode();update()})}

document.getElementById("scenarioBtn")?.addEventListener("click",()=>{scenarioIndex=(scenarioIndex+1)%scenarios.length;setScenario(scenarios[scenarioIndex])});
document.getElementById("resetBtn")?.addEventListener("click",()=>setScenario(scenarios[1]));
function setScenario(s){state.values=[...s.values];for(let i=0;i<4;i++){const el=document.getElementById(`x${i+1}`),te=document.getElementById(`t${i+1}`);if(el){el.value=s.values[i];document.querySelector(`#x${i+1}Out`).textContent=s.values[i].toFixed(1)}if(te){te.value=s.values[i];document.querySelector(`#t${i+1}Out`).textContent=s.values[i].toFixed(1)}}document.getElementById("scenarioBtn").textContent=s.name;update()}

function svgFrame(id,width,height){const el=document.getElementById(id);if(!el)return null;el.innerHTML=`<svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none"></svg>`;return el.querySelector("svg")}
function linePath(points,w,h,padX=28,padY=18,xMax=100,yMax=100){return points.map((p,i)=>`${i?"L":"M"}${padX+p[0]/xMax*(w-padX-8)} ${h-padY-p[1]/yMax*(h-padY-14)}`).join(" ")}

function chartColors(){
 const dark=document.documentElement.getAttribute("data-theme")==="dark";
 return {
  grid:dark?"#24324a":"#edf0f3",
  ink:dark?"#e7edf7":"#171c24",
  muted:dark?"#8c9cb5":"#929dab",
  legend:dark?"#b5c2d6":"#697586",
  blue:dark?"#5b7fff":"#315bff"
 };
}

function drawCentroid(result){
 const svg=svgFrame("centroidChart",720,210);if(!svg)return;
 const w=720,h=210,pX=28,pY=18,c=chartColors();
 let html=`<g stroke="${c.grid}" stroke-width="1"><line x1="28" y1="192" x2="712" y2="192"/><line x1="28" y1="18" x2="712" y2="18"/></g>`;
 Object.entries(outputMF).forEach(([name,mf],n)=>{const pts=result.grid.map(y=>[y,mf(y)*100]);const colors=["#9ea7b1","#d6a94d","#e58a55","#cb5b55"];html+=`<path d="${linePath(pts,w,h,pX,pY)}" fill="none" stroke="${colors[n]}" stroke-width="1.4" stroke-dasharray="5 4" opacity=".65"/>`});
 const aggPts=result.grid.map((y,i)=>[y,result.agg[i]*100]);html+=`<path d="${linePath(aggPts,w,h,pX,pY)} L712 192 L28 192 Z" fill="${c.blue}" fill-opacity=".18"/><path d="${linePath(aggPts,w,h,pX,pY)}" fill="none" stroke="${c.blue}" stroke-width="2.2"/>`;
 const x=pX+result.score/100*(w-pX-8);html+=`<line x1="${x}" y1="18" x2="${x}" y2="192" stroke="${c.ink}" stroke-width="1.5"/><text x="${Math.min(x+5,650)}" y="12" font-size="10" fill="${c.ink}">y* ${result.score.toFixed(1)}</text><text x="28" y="208" font-size="9" fill="${c.muted}">0</text><text x="670" y="208" font-size="9" fill="${c.muted}">100</text>`;
 svg.innerHTML=html;
}

function renderRules(active){const el=document.getElementById("ruleList");if(!el)return;el.innerHTML=active.length?active.sort((a,b)=>b.w-a.w).slice(0,12).map(r=>`<div class="rule-chip"><i>${r.w.toFixed(2)}</i><b>R${String(r.rule).padStart(2,"0")}</b>${r.terms.join(" · ")} → ${r.out}</div>`).join(""):"<p>No rules active.</p>"}

const DEFAULT_DASHBOARD={
 isLive:false,
 datasetName:"Stratified hold-out set",
 total:3000,
 hasLabels:true,
 attackCount:750,
 detectedAttacks:746,
 latencyUs:78.89,
 totalMs:null,
 mamdaniEscalated:857,
 mamdaniEscalationRate:28.57,
 crispEscalationRate:null,
 featureMeans:null,
 meanScore:null,
 scoreHistogram:null,
 ruleStats:null,
 queueCounts:{"Ignore / Auto-Close":1535,"L1 Monitor":510,"L1 Investigate":98,"Immediate Escalation":857},
 models:{
  Mamdani:{acc:96.17,prec:87.05,rec:99.47,f1:92.84,fpr:4.93,lat_us:78.89,tp:746,fp:111,tn:2139,fn:4},
  Crisp:{acc:89.07,prec:84.48,rec:68.93,f1:75.92,fpr:4.22,lat_us:0.03,tp:517,fp:95,tn:2155,fn:233},
  CART:{acc:99.57,prec:99.07,rec:99.20,f1:99.13,fpr:0.31,lat_us:0.32,tp:744,fp:7,tn:2243,fn:6}
 },
 noise:[
  {sigma:0.0,Mamdani:{f1:92.84,fpr:4.93},Crisp:{f1:75.92,fpr:4.22},CART:{f1:99.13,fpr:0.31}},
  {sigma:0.5,Mamdani:{f1:92.37,fpr:5.24},Crisp:{f1:75.28,fpr:4.00},CART:{f1:91.82,fpr:4.27}},
  {sigma:1.0,Mamdani:{f1:89.55,fpr:7.29},Crisp:{f1:71.75,fpr:4.80},CART:{f1:87.14,fpr:6.44}},
  {sigma:1.5,Mamdani:{f1:84.00,fpr:10.49},Crisp:{f1:69.04,fpr:5.87},CART:{f1:81.05,fpr:9.91}}
 ]
};
let activeDashboard=DEFAULT_DASHBOARD;

const triageLiveState={
 queue:"all",
 classification:"all",
 offset:0,
 totalMatching:0,
 currentRowIndex:null
};

function setTriageManualMode(){
 triageLiveState.currentRowIndex=null;
 const pill=document.getElementById("triageModePill");
 if(pill)pill.textContent="Manual";
}

function setAllSliders(values){
 state.values=values.map(v=>Math.max(0,Math.min(10,Number(v))));
 for(let i=0;i<4;i++){
  const v=state.values[i];
  const el=document.getElementById(`x${i+1}`),out=document.getElementById(`x${i+1}Out`);
  const te=document.getElementById(`t${i+1}`),tout=document.getElementById(`t${i+1}Out`);
  if(el)el.value=v;if(out)out.textContent=v.toFixed(1);
  if(te)te.value=v;if(tout)tout.textContent=v.toFixed(1);
 }
}

function switchToView(viewId){
 document.querySelectorAll(".nav-item").forEach(b=>b.classList.toggle("active",b.dataset.view===viewId));
 document.querySelectorAll(".view").forEach(v=>v.classList.toggle("active",v.id===viewId));
 document.getElementById("pageTitle").textContent={overview:"Command overview",triage:"Live alert triage",benchmarks:"Model benchmarks",rules:"Fuzzy rule engine",prevention:"Prevention points & playbooks"}[viewId]||"Command overview";
 if(viewId==="triage")drawCentroid(mamdani(state.values));
 if(viewId==="benchmarks"){populateTables(activeDashboard);drawScoreDistChart(activeDashboard);}
 if(viewId==="rules"){drawMfChart("inputMfChart","input");drawMfChart("outputMfChart","output");populateRules(activeDashboard);}
 if(viewId==="prevention")renderPreventionView(activeDashboard);
}

function inspectAlertInLiveTriage(row,positionInFilter=null,totalInFilter=null){
 setAllSliders([row.x1,row.x2,row.x3,row.x4]);
 triageLiveState.currentRowIndex=row.index;
 const pill=document.getElementById("triageModePill");
 if(pill)pill.textContent=`Row #${(row.index+1).toLocaleString()}`;
 const bar=document.getElementById("triageLiveBar");
 if(bar&&batchViewState.batchId){
  bar.style.display="flex";
  const src=document.getElementById("triageSourcePill");
  if(src)src.textContent=batchViewState.filename||"Live CSV";
  const lbl=document.getElementById("triageRowLabel");
  if(lbl)lbl.textContent=`Row #${(row.index+1).toLocaleString()} · ${row.queue}`;
  const meta=document.getElementById("triageRowMeta");
  const posNote=(positionInFilter!==null&&totalInFilter!==null)?` (${(positionInFilter+1).toLocaleString()} of ${totalInFilter.toLocaleString()})`:"";
  if(meta)meta.textContent=`y* = ${Number(row.y_star).toFixed(2)} · ${row.classification}${posNote}`;
 }
 update();
}

async function loadTriageLiveAlert(offset){
 if(!batchViewState.batchId)return;
 const safeOffset=Math.max(0,offset);
 const params=new URLSearchParams({queue:triageLiveState.queue,classification:triageLiveState.classification,offset:String(safeOffset),limit:"1"});
 try{
  const response=await fetch(`${apiState.baseUrl}/score/batch/${encodeURIComponent(batchViewState.batchId)}/rows?${params.toString()}`,{headers:{Accept:"application/json"}});
  const body=await response.json();
  if(!response.ok)throw new Error(body.error||"Could not load alert");
  triageLiveState.totalMatching=body.total_matching;
  if(!body.results||!body.results.length){
   const lbl=document.getElementById("triageRowLabel");if(lbl)lbl.textContent=`No alerts in ${triageLiveState.queue}`;
   const meta=document.getElementById("triageRowMeta");if(meta)meta.textContent="Try another queue filter";
   return;
  }
  triageLiveState.offset=safeOffset;
  inspectAlertInLiveTriage(body.results[0],safeOffset,body.total_matching);
  const prevBtn=document.getElementById("triagePrevBtn");
  const nextBtn=document.getElementById("triageNextBtn");
  if(prevBtn)prevBtn.disabled=safeOffset<=0;
  if(nextBtn)nextBtn.disabled=safeOffset>=body.total_matching-1;
 }catch(_){}
}

function formatLatency(us){
 if(us===null||us===undefined||Number.isNaN(us))return "—";
 if(us>=1000)return `~${(us/1000).toFixed(2)} ms`;
 if(us>=10)return `~${Math.round(us)} µs`;
 return `~${us.toFixed(1)} µs`;
}

function drawNoiseChart(noiseData=activeDashboard.noise,hasLabels=activeDashboard.hasLabels){
 const svg=svgFrame("noiseChart",560,190);if(!svg)return;
 const w=560,h=190,pX=42,pY=22,c=chartColors();
 if(!hasLabels||!noiseData||!noiseData.length){
  svg.innerHTML=`<g stroke="${c.grid}"><line x1="42" y1="168" x2="548" y2="168"/><line x1="42" y1="22" x2="548" y2="22"/></g><text x="295" y="98" font-size="11" fill="${c.muted}" text-anchor="middle">Upload a CSV with a binary 'label' column (0/1) to compute live noise robustness.</text>`;
  return;
 }
 const sig=noiseData.map(r=>Number(r.sigma));
 const m=noiseData.map(r=>Number(r.Mamdani.f1));
 const cr=noiseData.map(r=>Number(r.Crisp.f1));
 const cart=noiseData.map(r=>Number(r.CART.f1));
 const allVals=[...m,...cr,...cart];
 const minVal=Math.min(...allVals);
 const yMin=Math.max(0,Math.floor((minVal-5)/10)*10);
 const yMax=100;
 const ySpan=Math.max(10,yMax-yMin);
 const series=[[m,c.blue,"Mamdani FIS"],[cr,"#d6a94d","Crisp"],[cart,"#35a66f","CART"]];
 let html=`<g stroke="${c.grid}">`;
 const yMid=Math.round((yMin+yMax)/2);
 [yMin,yMid,yMax].forEach(tick=>{
  const py=h-22-(tick-yMin)/ySpan*(h-pY-34);
  html+=`<line x1="${pX}" y1="${py}" x2="548" y2="${py}"/>`;
 });
 html+=`</g>`;
 [yMin,yMid,yMax].forEach(tick=>{
  const py=h-22-(tick-yMin)/ySpan*(h-pY-34);
  html+=`<text x="${pX-6}" y="${py+3}" font-size="9" fill="${c.muted}" text-anchor="end">${tick}%</text>`;
 });
 function xy(v,i){const denom=Math.max(1,sig.length-1);return [pX+i/denom*(w-pX-14),h-22-(v-yMin)/ySpan*(h-pY-34)]}
 sig.forEach((v,i)=>{const x=xy(yMin,i)[0];html+=`<text x="${x}" y="186" font-size="9" fill="${c.muted}" text-anchor="middle">σ ${v.toFixed(1)}</text>`});
 series.forEach(([arr,color,label])=>{
  const pts=arr.map((v,i)=>xy(v,i));
  html+=`<path d="${pts.map((p,i)=>`${i?"L":"M"}${p[0]} ${p[1]}`).join(" ")}" fill="none" stroke="${color}" stroke-width="2.4"/>`;
  pts.forEach((p,i)=>html+=`<circle cx="${p[0]}" cy="${p[1]}" r="3.8" fill="${color}"><title>${label} (σ=${sig[i].toFixed(1)}): ${arr[i].toFixed(2)}%</title></circle>`);
 });
 html+=`<text x="${pX}" y="12" font-size="9" fill="${c.muted}">F1-SCORE (%)</text>`;
 html+=`<circle cx="378" cy="9" r="3" fill="${c.blue}"/><text x="385" y="12" font-size="9" fill="${c.legend}">Mamdani</text>`;
 html+=`<circle cx="445" cy="9" r="3" fill="#d6a94d"/><text x="452" y="12" font-size="9" fill="${c.legend}">Crisp</text>`;
 html+=`<circle cx="496" cy="9" r="3" fill="#35a66f"/><text x="503" y="12" font-size="9" fill="${c.legend}">CART</text>`;
 svg.innerHTML=html;
}

function drawMfChart(id,type){
 const svg=svgFrame(id,520,210);if(!svg)return;const w=520,h=210,pX=30,pY=18,c=chartColors();
 let html=`<g stroke="${c.grid}"><line x1="30" y1="192" x2="512" y2="192"/><line x1="30" y1="18" x2="512" y2="18"/></g>`;
 const colors=type==="input"?[c.blue,"#25a7c7","#35a66f"]:["#9ea7b1","#d6a94d","#e58a55","#cb5b55"];
 const names=type==="input"?["Low","Medium","High"]:["Ignore","Low","High","Critical"];
 const xMax=type==="input"?10:100;
 names.forEach((name,i)=>{let pts=[];for(let k=0;k<=200;k++){const x=type==="input"?k/20:k/2;const y=type==="input"?(i===0?inputMF.low(x):i===1?inputMF.med(x):inputMF.high(x)):outputMF[name](x);pts.push([x,y])}const path=pts.map((p,j)=>{const px=pX+p[0]/xMax*(w-pX-10),py=h-pY-p[1]*(h-pY-20);return`${j?"L":"M"}${px} ${py}`}).join(" ");html+=`<path d="${path}" fill="none" stroke="${colors[i]}" stroke-width="2"/><text x="${430+i*20}" y="${14+i*12}" font-size="9" fill="${colors[i]}" text-anchor="start">${name}</text>`});

 if(type==="input"){
  const vals=(activeDashboard.isLive&&activeDashboard.featureMeans)?activeDashboard.featureMeans:state.values;
  const tag=(activeDashboard.isLive&&activeDashboard.featureMeans)?"μ":"x";
  const markerColors=[c.ink,c.blue,"#e36d67","#43c485"];
  vals.forEach((v,idx)=>{
   const px=pX+Math.max(0,Math.min(10,Number(v)))/10*(w-pX-10);
   html+=`<line x1="${px}" y1="24" x2="${px}" y2="192" stroke="${markerColors[idx]}" stroke-width="1.3" stroke-dasharray="3 3" opacity=".85"><title>${tag}${idx+1} = ${Number(v).toFixed(2)}</title></line><text x="${Math.min(Math.max(px,34),495)}" y="${32+idx*11}" font-size="8.5" fill="${markerColors[idx]}" text-anchor="middle">${tag}${idx+1} ${Number(v).toFixed(1)}</text>`;
  });
  const pill=document.getElementById("inputMfPill");
  if(pill)pill.textContent=(activeDashboard.isLive&&activeDashboard.featureMeans)?`Live mean (${activeDashboard.total.toLocaleString()})`:"Current alert";
 }else{
  const cutX=pX+58.5/100*(w-pX-10);
  html+=`<line x1="${cutX}" y1="18" x2="${cutX}" y2="192" stroke="${c.ink}" stroke-width="1.4" stroke-dasharray="4 3"/><text x="${cutX+4}" y="30" font-size="8.5" fill="${c.ink}">Cutoff 58.5</text>`;
  const liveScore=(activeDashboard.isLive&&activeDashboard.meanScore!==null)?activeDashboard.meanScore:mamdani(state.values).score;
  const scoreLabel=(activeDashboard.isLive&&activeDashboard.meanScore!==null)?"Live mean y*":"Current y*";
  const sx=pX+Math.max(0,Math.min(100,Number(liveScore)))/100*(w-pX-10);
  html+=`<line x1="${sx}" y1="18" x2="${sx}" y2="192" stroke="${c.blue}" stroke-width="2"><title>${scoreLabel} = ${Number(liveScore).toFixed(2)}</title></line><text x="${Math.min(Math.max(sx,45),460)}" y="44" font-size="9" fill="${c.blue}" text-anchor="middle">${scoreLabel} ${Number(liveScore).toFixed(1)}</text>`;
  const pill=document.getElementById("outputMfPill");
  if(pill)pill.textContent=(activeDashboard.isLive&&activeDashboard.meanScore!==null)?`Mean y* = ${Number(liveScore).toFixed(2)}`:`y* = ${Number(liveScore).toFixed(2)}`;
 }
 html+=`<text x="30" y="206" font-size="9" fill="${c.muted}">0</text><text x="492" y="206" font-size="9" fill="${c.muted}">${xMax}</text>`;
 svg.innerHTML=html;
}

function drawScoreDistChart(data=activeDashboard){
 const svg=svgFrame("scoreDistChart",560,190);if(!svg)return;
 const pill=document.getElementById("scoreDistPill");
 const hist=data.scoreHistogram;
 const w=560,h=190,pX=34,pY=22,c=chartColors();
 if(!hist||!hist.total||!hist.total.length){
  if(pill)pill.textContent="Upload CSV for live histogram";
  svg.innerHTML=`<g stroke="${c.grid}"><line x1="34" y1="168" x2="548" y2="168"/><line x1="34" y1="22" x2="548" y2="22"/></g><text x="290" y="98" font-size="11" fill="${c.muted}" text-anchor="middle">Upload a CSV in Live API Mode to view the live y* centroid score distribution.</text>`;
  return;
 }
 if(pill)pill.textContent=`Mean y* = ${Number(data.meanScore||0).toFixed(2)}`;
 const nBins=hist.total.length;
 const hasSplit=Boolean(hist.benign&&hist.attack);
 const maxCount=Math.max(1,...hist.total);
 const chartW=w-pX-14,chartH=h-pY-24;
 const barW=chartW/nBins;
 let html=`<g stroke="${c.grid}"><line x1="${pX}" y1="${h-22}" x2="548" y2="${h-22}"/><line x1="${pX}" y1="${pY}" x2="548" y2="${pY}"/></g>`;
 for(let i=0;i<nBins;i++){
  const x=pX+i*barW+1.5;
  const bw=Math.max(2,barW-3);
  if(hasSplit){
   const bCnt=hist.benign[i]||0,aCnt=hist.attack[i]||0;
   const bH=(bCnt/maxCount)*chartH,aH=(aCnt/maxCount)*chartH;
   const by=h-22-bH,ay=by-aH;
   if(bH>0)html+=`<rect x="${x}" y="${by}" width="${bw}" height="${bH}" fill="#35a66f" opacity=".82"><title>Bin ${i*5}–${(i+1)*5} · Benign: ${bCnt.toLocaleString()}</title></rect>`;
   if(aH>0)html+=`<rect x="${x}" y="${ay}" width="${bw}" height="${aH}" fill="#cb5b55" opacity=".85"><title>Bin ${i*5}–${(i+1)*5} · Attack: ${aCnt.toLocaleString()}</title></rect>`;
  }else{
   const tCnt=hist.total[i]||0;
   const tH=(tCnt/maxCount)*chartH;
   if(tH>0)html+=`<rect x="${x}" y="${h-22-tH}" width="${bw}" height="${tH}" fill="${c.blue}" opacity=".82"><title>Bin ${i*5}–${(i+1)*5} · Alerts: ${tCnt.toLocaleString()}</title></rect>`;
  }
 }
 [30,48,58.5].forEach(th=>{
  const tx=pX+(th/100)*chartW;
  html+=`<line x1="${tx}" y1="${pY}" x2="${tx}" y2="${h-22}" stroke="${c.ink}" stroke-width="1" stroke-dasharray="3 3" opacity=".65"/>`;
 });
 [0,30,48,58.5,100].forEach(tick=>{
  const tx=pX+(tick/100)*chartW;
  html+=`<text x="${tx}" y="186" font-size="8.5" fill="${c.muted}" text-anchor="middle">${tick}</text>`;
 });
 if(hasSplit){
  html+=`<circle cx="420" cy="10" r="3" fill="#35a66f"/><text x="427" y="13" font-size="9" fill="${c.legend}">Benign</text><circle cx="482" cy="10" r="3" fill="#cb5b55"/><text x="489" y="13" font-size="9" fill="${c.legend}">Attack</text>`;
 }else{
  html+=`<text x="${pX}" y="13" font-size="9" fill="${c.muted}">ALERTS PER 5-PT SCORE BIN</text>`;
 }
 svg.innerHTML=html;
}

function populateTables(data=activeDashboard){
 const benchEl=document.getElementById("benchmarkTable");
 const noiseEl=document.getElementById("noiseTable");
 const confEl=document.getElementById("confusionTable");
 const cleanPill=document.getElementById("benchCleanPill");
 const noisePill=document.getElementById("benchNoisePill");
 const confPill=document.getElementById("confusionPill");
 const badgeText=data.isLive?`Live CSV · ${Number(data.total||0).toLocaleString()}`:`Benchmark · ${Number(data.total||0).toLocaleString()}`;
 if(cleanPill)cleanPill.textContent=badgeText;
 if(noisePill)noisePill.textContent=data.isLive?(data.hasLabels?"Live CSV":"Unlabeled"):"Benchmark";
 if(confPill)confPill.textContent=data.isLive?(data.hasLabels?"Live CSV":"Unlabeled"):"Benchmark";

 if(!data.hasLabels||!data.models){
  if(benchEl)benchEl.innerHTML=`<tr><td colspan="7" style="color:#87929f">Upload a CSV containing a binary <code>label</code> column (0/1) to compute live Accuracy, Precision, Recall, F1, FPR, and Latency.</td></tr>`;
  if(noiseEl)noiseEl.innerHTML=`<tr><td colspan="4" style="color:#87929f">Ground-truth labels required for noise stress test.</td></tr>`;
  if(confEl)confEl.innerHTML=`<tr><td colspan="5" style="color:#87929f">Ground-truth labels required for TP / FP / TN / FN breakdown.</td></tr>`;
  return;
 }
 const m=data.models.Mamdani,c=data.models.Crisp,t=data.models.CART;
 const fmtLat=v=>(v===undefined||v===null)?"—":Number(v).toFixed(2);
 if(benchEl){
  benchEl.innerHTML=`<tr><td><b>Mamdani FIS</b></td><td>${m.acc.toFixed(2)}%</td><td>${m.prec.toFixed(2)}%</td><td>${m.rec.toFixed(2)}%</td><td>${m.f1.toFixed(2)}%</td><td>${m.fpr.toFixed(2)}%</td><td>${fmtLat(m.lat_us)}</td></tr><tr><td>Crisp rules</td><td>${c.acc.toFixed(2)}%</td><td>${c.prec.toFixed(2)}%</td><td>${c.rec.toFixed(2)}%</td><td>${c.f1.toFixed(2)}%</td><td>${c.fpr.toFixed(2)}%</td><td>${fmtLat(c.lat_us)}</td></tr><tr><td>CART depth 5</td><td>${t.acc.toFixed(2)}%</td><td>${t.prec.toFixed(2)}%</td><td>${t.rec.toFixed(2)}%</td><td>${t.f1.toFixed(2)}%</td><td>${t.fpr.toFixed(2)}%</td><td>${fmtLat(t.lat_us)}</td></tr>`;
 }
 if(noiseEl){
  noiseEl.innerHTML=(data.noise||[]).map(r=>`<tr><td>${Number(r.sigma).toFixed(1)}</td><td>${Number(r.Mamdani.f1).toFixed(2)}% / ${Number(r.Mamdani.fpr).toFixed(2)}%</td><td>${Number(r.Crisp.f1).toFixed(2)}% / ${Number(r.Crisp.fpr).toFixed(2)}%</td><td>${Number(r.CART.f1).toFixed(2)}% / ${Number(r.CART.fpr).toFixed(2)}%</td></tr>`).join("");
 }
 if(confEl){
  const fmtRow=(label,obj,bold)=>`<tr><td>${bold?`<b>${label}</b>`:label}</td><td>${Number(obj.tp||0).toLocaleString()}</td><td>${Number(obj.fp||0).toLocaleString()}</td><td>${Number(obj.tn||0).toLocaleString()}</td><td>${Number(obj.fn||0).toLocaleString()}</td></tr>`;
  confEl.innerHTML=fmtRow("Mamdani FIS",m,true)+fmtRow("Crisp rules",c,false)+fmtRow("CART depth 5",t,false);
 }
}

function renderDashboardMetrics(data){
 activeDashboard=data;
 const setText=(id,text)=>{const el=document.getElementById(id);if(el)el.textContent=text};
 const total=Number(data.total||0);

 setText("kpiDatasetLabel",data.isLive?"Uploaded alerts":"Test alerts");
 setText("kpiDatasetTag",data.isLive?"LIVE CSV":"DATASET");
 setText("kpiDatasetVal",total.toLocaleString());
 setText("kpiDatasetSub",data.datasetName||"Stratified hold-out set");

 if(data.hasLabels&&data.models){
  const m=data.models.Mamdani;
  setText("kpiDetectLabel","Attack detection");
  setText("kpiDetectVal",`${m.rec.toFixed(2)}%`);
  setText("kpiDetectSub",`Recall · ${Number(data.detectedAttacks||0).toLocaleString()} of ${Number(data.attackCount||0).toLocaleString()} attacks`);
  setText("kpiFprVal",`${m.fpr.toFixed(2)}%`);
  setText("kpiFprSub",m.fpr<=5.0?"Within 5.0% target":"Above 5.0% target");
 }else{
  setText("kpiDetectLabel","Escalation rate");
  setText("kpiDetectVal",`${Number(data.mamdaniEscalationRate||0).toFixed(2)}%`);
  setText("kpiDetectSub",`${Number(data.mamdaniEscalated||0).toLocaleString()} of ${total.toLocaleString()} escalated`);
  setText("kpiFprVal","N/A");
  setText("kpiFprSub","No label column in CSV");
 }

 setText("kpiLatVal",formatLatency(data.latencyUs));
 setText("kpiLatSub",data.isLive&&data.totalMs!==null?`Per alert (${data.totalMs.toFixed(1)} ms total)`:"Per alert on benchmark");

 const qc=data.queueCounts||{};
 const qIgnore=Number(qc["Ignore / Auto-Close"]||0);
 const qMonitor=Number(qc["L1 Monitor"]||0);
 const qInvestigate=Number(qc["L1 Investigate"]||0);
 const qEscalation=Number(qc["Immediate Escalation"]||0);
 const pct=v=>total>0?`${(v/total*100).toFixed(2)}%`:"0%";
 setText("queueTotalPill",`${total.toLocaleString()} alerts`);
 setText("queueCountIgnore",qIgnore.toLocaleString());
 setText("queueCountMonitor",qMonitor.toLocaleString());
 setText("queueCountInvestigate",qInvestigate.toLocaleString());
 setText("queueCountEscalation",qEscalation.toLocaleString());
 document.getElementById("queueRowIgnore")?.style.setProperty("--p",pct(qIgnore));
 document.getElementById("queueRowMonitor")?.style.setProperty("--p",pct(qMonitor));
 document.getElementById("queueRowInvestigate")?.style.setProperty("--p",pct(qInvestigate));
 document.getElementById("queueRowEscalation")?.style.setProperty("--p",pct(qEscalation));

 const setBar=(valId,fillId,val,label)=>{
  setText(valId,label);
  const fill=document.getElementById(fillId);
  if(fill)fill.style.width=`${Math.max(0,Math.min(100,val))}%`;
 };
 if(data.hasLabels&&data.models){
  setText("modelPanelTitle",data.isLive?"Live dataset F1 comparison":"Clean telemetry benchmark");
  setText("modelPanelPill",data.isLive?"Live CSV":"Benchmark");
  setBar("barMamdaniVal","barMamdaniFill",data.models.Mamdani.f1,`${data.models.Mamdani.f1.toFixed(2)}%`);
  setBar("barCrispVal","barCrispFill",data.models.Crisp.f1,`${data.models.Crisp.f1.toFixed(2)}%`);
  setBar("barCartVal","barCartFill",data.models.CART.f1,`${data.models.CART.f1.toFixed(2)}%`);
 }else{
  setText("modelPanelTitle","Escalation rate (unlabeled)");
  setText("modelPanelPill","Live CSV");
  const mRate=Number(data.mamdaniEscalationRate||0);
  const cRate=Number(data.crispEscalationRate||0);
  setBar("barMamdaniVal","barMamdaniFill",mRate,`${mRate.toFixed(2)}%`);
  setBar("barCrispVal","barCrispFill",cRate,`${cRate.toFixed(2)}%`);
  setBar("barCartVal","barCartFill",0,"Needs labels");
 }

 setText("noisePanelPill",data.isLive?(data.hasLabels?"Live CSV":"Unlabeled"):"Benchmark");
 const resetBtn=document.getElementById("resetBenchmarkBtn");
 if(resetBtn)resetBtn.style.display=data.isLive?"inline-block":"none";

 populateTables(data);
 drawNoiseChart(data.noise,data.hasLabels);
 drawScoreDistChart(data);
 drawMfChart("inputMfChart","input");
 drawMfChart("outputMfChart","output");
 populateRules(data);
 renderPreventionView(data);
}

const PREVENTION_CHECKLIST_ITEMS=[
 {id:"clamp",title:"Input validation & 0–10 clamping",desc:"Clamp every incoming x1–x4 indicator to [0, 10] and reject malformed telemetry before scoring."},
 {id:"scaler",title:"Leakage-free UNSW normalization",desc:"Fit 99th-percentile rate/frequency scales exclusively on designated training data via SENTINEL_TRAINING_CSV."},
 {id:"override",title:"Analyst override & feedback loop",desc:"Maintain a documented L1/L2 override path for false positives and false negatives to refine thresholds."},
 {id:"calibrate",title:"Cutoff & SOC queue calibration",desc:"Validate the 58.5 attack cutoff and 30 / 48 / 58.5 queue boundaries against historical incident outcomes."},
 {id:"audit",title:"Structured JSON audit logging",desc:"Retain raw telemetry, normalized x1–x4, rule firing strengths, and centroid y* for every escalated alert."},
 {id:"noise",title:"Periodic noise-robustness re-testing",desc:"Re-run clean and Gaussian noise benchmarks (σ = 0.0–1.5) whenever membership shapes or rules change."}
];
const checkedSafeguards=new Set();

function renderPreventionChecklist(){
 const wrap=document.getElementById("preventionChecklist");
 const pill=document.getElementById("prevCheckCount");
 if(pill)pill.textContent=`${checkedSafeguards.size} / ${PREVENTION_CHECKLIST_ITEMS.length} verified`;
 if(!wrap)return;
 wrap.innerHTML=PREVENTION_CHECKLIST_ITEMS.map(item=>{
  const isChecked=checkedSafeguards.has(item.id);
  return `<label class="check-item${isChecked?" checked":""}"><input type="checkbox" data-check-id="${item.id}"${isChecked?" checked":""}><div><b>${item.title}</b><small>${item.desc}</small></div></label>`;
 }).join("");
 wrap.querySelectorAll("input[type=checkbox]").forEach(cb=>{
  cb.addEventListener("change",()=>{
   const id=cb.dataset.checkId;
   if(cb.checked)checkedSafeguards.add(id);else checkedSafeguards.delete(id);
   renderPreventionChecklist();
  });
 });
}

function severityForValue(v){
 if(v>=7.5)return {label:"Critical",cls:"sev-critical",rank:4};
 if(v>=5.5)return {label:"High",cls:"sev-high",rank:3};
 if(v>=3.5)return {label:"Medium",cls:"sev-medium",rank:2};
 return {label:"Low",cls:"sev-low",rank:1};
}

function renderPreventionView(data=activeDashboard){
 const setText=(id,text)=>{const el=document.getElementById(id);if(el)el.textContent=text};
 const qc=data.queueCounts||{};
 const total=Math.max(1,Number(data.total||0));
 const qEsc=Number(qc["Immediate Escalation"]||0);
 const qInv=Number(qc["L1 Investigate"]||0);
 const qMon=Number(qc["L1 Monitor"]||0);
 const qIgn=Number(qc["Ignore / Auto-Close"]||0);

 setText("prevEscalationCount",qEsc.toLocaleString());
 setText("prevEscalationSub",`${(qEsc/total*100).toFixed(1)}% of alerts · isolate & block`);
 setText("prevInvestigateCount",qInv.toLocaleString());
 setText("prevInvestigateSub",`${(qInv/total*100).toFixed(1)}% of alerts · correlate SIEM/EDR`);
 setText("prevMonitorCount",qMon.toLocaleString());
 setText("prevMonitorSub",`${(qMon/total*100).toFixed(1)}% of alerts · tune & rate-limit`);
 setText("prevIgnoreCount",qIgn.toLocaleString());
 setText("prevIgnoreSub",`${(qIgn/total*100).toFixed(1)}% of alerts · auto-close & archive`);

 const usingDataset=Boolean(data.isLive&&data.featureMeans);
 const vals=usingDataset?data.featureMeans:state.values;
 const scoreNow=usingDataset&&data.meanScore!==null?data.meanScore:mamdani(state.values).score;
 const sourceLabel=usingDataset?`Live CSV · ${Number(data.total||0).toLocaleString()} alerts`:`Current alert · y* = ${scoreNow.toFixed(1)}`;
 setText("prevSourcePill",sourceLabel);

 const topRules=(data.isLive&&Array.isArray(data.ruleStats)&&data.ruleStats.length)
  ?[...data.ruleStats].filter(r=>r.fire_count>0).sort((a,b)=>b.fire_count-a.fire_count).slice(0,3).map(r=>`${r.rule} (${r.fire_rate.toFixed(1)}%)`).join(", ")
  :mamdani(state.values).active.sort((a,b)=>b.w-a.w).slice(0,3).map(r=>`R${String(r.rule).padStart(2,"0")} (w=${r.w.toFixed(2)})`).join(", ");

 const drivers=[
  {
   key:"x1",
   val:Number(vals[0]||0),
   title:"Flow Anomaly & Volumetric Flood Prevention (x1)",
   summary:"Mitigates high packet-rate spikes, DDoS floods, and abnormal traffic surges.",
   actions:[
    "Enable upstream DDoS scrubbing, SYN cookies, and edge gateway flow throttling.",
    "Configure dynamic firewall/WAF rate-limiting policies per source subnet.",
    "Alert on sustained flow-rate deviations above the 99th-percentile baseline."
   ]
  },
  {
   key:"x2",
   val:Number(vals[1]||0),
   title:"Connection Burst & Recon Containment (x2)",
   summary:"Stops rapid service scanning, brute-force logins, and lateral connection bursts.",
   actions:[
    "Enforce per-source concurrent connection caps and automated IPS/fail2ban blocks.",
    "Segment internal VLANs so compromised hosts cannot sweep multiple services.",
    "Correlate burst sources against scheduled IT backup/scanner allowlists to cut false positives."
   ]
  },
  {
   key:"x3",
   val:Number(vals[2]||0),
   title:"Threat-Intel IOC Blocking & Endpoint Containment (x3)",
   summary:"Neutralizes confirmed malicious indicators, C2 beacons, and suspicious TTL anomalies.",
   actions:[
    "Push malicious IPs, CIDRs, and C2 domains to perimeter firewall and DNS sinkhole blocklists.",
    "Quarantine affected endpoints via EDR and revoke active sessions or exposed credentials.",
    "Enable automated threat-intel feed enrichment with continuous IOC expiration tracking."
   ]
  },
  {
   key:"x4",
   val:Number(vals[3]||0),
   title:"Critical Asset & Core Service Hardening (x4)",
   summary:"Protects high-criticality targets including DNS (9.5), SSH (9.2), SMTP (8.5), HTTP (8.0), and FTP (7.5).",
   actions:[
    "Enforce SSH key-only authentication, MFA, and bastion-only access on critical servers.",
    "Apply DNS response rate limiting (RRL), DNSSEC, SMTP SPF/DKIM/DMARC, and WAF rules for HTTP.",
    "Replace plaintext FTP with SFTP and isolate crown-jewel assets under zero-trust micro-segmentation."
   ]
  }
 ].map(d=>({...d,sev:severityForValue(d.val)})).sort((a,b)=>b.val-a.val);

 const prevList=document.getElementById("livePreventionList");
 if(prevList){
  const metricPrefix=usingDataset?"Live dataset mean":"Current alert";
  prevList.innerHTML=drivers.map(d=>`
   <div class="prev-card">
    <div class="prev-card-head">
     <h3>${d.title}</h3>
     <span class="sev-badge ${d.sev.cls}">${d.sev.label} · ${d.val.toFixed(2)}/10</span>
    </div>
    <p>${d.summary}</p>
    <ul>${d.actions.map(a=>`<li>${a}</li>`).join("")}</ul>
    <div class="prev-meta">${metricPrefix} <b>${d.key} = ${d.val.toFixed(2)}</b>${topRules?` · Top active rules: ${topRules}`:""}</div>
   </div>
  `).join("");
 }

 const activeTier=scoreNow>=58.5?"Immediate Escalation":scoreNow>=48.0?"L1 Investigate":scoreNow>=30.0?"L1 Monitor":"Ignore / Auto-Close";
 setText("prevTierPill",usingDataset?`Mean y* = ${scoreNow.toFixed(1)} (${activeTier})`:`Current: ${activeTier}`);

 const playbooks=[
  {
   tier:"Immediate Escalation",
   range:"y* ≥ 58.5",
   sev:"sev-critical",
   count:qEsc,
   steps:[
    "Immediately block offending source IPs/IOCs at perimeter firewall and isolate targeted host.",
    "Open P1 incident ticket, capture volatile forensics/PCAPs, and rotate privileged credentials."
   ]
  },
  {
   tier:"L1 Investigate",
   range:"48.0 – 58.49",
   sev:"sev-high",
   count:qInv,
   steps:[
    "Correlate alert with EDR process trees, DNS logs, and threat-intel reputation feeds.",
    "Apply temporary rate-limiting and escalate to L2 if persistence or lateral movement appears."
   ]
  },
  {
   tier:"L1 Monitor",
   range:"30.0 – 47.99",
   sev:"sev-medium",
   count:qMon,
   steps:[
    "Cross-check traffic against scheduled IT admin backups, vulnerability scans, and maintenance windows.",
    "Track rolling connection trends and tune service allowlists to keep FPR within the 5.0% target."
   ]
  },
  {
   tier:"Ignore / Auto-Close",
   range:"y* < 30.0",
   sev:"sev-low",
   count:qIgn,
   steps:[
    "Auto-close benign baseline chatter while retaining structured JSON score logs for auditability.",
    "Periodically sample closed alerts to detect stealthy low-and-slow evasion attempts."
   ]
  }
 ];

 const pbEl=document.getElementById("tierPlaybookList");
 if(pbEl){
  pbEl.innerHTML=playbooks.map(pb=>{
   const hl=pb.tier===activeTier?" highlight":"";
   return `
    <div class="playbook-card${hl}">
     <div class="playbook-head">
      <h3>${pb.tier}</h3>
      <span class="sev-badge ${pb.sev}">${pb.range} · ${pb.count.toLocaleString()}</span>
     </div>
     <ul>${pb.steps.map(s=>`<li>${s}</li>`).join("")}</ul>
    </div>
   `;
  }).join("");
 }

 renderPreventionChecklist();
}

function syncDashboardFromBatch(body,filename){
 const b=body.benchmark||{};
 renderDashboardMetrics({
  isLive:true,
  datasetName:filename||b.dataset||"Uploaded CSV",
  total:body.processed,
  hasLabels:Boolean(b.has_labels),
  attackCount:b.attack_count||0,
  detectedAttacks:b.detected_attacks||0,
  latencyUs:b.latency_us,
  totalMs:b.total_ms??null,
  mamdaniEscalated:b.mamdani_escalated||0,
  mamdaniEscalationRate:b.mamdani_escalation_rate||0,
  crispEscalationRate:b.crisp_escalation_rate||0,
  featureMeans:b.feature_means||null,
  meanScore:b.mean_score??null,
  scoreHistogram:b.score_histogram||null,
  ruleStats:b.rule_stats||null,
  queueCounts:body.queue_counts||{},
  models:b.models||null,
  noise:b.noise||null
 });
 if(body.results&&body.results.length){
  triageLiveState.queue="all";
  triageLiveState.classification="all";
  triageLiveState.offset=0;
  triageLiveState.totalMatching=body.processed;
  const qSel=document.getElementById("triageQueueFilter");if(qSel)qSel.value="all";
  inspectAlertInLiveTriage(body.results[0],0,body.processed);
  const prevBtn=document.getElementById("triagePrevBtn");if(prevBtn)prevBtn.disabled=true;
  const nextBtn=document.getElementById("triageNextBtn");if(nextBtn)nextBtn.disabled=body.processed<=1;
 }
}

function populateRules(data=activeDashboard){
 const el=document.getElementById("allRules");
 if(!el)return;
 const stats=data&&data.isLive&&Array.isArray(data.ruleStats)&&data.ruleStats.length===rules.length?data.ruleStats:null;
 const pill=document.getElementById("allRulesPill");
 if(pill)pill.textContent=stats?`Live firing · ${Number(data.total||0).toLocaleString()} alerts`:"Static rules";
 el.innerHTML=rules.map((r,i)=>{
  if(!stats){
   return `<div class="rule-card"><b>R${String(i+1).padStart(2,"0")}</b><span> ${r[0]} · ${r[1]} · ${r[2]} · ${r[3]}</span><strong>${r[4]}</strong></div>`;
  }
  const s=stats[i];
  const hot=s.fire_rate>=15?" hot":"";
  return `<div class="rule-card${hot}"><b>R${String(i+1).padStart(2,"0")}</b><span> ${r[0]} · ${r[1]} · ${r[2]} · ${r[3]}</span><strong>${r[4]}</strong><div class="rule-stat"><span>${Number(s.fire_count).toLocaleString()} fired</span><span>${Number(s.fire_rate).toFixed(1)}% · w̄ ${Number(s.avg_strength).toFixed(2)}</span></div><div class="rule-heat"><i style="width:${Math.min(100,s.fire_rate)}%"></i></div></div>`;
 }).join("");
}

document.querySelectorAll(".nav-item").forEach(btn=>btn.addEventListener("click",()=>switchToView(btn.dataset.view)));

document.getElementById("triageQueueFilter")?.addEventListener("change",e=>{
 triageLiveState.queue=e.target.value;
 triageLiveState.classification="all";
 triageLiveState.offset=0;
 loadTriageLiveAlert(0);
});
document.getElementById("triagePrevBtn")?.addEventListener("click",()=>{
 if(triageLiveState.offset>0)loadTriageLiveAlert(triageLiveState.offset-1);
});
document.getElementById("triageNextBtn")?.addEventListener("click",()=>{
 if(triageLiveState.offset<triageLiveState.totalMatching-1)loadTriageLiveAlert(triageLiveState.offset+1);
});

renderDashboardMetrics(DEFAULT_DASHBOARD);update();

async function checkApi(){
 try{
  const response=await fetch(`${apiState.baseUrl}/health`,{headers:{Accept:"application/json"}});
  if(!response.ok)throw new Error(`Health check returned ${response.status}`);
  const body=await response.json();apiState.available=true;
  const status=document.getElementById("apiStatus");if(status)status.innerHTML=`<span></span><b>API online</b>`;
  return body;
 }catch(error){apiState.available=false;const status=document.getElementById("apiStatus");if(status)status.innerHTML=`<span></span><b>API unavailable</b>`;return null}
}

async function fetchApiScore(values){
 const response=await fetch(`${apiState.baseUrl}/score`,{method:"POST",headers:{"Content-Type":"application/json","Accept":"application/json"},body:JSON.stringify({x1:values[0],x2:values[1],x3:values[2],x4:values[3]})});
 if(!response.ok){let message="API score request failed";try{message=(await response.json()).error||message}catch(_){}throw new Error(message)}
 return response.json();
}

async function updateBatchCount(){
 if(!apiState.available)return;
}

const batchViewState={
 batchId:null,
 filename:"",
 total:0,
 processed:0,
 failed:0,
 queueCounts:{},
 classificationCounts:{Attack:0,Benign:0},
 queue:"all",
 classification:"all",
 offset:0,
 limit:100,
 totalMatching:0
};

const QUEUE_META=[
 {key:"Ignore / Auto-Close",dot:"gray"},
 {key:"L1 Monitor",dot:"amber"},
 {key:"L1 Investigate",dot:"orange"},
 {key:"Immediate Escalation",dot:"red"}
];

function renderBatchQueueCards(){
 const counts=document.getElementById("batchQueueCounts");
 if(!counts)return;
 counts.innerHTML=QUEUE_META.map(({key,dot})=>{
  const count=Number(batchViewState.queueCounts[key]||0);
  const active=batchViewState.queue===key?" active":"";
  return `<button type="button" class="batch-count${active}" data-queue="${key}" title="Click to view all ${key} entries"><span><i class="queue-dot ${dot}"></i>${key}</span><b>${count.toLocaleString()}</b></button>`;
 }).join("");
 counts.querySelectorAll(".batch-count").forEach(btn=>{
  btn.addEventListener("click",()=>{
   const selected=btn.dataset.queue;
   batchViewState.queue=(batchViewState.queue===selected)?"all":selected;
   batchViewState.classification="all";
   batchViewState.offset=0;
   fetchAndRenderBatchRows();
  });
 });
}

function renderBatchToolbar(){
 const bar=document.getElementById("batchToolbar");
 if(!bar)return;
 if(!batchViewState.batchId){bar.style.display="none";return;}
 bar.style.display="flex";
 const atk=Number(batchViewState.classificationCounts.Attack||0);
 const ben=Number(batchViewState.classificationCounts.Benign||0);
 const allActive=batchViewState.queue==="all"&&batchViewState.classification==="all"?" active":"";
 const atkActive=batchViewState.queue==="all"&&batchViewState.classification==="Attack"?" active":"";
 const benActive=batchViewState.queue==="all"&&batchViewState.classification==="Benign"?" active":"";
 const queueBadge=batchViewState.queue!=="all"?`<span class="pill">Queue: ${batchViewState.queue}</span>`:"";
 bar.innerHTML=`
  <div class="batch-filter-group">
   <button type="button" class="filter-pill${allActive}" data-class="all">All (${batchViewState.processed.toLocaleString()})</button>
   <button type="button" class="filter-pill${atkActive}" data-class="Attack">Attack (${atk.toLocaleString()})</button>
   <button type="button" class="filter-pill${benActive}" data-class="Benign">Benign (${ben.toLocaleString()})</button>
   ${queueBadge}
  </div>
  <div class="batch-page-controls">
   <label>Rows per page
    <select id="batchPageSize">
     ${[100,250,500,1000].map(sz=>`<option value="${sz}"${batchViewState.limit===sz?" selected":""}>${sz}</option>`).join("")}
    </select>
   </label>
  </div>
 `;
 bar.querySelectorAll(".filter-pill").forEach(btn=>{
  btn.addEventListener("click",()=>{
   batchViewState.queue="all";
   batchViewState.classification=btn.dataset.class;
   batchViewState.offset=0;
   fetchAndRenderBatchRows();
  });
 });
 const sizeSelect=document.getElementById("batchPageSize");
 if(sizeSelect){
  sizeSelect.addEventListener("change",()=>{
   batchViewState.limit=Number(sizeSelect.value)||100;
   batchViewState.offset=0;
   fetchAndRenderBatchRows();
  });
 }
}

function renderBatchTableRows(rows){
 const wrap=document.getElementById("batchTableWrap");
 if(!wrap)return;
 if(!rows||!rows.length){
  wrap.innerHTML=`<div style="padding:18px;text-align:center;color:#87929f;font-size:12px">No entries match this filter.</div>`;
  return;
 }
 wrap.innerHTML=`<table><thead><tr><th>#</th><th>x1</th><th>x2</th><th>x3</th><th>x4</th><th>y*</th><th>Classification</th><th>Queue</th><th>Inspect</th></tr></thead><tbody>${rows.map((row,i)=>`<tr><td>${(row.index+1).toLocaleString()}</td><td>${row.x1.toFixed(2)}</td><td>${row.x2.toFixed(2)}</td><td>${row.x3.toFixed(2)}</td><td>${row.x4.toFixed(2)}</td><td><b>${row.y_star.toFixed(2)}</b></td><td>${row.classification}</td><td>${row.queue}</td><td><button type="button" class="inspect-btn" data-pos="${i}">Triage</button></td></tr>`).join("")}</tbody></table>`;
 wrap.querySelectorAll(".inspect-btn").forEach(btn=>{
  btn.addEventListener("click",()=>{
   const i=Number(btn.dataset.pos);
   const row=rows[i];
   if(!row)return;
   triageLiveState.queue=batchViewState.queue;
   triageLiveState.classification=batchViewState.classification;
   triageLiveState.offset=batchViewState.offset+i;
   triageLiveState.totalMatching=batchViewState.totalMatching;
   const qSel=document.getElementById("triageQueueFilter");if(qSel)qSel.value=triageLiveState.queue;
   inspectAlertInLiveTriage(row,triageLiveState.offset,triageLiveState.totalMatching);
   const prevBtn=document.getElementById("triagePrevBtn");if(prevBtn)prevBtn.disabled=triageLiveState.offset<=0;
   const nextBtn=document.getElementById("triageNextBtn");if(nextBtn)nextBtn.disabled=triageLiveState.offset>=triageLiveState.totalMatching-1;
   switchToView("triage");
  });
 });
}

function renderBatchPagination(){
 const pag=document.getElementById("batchPagination");
 if(!pag)return;
 if(!batchViewState.batchId){pag.style.display="none";return;}
 pag.style.display="flex";
 const total=batchViewState.totalMatching;
 const start=total>0?batchViewState.offset+1:0;
 const end=Math.min(total,batchViewState.offset+batchViewState.limit);
 const totalPages=Math.max(1,Math.ceil(total/batchViewState.limit));
 const curPage=Math.min(totalPages,Math.floor(batchViewState.offset/batchViewState.limit)+1);
 const filterDesc=batchViewState.queue!=="all"?batchViewState.queue:(batchViewState.classification!=="all"?batchViewState.classification:"All alerts");
 pag.innerHTML=`
  <span>Showing <b>${start.toLocaleString()}–${end.toLocaleString()}</b> of <b>${total.toLocaleString()}</b> (${filterDesc})</span>
  <div class="page-btns">
   <button type="button" class="page-btn" id="pageFirst"${curPage<=1?" disabled":""}>« First</button>
   <button type="button" class="page-btn" id="pagePrev"${curPage<=1?" disabled":""}>‹ Prev</button>
   <span>Page ${curPage.toLocaleString()} / ${totalPages.toLocaleString()}</span>
   <button type="button" class="page-btn" id="pageNext"${curPage>=totalPages?" disabled":""}>Next ›</button>
   <button type="button" class="page-btn" id="pageLast"${curPage>=totalPages?" disabled":""}>Last »</button>
  </div>
 `;
 document.getElementById("pageFirst")?.addEventListener("click",()=>{batchViewState.offset=0;fetchAndRenderBatchRows();});
 document.getElementById("pagePrev")?.addEventListener("click",()=>{batchViewState.offset=Math.max(0,batchViewState.offset-batchViewState.limit);fetchAndRenderBatchRows();});
 document.getElementById("pageNext")?.addEventListener("click",()=>{batchViewState.offset=Math.min((totalPages-1)*batchViewState.limit,batchViewState.offset+batchViewState.limit);fetchAndRenderBatchRows();});
 document.getElementById("pageLast")?.addEventListener("click",()=>{batchViewState.offset=(totalPages-1)*batchViewState.limit;fetchAndRenderBatchRows();});
}

async function fetchAndRenderBatchRows(){
 if(!batchViewState.batchId)return;
 renderBatchQueueCards();
 renderBatchToolbar();
 const params=new URLSearchParams({
  queue:batchViewState.queue,
  classification:batchViewState.classification,
  offset:String(batchViewState.offset),
  limit:String(batchViewState.limit)
 });
 try{
  const response=await fetch(`${apiState.baseUrl}/score/batch/${encodeURIComponent(batchViewState.batchId)}/rows?${params.toString()}`,{headers:{Accept:"application/json"}});
  const body=await response.json();
  if(!response.ok)throw new Error(body.error||"Could not load filtered entries");
  batchViewState.totalMatching=body.total_matching;
  renderBatchTableRows(body.results);
  renderBatchPagination();
 }catch(error){
  const status=document.getElementById("batchStatus");
  if(status){status.className="batch-status error";status.textContent=error.message;}
 }
}

async function uploadBatchCsv(file){
 const status=document.getElementById("batchStatus");
 if(apiState.mode!=="api"){
  status.className="batch-status error";status.textContent="Switch to Live API Mode before uploading a batch CSV.";return;
 }
 if(!file)return;
 status.className="batch-status";status.textContent=`Uploading & analyzing ${file.name}...`;
 const form=new FormData();form.append("file",file);
 try{
  const response=await fetch(`${apiState.baseUrl}/score/batch?preview_limit=${batchViewState.limit}`,{method:"POST",body:form});
  const body=await response.json();
  if(!response.ok)throw new Error(body.error||"Batch scoring failed");
  batchViewState.batchId=body.batch_id||null;
  batchViewState.filename=file.name;
  batchViewState.total=body.total;
  batchViewState.processed=body.processed;
  batchViewState.failed=body.failed;
  batchViewState.queueCounts=body.queue_counts||{};
  batchViewState.classificationCounts=body.classification_counts||{
   Attack:Number((body.queue_counts||{})["Immediate Escalation"]||0),
   Benign:Math.max(0,body.processed-Number((body.queue_counts||{})["Immediate Escalation"]||0))
  };
  batchViewState.queue="all";
  batchViewState.classification="all";
  batchViewState.offset=0;
  batchViewState.totalMatching=body.processed;

  status.className="batch-status success";status.textContent=`Processed ${body.processed.toLocaleString()} of ${body.total.toLocaleString()} alerts · ${body.failed.toLocaleString()} failed · click any queue card or classification filter below to browse all entries`;
  renderBatchQueueCards();
  renderBatchToolbar();
  renderBatchTableRows(body.results);
  renderBatchPagination();
  syncDashboardFromBatch(body,file.name);
 }catch(error){status.className="batch-status error";status.textContent=`${error.message}. The local dashboard remains available.`}
 finally{const input=document.getElementById("csvUpload");if(input)input.value=""}
}

document.getElementById("resetBenchmarkBtn")?.addEventListener("click",()=>{
 batchViewState.batchId=null;
 const bar=document.getElementById("triageLiveBar");if(bar)bar.style.display="none";
 setTriageManualMode();
 renderDashboardMetrics(DEFAULT_DASHBOARD);
 const status=document.getElementById("batchStatus");
 if(status){status.className="batch-status";status.textContent="Restored default 3,000-alert benchmark. Upload a CSV to sync charts with live data."}
});

const modeSelect=document.getElementById("modeSelect");
if(modeSelect){
 modeSelect.addEventListener("change",async()=>{
  apiState.mode=modeSelect.value;
  if(apiState.mode==="api"){await checkApi();const status=document.getElementById("batchStatus");if(status){status.className="batch-status";status.textContent="Live API Mode active. Upload CSV batch alerts or adjust the live sliders."}}
  else{const status=document.getElementById("apiStatus");if(status)status.innerHTML=`<span></span><b>Local engine</b>`;const batchStatus=document.getElementById("batchStatus");if(batchStatus){batchStatus.className="batch-status";batchStatus.textContent="Available in Live API Mode. Upload a CSV containing UNSW-style raw telemetry or x1–x4 columns."}}
  update();
 });
}
const csvUpload=document.getElementById("csvUpload");
if(csvUpload){csvUpload.addEventListener("change",()=>uploadBatchCsv(csvUpload.files[0]))}

function applyTheme(theme){
 const isDark=theme==="dark";
 document.documentElement.setAttribute("data-theme",isDark?"dark":"light");
 const btn=document.getElementById("themeToggleBtn");
 if(btn){
  btn.textContent=isDark?"☀":"☾";
  btn.title=isDark?"Switch to light mode":"Switch to dark mode";
 }
 try{localStorage.setItem("sentinel_theme",isDark?"dark":"light");}catch(_){}
 drawCentroid(mamdani(state.values));
 drawNoiseChart(activeDashboard.noise,activeDashboard.hasLabels);
 drawScoreDistChart(activeDashboard);
 drawMfChart("inputMfChart","input");
 drawMfChart("outputMfChart","output");
}

document.getElementById("themeToggleBtn")?.addEventListener("click",()=>{
 const next=document.documentElement.getAttribute("data-theme")==="dark"?"light":"dark";
 applyTheme(next);
});

const savedTheme=(()=>{try{return localStorage.getItem("sentinel_theme");}catch(_){return null;}})();
applyTheme(savedTheme==="dark"?"dark":"light");
checkApi();
