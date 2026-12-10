'use strict';
let csrf='';
const $=id=>document.getElementById(id);
const alertText=text=>{$('alert').textContent=text;};
async function api(path,method='GET',payload){
 const opts={method,credentials:'same-origin',headers:{'Content-Type':'application/json'}};
 if(csrf)opts.headers['X-CSRF-Token']=csrf;
 if(payload)opts.body=JSON.stringify(payload);
 const r=await fetch('/api'+path,opts);const j=await r.json();if(!r.ok)throw new Error(j.error||'Request failed');return j;
}
function formData(form){return Object.fromEntries(new FormData(form));}
function el(tag,text,cls){const e=document.createElement(tag);e.textContent=text;if(cls)e.className=cls;return e;}
function renderCards(data){const root=$('cards');root.replaceChildren();const values=[['Registered devices',data.registered_devices,'No live endpoint connection'],['Email accounts',data.registered_mailboxes,'No provider authorization'],['Computer health',data.computer_health,'Live telemetry unavailable'],['Threat status',data.live_threats,'No IDS/IPS feed'],['Inbox',data.mailbox_unread,'Provider access required'],['Integrity',data.integrity.status,'Protected-file verification']];for(const [name,value,desc] of values){const card=el('div','','glass');card.append(el('div',name),el('div',String(value),'metric'),el('div',desc,'sub'));root.append(card);}}
async function refresh(){const [o,d,m,s]=await Promise.all([api('/overview'),api('/devices'),api('/mailboxes'),api('/security/status')]);renderCards(o);$('device-list').textContent=JSON.stringify(d.items,null,2);$('mailbox-list').textContent=JSON.stringify(m.items,null,2);$('integrity-result').textContent=JSON.stringify(s,null,2);}
function showSignedIn(on){$('auth').hidden=on;$('workspace').hidden=!on;}
$('register').addEventListener('submit',async e=>{e.preventDefault();try{await api('/register','POST',formData(e.target));alertText('Account created. Please sign in.');}catch(err){alertText(err.message);}});
$('login').addEventListener('submit',async e=>{e.preventDefault();try{const result=await api('/login','POST',formData(e.target));csrf=result.csrf;showSignedIn(true);await refresh();alertText('Signed in.');}catch(err){alertText(err.message);}});
$('signout').addEventListener('click',async()=>{try{await api('/logout','POST');}catch(_){}csrf='';showSignedIn(false);alertText('Signed out.');});
for(const button of document.querySelectorAll('nav [data-tab]'))button.addEventListener('click',()=>{for(const tab of document.querySelectorAll('.tab'))tab.hidden=true;$(button.dataset.tab).hidden=false;for(const b of document.querySelectorAll('nav [data-tab]'))b.classList.toggle('selected',b===button);});
for(const [form,path] of [['add-device','/devices'],['add-mailbox','/mailboxes']])$(form).addEventListener('submit',async e=>{e.preventDefault();try{const result=await api(path,'POST',formData(e.target));alertText(result.status);await refresh();}catch(err){alertText(err.message);}});
$('classify').addEventListener('submit',async e=>{e.preventDefault();try{$('prediction').textContent=JSON.stringify(await api('/email/classify','POST',formData(e.target)),null,2);}catch(err){alertText(err.message);}});


// PCG_SAFE_DEMO_V1: synthetic read-only preview; API authentication unchanged.
(function(){
  const auth=document.getElementById('auth');
  const workspace=document.getElementById('workspace');
  const alertBox=document.getElementById('alert');
  if(!auth||!workspace)return;
  auth.hidden=true;
  workspace.hidden=false;
  const banner=document.createElement('div');
  banner.className='pcg-demo-banner';
  banner.textContent='DEMO MODE: Sample data only. Sign-in and account changes are temporarily unavailable. No real computer or mailbox is connected.';
  workspace.parentNode.insertBefore(banner,workspace);
  if(alertBox)alertBox.textContent='Public read-only demonstration. Authentication remains enforced on the server.';
  const cards=document.getElementById('cards');
  if(cards){
    cards.replaceChildren();
    const samples=[['Devices','Not connected'],['Security','No live telemetry'],['Email','No mailbox authorization'],['Models','Research checkpoints saved'],['Integrity','Server-controlled'],['Notifications','Not configured']];
    for(const [title,value] of samples){
      const card=document.createElement('div');card.className='glass';
      const h=document.createElement('strong');h.textContent=title;
      const v=document.createElement('p');v.textContent=value;
      card.append(h,v);cards.appendChild(card);
    }
  }
  const devices=document.getElementById('device-list');if(devices)devices.textContent='No connected devices. Sample display only.';
  const mail=document.getElementById('mailbox-list');if(mail)mail.textContent='No connected mailboxes. Sample display only.';
  const integrity=document.getElementById('integrity-result');if(integrity)integrity.textContent='Demo mode: integrity details require authenticated administration.';
  const prediction=document.getElementById('prediction');if(prediction)prediction.textContent='Classification is disabled in public demo mode.';
  // Disable mutation and login-related controls in the demo UI.
  for(const form of document.querySelectorAll('form')){
    form.addEventListener('submit',function(event){event.preventDefault();event.stopImmediatePropagation();},true);
    for(const control of form.querySelectorAll('input,select,textarea,button'))control.disabled=true;
  }
  const signout=document.getElementById('signout');if(signout)signout.hidden=true;
  // Prevent frontend refresh requests to protected account endpoints.
  const navButtons=document.querySelectorAll('nav [data-tab]');
  for(const button of navButtons){
    button.addEventListener('click',()=>{
      for(const tab of document.querySelectorAll('.tab'))tab.hidden=true;
      const tab=document.getElementById(button.dataset.tab);if(tab)tab.hidden=false;
      for(const other of navButtons)other.classList.toggle('selected',other===button);
    },true);
  }
})();
