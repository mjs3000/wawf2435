const $ = (s,root=document) => root.querySelector(s);
const $$ = (s,root=document) => [...root.querySelectorAll(s)];
let currentUser = null;
let servicesCache = [];

async function api(url, options={}) {
  const opts = { credentials:'same-origin', ...options, headers:{ ...(options.body && !(options.body instanceof FormData) ? {'Content-Type':'application/json'} : {}), ...(options.headers||{}) } };
  const res = await fetch(url, opts);
  const data = await res.json().catch(()=>({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}
function toast(message) {
  $('#toastMessage').textContent = message;
  if (window.bootstrap) bootstrap.Toast.getOrCreateInstance($('#appToast')).show();
  else alert(message);
}
function formData(form){ return Object.fromEntries(new FormData(form).entries()); }
function statusClass(s){ return s==='Completed'?'completed':(['For Verification','Pending Requirements'].includes(s)?'pending':''); }
function appRow(a,withAction=false){
  return `<tr><td><strong>${escapeHtml(a.reference_no)}</strong></td><td>${escapeHtml(a.service_type)}</td><td><span class="status-pill ${statusClass(a.status)}">${escapeHtml(a.status)}</span></td><td>${escapeHtml(a.submitted_at||'')}</td>${withAction?`<td><button class="btn btn-sm btn-outline-primary" data-app-id="${a.id}">View details</button></td>`:''}</tr>`;
}
function escapeHtml(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function serviceCard(s){
 const icons={'Internet Service Request':'bi-file-earmark-text','Account Address Update':'bi-house-check','Billing Assistance Request':'bi-heart','New Connection Request':'bi-shop','Service Plan Change':'bi-card-checklist'};
 return `<div class="col-md-6 col-lg-4"><div class="service-card"><div class="service-icon"><i class="bi ${icons[s.name]||'bi-file-earmark'}"></i></div><h5>${escapeHtml(s.name)}</h5><p>${escapeHtml(s.description)}</p><div class="d-flex justify-content-between small text-muted mb-3"><span>${escapeHtml(s.fee)}</span><span>${escapeHtml(s.turnaround)}</span></div><a href="#request" class="btn btn-sm btn-outline-primary">Request service</a></div></div>`;
}
async function loadPublic(){
  servicesCache=await api('/api/services');
  $('#serviceCards').innerHTML=servicesCache.slice(0,3).map(serviceCard).join('');
  $('#allServiceCards').innerHTML=servicesCache.map(serviceCard).join('');
  $('#requestService').innerHTML=servicesCache.map(s=>`<option>${escapeHtml(s.name)}</option>`).join('');
  const anns=await api('/api/announcements');
  $('#announcementCards').innerHTML=anns.map(a=>`<div class="col-md-4"><div class="card h-100 border-0 shadow-sm"><div class="card-body p-4"><span class="badge text-bg-light">${escapeHtml(a.category)}</span><div class="small text-muted mt-3">${escapeHtml(a.date)}</div><h5 class="mt-2">${escapeHtml(a.title)}</h5><p class="text-muted small">${escapeHtml(a.body)}</p>${a.case_reference?`<div class="small text-muted border-top pt-2 mt-3">Coordination reference: <code>${escapeHtml(a.case_reference)}</code></div>`:''}<a href="#help">Learn more <i class="bi bi-arrow-right"></i></a></div></div></div>`).join('');
  const faqs=await api('/api/faqs');
  $('#faqAccordion').innerHTML=faqs.map((f,i)=>`<div class="accordion-item"><h2 class="accordion-header"><button class="accordion-button ${i?'collapsed':''}" type="button" data-bs-toggle="collapse" data-bs-target="#faq${i}">${escapeHtml(f.q)}</button></h2><div id="faq${i}" class="accordion-collapse collapse ${i===0?'show':''}" data-bs-parent="#faqAccordion"><div class="accordion-body text-muted">${escapeHtml(f.a)}</div></div></div>`).join('');
}
function showSection(id){
  const publicIds=['home','services','about','all-services','plans','announcements','help','contact','login','register'];
  [...publicIds,'dashboard','my-requests','request','tracker','notifications','profile'].forEach(x=>{
    const el=document.getElementById(x); if(el) el.classList.toggle('d-none', x!==id);
  });
  if(id==='dashboard'||id==='my-requests'||id==='notifications'||id==='profile') requireUser(id);
  window.scrollTo({top:0,behavior:'smooth'});
}
async function requireUser(id){
  if(!currentUser){toast('Please log in to access your customer account.');location.hash='#login';return;}
  if(id==='dashboard') await loadDashboard();
  if(id==='my-requests') await loadRequests();
  if(id==='notifications') await loadNotifications();
  if(id==='profile') await loadProfile();
}
function route(){
 const id=(location.hash||'#home').slice(1);
 const allowed=['home','services','about','all-services','plans','announcements','help','contact','login','register','dashboard','my-requests','request','tracker','notifications','profile'];
 showSection(allowed.includes(id)?id:'home');
}
async function refreshAuth(){
 try{const d=await api('/api/auth/me');currentUser=d.user;}catch{currentUser=null;}
 $('#navAuth').classList.toggle('d-none',!!currentUser);
 $('#navUser').classList.toggle('d-none',!currentUser);
 if(currentUser){$('#navUserName').textContent=currentUser.full_name.split(' ')[0];$('#dashName').textContent=currentUser.full_name;}
}
async function loadDashboard(){
 const d=await api('/api/dashboard');
 $('#totalApps').textContent=d.stats.total;$('#unreadCount').textContent=d.stats.unread_notifications;
 $('#recentApps').innerHTML=d.requests.length?d.requests.map(a=>appRow(a)).join(''):'<tr><td colspan="4" class="text-muted">No requests yet.</td></tr>';
}
async function loadRequests(){
 const d=await api('/api/requests');
 $('#myAppsTable').innerHTML=d.requests.length?d.requests.map(a=>appRow(a,true)).join(''):'<tr><td colspan="5" class="text-muted">No requests yet.</td></tr>';
}
async function loadNotifications(){
 const d=await api('/api/notifications');
 $('#notificationList').innerHTML=d.notifications.map(n=>`<div class="list-group-item d-flex justify-content-between align-items-start gap-3"><div><strong>${escapeHtml(n.title)}</strong><p class="mb-1 text-muted small">${escapeHtml(n.body)}</p><small class="text-muted">${escapeHtml(n.created_at)}</small></div><button class="btn btn-sm btn-outline-secondary" data-read="${n.id}" ${n.is_read?'disabled':''}>${n.is_read?'Read':'Mark read'}</button></div>`).join('')||'<div class="text-muted">No notifications.</div>';
}
async function loadProfile(){
 const d=await api('/api/profile'), f=$('#profileForm');
 Object.entries(d.user).forEach(([k,v])=>{if(f.elements[k])f.elements[k].value=v||'';});
}
function trackerCard(a){
 return `<div class="tracker-card"><div class="d-flex justify-content-between flex-wrap gap-2"><div><span class="small text-muted">APPLICATION REFERENCE</span><h4>${escapeHtml(a.reference_no)}</h4></div><span class="status-pill ${statusClass(a.status)}">${escapeHtml(a.status)}</span></div><div class="row mt-3"><div class="col-sm-6"><small class="text-muted">Service</small><div>${escapeHtml(a.service_type)}</div></div><div class="col-sm-6"><small class="text-muted">Applicant</small><div>${escapeHtml(a.applicant_name)}</div></div></div><div class="timeline"><div class="timeline-step done"><i class="bi bi-check-circle-fill"></i>Submitted</div><div class="timeline-step current"><i class="bi bi-record-circle"></i>For Verification</div><div class="timeline-step"><i class="bi bi-circle"></i>In Process</div><div class="timeline-step"><i class="bi bi-circle"></i>For Release</div><div class="timeline-step"><i class="bi bi-circle"></i>Completed</div></div><div class="d-flex justify-content-end mt-4"><button class="btn btn-sm btn-outline-primary" data-service-record="${a.service_key}">View Service Details <i class="bi bi-arrow-right"></i></button></div></div>`;
}
async function trackReference(reference){
 try{const d=await api('/api/tracking/'+encodeURIComponent(reference));$('#trackerResult').innerHTML=trackerCard(d.request);}
 catch(e){$('#trackerResult').innerHTML=`<div class="alert alert-warning">${escapeHtml(e.message)}</div>`;}
}
document.addEventListener('click',async e=>{
 const track=e.target.closest('[data-track]');if(track){location.hash='#tracker';setTimeout(()=>trackReference(track.dataset.track),100);}
 const appDetail=e.target.closest('[data-app-id]');if(appDetail){
   try{const d=await api('/api/requests/'+appDetail.dataset.appId);$('#appDetail').innerHTML=trackerCard(d.request);$('#appDetail').scrollIntoView({behavior:'smooth',block:'center'});}
   catch(err){toast(err.message);}
 }
 const proc=e.target.closest('[data-service-record]');if(proc){
   try{const d=await api('/api/service-records/'+proc.dataset.serviceRecord);
     toast(`Service details: ${d.processing_record.current_step} — ${d.processing_record.remarks}`);
   }catch(err){toast(err.message);}
 }
 const read=e.target.closest('[data-read]');if(read){try{await api('/api/notifications/'+read.dataset.read+'/read',{method:'POST'});await loadNotifications();}catch(err){toast(err.message);}}
});
$('#serviceSearch').addEventListener('input',e=>{
 const q=e.target.value.toLowerCase();
 $('#allServiceCards').innerHTML=servicesCache.filter(s=>(s.name+' '+s.description).toLowerCase().includes(q)).map(serviceCard).join('');
});
$('#loginForm').addEventListener('submit',async e=>{
 e.preventDefault();try{const d=await api('/api/auth/login',{method:'POST',body:JSON.stringify(formData(e.target))});currentUser=d.user;await refreshAuth();toast('Welcome back, '+currentUser.full_name+'!');location.hash='#dashboard';}catch(err){toast(err.message);}
});
$('#registerForm').addEventListener('submit',async e=>{
 e.preventDefault();try{const d=await api('/api/auth/register',{method:'POST',body:JSON.stringify(formData(e.target))});currentUser=d.user;await refreshAuth();toast('Your account has been created.');location.hash='#dashboard';}catch(err){toast(err.message);}
});
$('#logoutBtn').addEventListener('click',async()=>{await api('/api/auth/logout',{method:'POST'});currentUser=null;await refreshAuth();toast('You have been logged out.');location.hash='#home';});
$('#requestForm').addEventListener('submit',async e=>{
 e.preventDefault();if(!currentUser){toast('Please log in first.');location.hash='#login';return;}
 try{const d=await api('/api/requests',{method:'POST',body:JSON.stringify(formData(e.target))});$('#requestResult').innerHTML=`<div class="alert alert-success">Request submitted. Your reference number is <strong>${escapeHtml(d.request.reference_no)}</strong>. <a href="#tracker">Track it here.</a></div>`;e.target.reset();}
 catch(err){toast(err.message);}
});
$('#trackerForm').addEventListener('submit',e=>{e.preventDefault();if(!currentUser){toast('Please log in to track requests.');location.hash='#login';return;}trackReference(formData(e.target).reference.trim());});
$('#contactForm').addEventListener('submit',async e=>{e.preventDefault();try{const d=await api('/api/contact',{method:'POST',body:JSON.stringify(formData(e.target))});toast(d.message);e.target.reset();}catch(err){toast(err.message);}});
$('#profileForm').addEventListener('submit',async e=>{e.preventDefault();const data=formData(e.target);delete data.email;try{const d=await api('/api/profile',{method:'PUT',body:JSON.stringify(data)});currentUser=d.user;await refreshAuth();toast('Profile updated.');}catch(err){toast(err.message);}});
window.addEventListener('hashchange',route);
(async()=>{await loadPublic();await refreshAuth();route();})();
