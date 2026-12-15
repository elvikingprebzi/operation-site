const deadline = Date.parse('2026-12-24T23:00:00+01:00');
function updateCountdown(){
  const total = Math.max(0, Math.ceil((deadline-Date.now())/1000));
  const values = [Math.floor(total/86400),Math.floor(total/3600)%24,Math.floor(total/60)%60,total%60];
  ['days','hours','minutes','seconds'].forEach((id,i)=>document.getElementById(id).textContent=String(values[i]).padStart(2,'0'));
}
updateCountdown();
setInterval(updateCountdown,250);
const form=document.getElementById('unlock');
const message=document.getElementById('message');
const button=form.querySelector('button');
form.addEventListener('submit',async event=>{
  event.preventDefault();
  button.disabled=true;
  message.className='';
  message.textContent='';
  try{
    const res=await fetch('/api/christmas/unlock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:form.elements.password.value})});
    if(res.status===401){message.className='error';message.textContent='FORKERT KODEORD';return}
    if(res.status===403){message.className='error';message.textContent='VIDEOEN ER IKKE TILGÆNGELIG ENDNU';return}
    if(!res.ok)throw new Error('Unlock failed');
    const data=await res.json();
    if(!data.videoUrl){
      message.className='success';
      message.textContent='KORREKT KODEORD – VIDEOEN KOMMER SNART.';
      return;
    }
    const video=document.getElementById('video');
    video.src=data.videoUrl;
    document.getElementById('reveal').hidden=false;
    form.hidden=true;
    video.scrollIntoView({block:'nearest',behavior:'smooth'});
  }catch{message.className='error';message.textContent='DER OPSTOD EN FEJL. PRØV IGEN.'}
  finally{button.disabled=false}
});
