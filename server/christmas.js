import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';
import rateLimit from 'express-rate-limit';

const here=path.dirname(fileURLToPath(import.meta.url));
// Set this to the intended puzzle password, or configure CHRISTMAS_PASSWORD on Render.
const PASSWORD=process.env.CHRISTMAS_PASSWORD || 'Onkel_Grinch_Stole_Christmas';
const REQUIRE_COUNTDOWN_END=false;
const DEADLINE=Date.parse('2026-12-24T23:00:00+01:00');
const SECRET=crypto.randomBytes(32);
const VIDEO_PATH=path.join(here,'christmas-video.mp4');
const EXPIRES_SECONDS=12*60*60;

function signature(value){
  return crypto.createHmac('sha256',SECRET).update(value).digest('hex');
}
function equal(a,b){
  const x=crypto.createHash('sha256').update(a).digest();
  const y=crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(x,y);
}
function authorized(req){
  const cookie=(req.headers.cookie||'').split(';').map(c=>c.trim()).find(c=>c.startsWith('christmas_access='));
  if(!cookie)return false;
  const [expires,sig]=cookie.slice('christmas_access='.length).split('.');
  return Boolean(sig && Number(expires)>Date.now() && equal(sig,signature(expires)));

}export function mountChristmas(app, logAttempt){
  const limiter=rateLimit({windowMs:60_000,max:30,standardHeaders:true,legacyHeaders:false});
  app.post('/api/christmas/unlock',limiter,(req,res)=>{
    res.set('Cache-Control','no-store');
    if(!PASSWORD)return res.status(503).json({ok:false});
    const value = req.body?.password;

if (typeof value !== 'string') {
  return res.status(400).json({ ok: false });
}

const ok = equal(value, PASSWORD);

try {
  logAttempt({
    fieldId: "christmas",
    value,
    ok,
    req
  });
} catch (error) {
  console.error("Christmas logging failed:", error.message);
}

if (!ok) {
  return res.status(401).json({ ok: false });
}
    if(REQUIRE_COUNTDOWN_END&&Date.now()<DEADLINE)return res.status(403).json({ok:false});
    const expires=String(Date.now()+EXPIRES_SECONDS*1000);
    res.cookie('christmas_access',expires+'.'+signature(expires),{httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',maxAge:EXPIRES_SECONDS*1000,path:'/api/christmas/video'});
    return res.json({ok:true,videoUrl:fs.existsSync(VIDEO_PATH)?'/api/christmas/video':null});
  });
  app.get('/api/christmas/video',(req,res)=>{
    res.set('Cache-Control','private, no-store');
    if(!authorized(req))return res.status(401).end();
    if(REQUIRE_COUNTDOWN_END&&Date.now()<DEADLINE)return res.status(403).end();
    if(!fs.existsSync(VIDEO_PATH))return res.status(404).end();
    return res.sendFile(VIDEO_PATH);
  });
}
