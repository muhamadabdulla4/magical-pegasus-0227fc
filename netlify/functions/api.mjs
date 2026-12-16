import { getStore } from "@netlify/blobs";
import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
const db = () => getStore("nato-tactical-private");
const ADMIN_EMAIL = "hnato566@gmail.com";
const COOKIE = "nato_manager_session";
const json = (data,status=200,headers={}) => new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store",...headers}});
const hash = value => createHash("sha256").update(value).digest("hex");
const safeEqual = (a,b) => { const x=Buffer.from(String(a)); const y=Buffer.from(String(b)); return x.length===y.length && timingSafeEqual(x,y); };
const getCookie = req => (req.headers.get("cookie")||"").split(";").map(v=>v.trim()).find(v=>v.startsWith(COOKIE+"="))?.slice(COOKIE.length+1);
const validShopKey = key => typeof key==="string" && (/^shop\/data$/.test(key) || /^shop\/img_[A-Za-z0-9_-]{1,100}$/.test(key));
async function session(req){const token=getCookie(req);if(!token)return false;const s=db();const k="auth/session_"+hash(token);const entry=await s.get(k,{type:"json"});if(!entry||entry.expires<Date.now()){if(entry)await s.delete(k);return false}return true}
const cookie = token => `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=604800`;
const clearCookie = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
async function issueSession(){const token=randomBytes(32).toString("base64url");await db().setJSON("auth/session_"+hash(token),{expires:Date.now()+7*86400000});return token}
export default async (req) => {
  try {
    if(req.method!=="POST")return json({error:"Method not allowed"},405);
    const body=await req.json();const action=body.action;const s=db();
    if(action==="status"){const admin=await s.get("auth/admin",{type:"json"});return json({needsSetup:!admin,setupReady:!!process.env.ADMIN_SETUP_CODE,authenticated:await session(req)})}
    if(action==="auth")return json({authenticated:await session(req)});
    if(action==="register"){
      const admin=await s.get("auth/admin",{type:"json"});
      if(admin)return json({error:"بەڕێوەبەر پێشتر تۆمار کراوە؛ بچۆ ژوورەوە."},409);
      const code=String(body.setupCode||"");const secret=String(process.env.ADMIN_SETUP_CODE||"");
      if(secret.length<20||!safeEqual(code,secret))return json({error:"کۆدی دامەزراندن هەڵەیە یان لە Netlify دانەنراوە."},403);
      if(String(body.email||"").toLowerCase()!==ADMIN_EMAIL||typeof body.password!=="string"||body.password.length<12)return json({error:"ئیمەیڵ دەبێت hnato566@gmail.com بێت و وشەی نهێنی لانیکەم ١٢ پیت بێت."},400);
      const salt=randomBytes(16).toString("hex");const passwordHash=scryptSync(body.password,salt,64).toString("hex");
      const saved=await s.setJSON("auth/admin",{email:ADMIN_EMAIL,salt,passwordHash,createdAt:Date.now()},{onlyIfNew:true});
      if(!saved.modified)return json({error:"بەڕێوەبەر پێشتر تۆمار کراوە."},409);
      const token=await issueSession();return json({ok:true},200,{"Set-Cookie":cookie(token)});
    }
    if(action==="login"){
      const admin=await s.get("auth/admin",{type:"json"});
      if(!admin||String(body.email||"").toLowerCase()!==ADMIN_EMAIL||typeof body.password!=="string")return json({error:"ئیمەیڵ یان وشەی نهێنی هەڵەیە."},401);
      const actual=scryptSync(body.password,admin.salt,64).toString("hex");
      if(!safeEqual(actual,admin.passwordHash))return json({error:"ئیمەیڵ یان وشەی نهێنی هەڵەیە."},401);
      const token=await issueSession();return json({ok:true},200,{"Set-Cookie":cookie(token)});
    }
    if(action==="logout"){const token=getCookie(req);if(token)await s.delete("auth/session_"+hash(token));return json({ok:true},200,{"Set-Cookie":clearCookie})}
    if(action==="get"){
      if(!validShopKey(body.key))return json({error:"Invalid key"},400);
      return json({data:await s.get(body.key,{type:"json"})});
    }
    if(action==="list"){
      const {blobs}=await s.list({prefix:"shop/"});
      const docs=await Promise.all(blobs.map(async item=>({id:item.key.slice(5),data:await s.get(item.key,{type:"json"})})));
      return json({docs});
    }
    if(action==="set"){
      if(!(await session(req)))return json({error:"دەبێت بچیتەژوورەوە."},401);
      if(!validShopKey(body.key))return json({error:"Invalid key"},400);
      await s.setJSON(body.key,body.value);return json({ok:true});
    }
    return json({error:"Unknown action"},400);
  } catch(error){return json({error:"هەڵەی ناوخۆیی لە سیستەمی بەڕێوەبەر."},500)}
};
