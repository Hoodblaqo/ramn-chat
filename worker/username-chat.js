const ORIGIN="https://ramns-chat.nx1.lol";
const enc=new TextEncoder();
const json=(v,s=200)=>new Response(JSON.stringify(v),{status:s,headers:{"content-type":"application/json","cache-control":"no-store","access-control-allow-origin":ORIGIN,"access-control-allow-credentials":"true","vary":"Origin"}});
const token=(n=32)=>{const b=crypto.getRandomValues(new Uint8Array(n));return btoa(String.fromCharCode(...b)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");};
const hashHex=async s=>[...new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(s)))].map(x=>x.toString(16).padStart(2,"0")).join("");
async function passHash(p,s=token(16)){const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveBits"]);const b=await crypto.subtle.deriveBits({name:"PBKDF2",salt:enc.encode(s),iterations:310000,hash:"SHA-256"},k,256);return{s,h:[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("")};}
function same(a,b){if(!a||!b||a.length!==b.length)return false;let n=0;for(let i=0;i<a.length;i++)n|=a.charCodeAt(i)^b.charCodeAt(i);return n===0;}
const cookie=(v,age)=>`ramn_session=${v}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=None`;
function getCookie(r){return(r.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("ramn_session="))?.slice(13)||"";}
async function current(req,env,bearer=""){const t=bearer||getCookie(req);if(!t)return null;const h=await hashHex(t);return env.DB.prepare("SELECT u.id,u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(h,Math.floor(Date.now()/1000)).first();}
async function member(env,room,user){return !!(await env.DB.prepare("SELECT 1 FROM chat_members WHERE room_id=? AND user_id=?").bind(room,user).first());}
async function handle(req,env){
 const u=new URL(req.url),p=u.pathname;
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers:{"access-control-allow-origin":ORIGIN,"access-control-allow-credentials":"true","access-control-allow-headers":"Content-Type, Authorization","access-control-allow-methods":"GET,POST,OPTIONS","vary":"Origin"}});
 if(req.headers.get("Origin")&&req.headers.get("Origin")!==ORIGIN)return json({error:"Origin not allowed."},403);
 if(p==="/health")return json({ok:true,service:"RAMN CHAT API",auth:"username-password",database:"D1"});
 if(p==="/auth/signup"&&req.method==="POST"){
  const b=await req.json(),name=String(b.username||"").trim().toLowerCase(),pw=String(b.password||"");
  if(!/^[a-z0-9_]{3,20}$/.test(name))return json({error:"Username must be 3–20 letters, numbers or underscores."},400);
  if(pw.length<10||pw.length>128)return json({error:"Password must be 10–128 characters."},400);
  if(await env.DB.prepare("SELECT id FROM users WHERE username=?").bind(name).first())return json({error:"That username is already taken."},409);
  const id=token(18),ph=await passHash(pw),now=Math.floor(Date.now()/1000);
  await env.DB.prepare("INSERT INTO users(id,email,username,password_salt,password_hash,verified_at,created_at) VALUES(?,?,?,?,?,?,?)").bind(id,name+"@accounts.ramn.local",name,ph.s,ph.h,now,now).run();
  await env.DB.prepare("INSERT INTO profiles(user_id,display_name) VALUES(?,?)").bind(id,name).run();
  return createSession(env,id,name);
 }
 if(p==="/auth/login"&&req.method==="POST"){
  const b=await req.json(),name=String(b.username||"").trim().toLowerCase(),pw=String(b.password||"");
  const x=await env.DB.prepare("SELECT id,username,password_salt,password_hash FROM users WHERE username=?").bind(name).first();
  if(!x||!same((await passHash(pw,x.password_salt)).h,x.password_hash))return json({error:"Username or password is incorrect."},401);
  return createSession(env,x.id,x.username);
 }
 if(p==="/auth/logout"&&req.method==="POST"){const t=getCookie(req);if(t)await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await hashHex(t)).run();return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","access-control-allow-origin":ORIGIN,"access-control-allow-credentials":"true","set-cookie":cookie("",0)}});}
 const auth=req.headers.get("Authorization")||"";const bearer=auth.startsWith("Bearer ")?auth.slice(7):"";const me=await current(req,env,bearer);if(!me)return json({error:"Please log in."},401);
 if(p==="/auth/me"&&req.method==="GET")return json({user:me});
 if(p==="/api/users"&&req.method==="GET"){const q=(u.searchParams.get("q")||"").trim().toLowerCase();if(q.length<2)return json({users:[]});const rows=await env.DB.prepare("SELECT id,username FROM users WHERE username LIKE ? AND id<>? ORDER BY username LIMIT 20").bind(q+"%",me.id).all();return json({users:rows.results||[]});}
 if(p==="/api/chats"&&req.method==="GET"){const rows=await env.DB.prepare("SELECT r.id,r.is_group,r.room_name,r.updated_at FROM chat_rooms r JOIN chat_members m ON m.room_id=r.id WHERE m.user_id=? ORDER BY r.updated_at DESC LIMIT 100").bind(me.id).all();return json({chats:rows.results||[]});}
 if(p==="/api/chats/direct"&&req.method==="POST"){const b=await req.json(),target=String(b.user_id||"");if(!target||target===me.id)return json({error:"Choose another user."},400);if(!await env.DB.prepare("SELECT id FROM users WHERE id=?").bind(target).first())return json({error:"User not found."},404);const key=[me.id,target].sort().join(":");let room=await env.DB.prepare("SELECT id FROM chat_rooms WHERE direct_key=?").bind(key).first();if(!room){const id=token(18),now=Math.floor(Date.now()/1000);await env.DB.prepare("INSERT INTO chat_rooms(id,direct_key,created_by,created_at,updated_at,is_group,room_name) VALUES(?,?,?,?,?,0,'')").bind(id,key,me.id,now,now).run();await env.DB.batch([env.DB.prepare("INSERT INTO chat_members(room_id,user_id,joined_at) VALUES(?,?,?)").bind(id,me.id,now),env.DB.prepare("INSERT INTO chat_members(room_id,user_id,joined_at) VALUES(?,?,?)").bind(id,target,now)]);room={id};}return json({room_id:room.id});}
 if(p==="/api/messages"&&req.method==="GET"){const room=u.searchParams.get("room");if(!room||!await member(env,room,me.id))return json({error:"Chat not found."},404);const rows=await env.DB.prepare("SELECT id,sender_id,body,created_at FROM chat_messages WHERE room_id=? ORDER BY created_at DESC LIMIT 100").bind(room).all();return json({messages:(rows.results||[]).reverse()});}
 if(p==="/api/messages"&&req.method==="POST"){const b=await req.json(),room=String(b.room_id||""),body=String(b.body||"").trim();if(!room||!await member(env,room,me.id))return json({error:"Chat not found."},404);if(!body||body.length>4000)return json({error:"Message must be 1–4000 characters."},400);const id=token(16),now=Math.floor(Date.now()/1000);await env.DB.batch([env.DB.prepare("INSERT INTO chat_messages(id,room_id,sender_id,body,created_at) VALUES(?,?,?,?,?)").bind(id,room,me.id,body,now),env.DB.prepare("UPDATE chat_rooms SET updated_at=? WHERE id=?").bind(now,room)]);return json({message:{id,room_id:room,sender_id:me.id,body,created_at:now}},201);}
 return json({error:"Not found."},404);
}
async function createSession(env,id,username){const t=token(),now=Math.floor(Date.now()/1000);await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await hashHex(t),id,now+2592000).run();return new Response(JSON.stringify({ok:true,token:t,user:{id,username}}),{status:200,headers:{"content-type":"application/json","cache-control":"no-store","access-control-allow-origin":ORIGIN,"access-control-allow-credentials":"true","set-cookie":cookie(t,2592000)}});}
export default{async fetch(req,env){try{return await handle(req,env)}catch(e){return json({error:"Server error. Please try again."},500)}}};