const ORIGIN = "https://ramns-chat.nx1.lol";
const encoder = new TextEncoder();
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status, headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store",...headers}});
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const randomToken = (n=32) => { const b=new Uint8Array(n); crypto.getRandomValues(b); return b64url(b); };
const hex = (b) => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
async function passwordHash(password, salt=randomToken(16)) {
  const key=await crypto.subtle.importKey("raw",encoder.encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:encoder.encode(salt),iterations:310000,hash:"SHA-256"},key,256);
  return {salt,hash:hex(bits)};
}
async function passwordMatches(password,salt,expected) { const got=await passwordHash(password,salt); return constantTime(got.hash,expected); }
function constantTime(a,b) { if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false; let x=0; for(let i=0;i<a.length;i++)x|=a.charCodeAt(i)^b.charCodeAt(i); return x===0; }
function cookie(name,value,age) { return `${name}=${value}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Lax`; }
function getCookie(req,name) { return (req.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="))?.slice(name.length+1)||""; }
function validEmail(v) { return typeof v==="string" && v.length<=254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v); }
async function sendMail(env,to,subject,html) {
  if(!env.GMAIL_CLIENT_ID||!env.GMAIL_CLIENT_SECRET||!env.GMAIL_REFRESH_TOKEN) throw new Error("Gmail sender is not configured yet.");
  const tokenRes=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({client_id:env.GMAIL_CLIENT_ID,client_secret:env.GMAIL_CLIENT_SECRET,refresh_token:env.GMAIL_REFRESH_TOKEN,grant_type:"refresh_token"})});
  const tokenData=await tokenRes.json();
  if(!tokenRes.ok||!tokenData.access_token) throw new Error("Gmail authorization needs to be completed.");
  const from=env.GMAIL_FROM||"me";
  const raw=[`To: ${to}`,`From: ${from}`,`Subject: =?UTF-8?B?${btoa(unescape(encodeURIComponent(subject)))}?=`,"MIME-Version: 1.0",'Content-Type: text/html; charset="UTF-8"',"",html].join("\r\n");
  const encoded=btoa(unescape(encodeURIComponent(raw))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  const sent=await fetch("https://gmail.googleapis.com/gmail/v1/users/me/messages/send",{method:"POST",headers:{authorization:"Bearer "+tokenData.access_token,"content-type":"application/json"},body:JSON.stringify({raw:encoded})});
  if(!sent.ok) throw new Error("Gmail could not send the message.");
}
async function issueMailToken(env,user,type) {
  const token=randomToken(32), digest=hex(await crypto.subtle.digest("SHA-256",encoder.encode(token)));
  await env.DB.prepare("INSERT INTO auth_tokens(token_hash,user_id,purpose,expires_at) VALUES(?,?,?,?)").bind(digest,user.id,type,Math.floor(Date.now()/1000)+3600).run();
  const url=ORIGIN+"/?"+(type==="verify"?"verify=":"reset=")+encodeURIComponent(token);
  const title=type==="verify"?"Verify your RAMN CHAT email":"Reset your RAMN CHAT password";
  await sendMail(env,user.email,title,`<div style="font-family:Arial,sans-serif;max-width:520px;margin:auto"><h2>${title}</h2><p>Hi ${escapeHtml(user.username)},</p><p>Use the link below. It expires in one hour.</p><p><a href="${url}">${title}</a></p><p>If you did not request this, you can ignore this email.</p></div>`);
}
function escapeHtml(s) { return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
async function tokenUser(env,token,purpose) {
  const digest=hex(await crypto.subtle.digest("SHA-256",encoder.encode(token)));
  return env.DB.prepare("SELECT t.id AS token_id,u.id,u.email,u.username FROM auth_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.purpose=? AND t.expires_at>?").bind(digest,purpose,Math.floor(Date.now()/1000)).first();
}
async function handle(req,env) {
  const url=new URL(req.url), path=url.pathname;
  if(req.method==="OPTIONS") return new Response(null,{status:204,headers:{ "Access-Control-Allow-Origin":ORIGIN,"Access-Control-Allow-Credentials":"true","Access-Control-Allow-Headers":"Content-Type","Access-Control-Allow-Methods":"GET,POST,OPTIONS","Vary":"Origin"}});
  if(req.headers.get("Origin") && req.headers.get("Origin")!==ORIGIN) return json({error:"Origin not allowed."},403);
  const headers={"Access-Control-Allow-Origin":ORIGIN,"Access-Control-Allow-Credentials":"true","Vary":"Origin"};
  if(path==="/health") return json({ok:true,service:"RAMN CHAT API",gmailConfigured:!!(env.GMAIL_CLIENT_ID&&env.GMAIL_CLIENT_SECRET&&env.GMAIL_REFRESH_TOKEN)},200,headers);
  if(req.method!=="POST") return json({error:"Not found."},404,headers);
  let body; try { body=await req.json(); } catch { return json({error:"Invalid JSON."},400,headers); }
  if(path==="/auth/signup") {
    const email=String(body.email||"").trim().toLowerCase(), username=String(body.username||"").trim().toLowerCase(), password=String(body.password||"");
    if(!validEmail(email)||!/^[a-z0-9_]{2,20}$/.test(username)||password.length<10||password.length>128) return json({error:"Enter a valid email, username (2–20 letters/numbers/underscores), and password (10–128 characters)."},400,headers);
    const exists=await env.DB.prepare("SELECT id FROM users WHERE email=? OR username=?").bind(email,username).first();
    if(exists) return json({error:"That email or username is already registered."},409,headers);
    const id=randomToken(18), hp=await passwordHash(password);
    await env.DB.prepare("INSERT INTO users(id,email,username,password_salt,password_hash,created_at) VALUES(?,?,?,?,?,?)").bind(id,email,username,hp.salt,hp.hash,Math.floor(Date.now()/1000)).run();
    const user={id,email,username};
    try { await issueMailToken(env,user,"verify"); } catch(e) { await env.DB.prepare("DELETE FROM users WHERE id=?").bind(id).run(); return json({error:"Email delivery is not configured yet. No account was created."},503,headers); }
    return json({ok:true,message:"Check your email to verify your account."},201,headers);
  }
  if(path==="/auth/verify") {
    const token=String(body.token||""); if(token.length<20)return json({error:"Invalid or expired link."},400,headers);
    const u=await tokenUser(env,token,"verify"); if(!u)return json({error:"Invalid or expired link."},400,headers);
    await env.DB.batch([env.DB.prepare("UPDATE users SET verified_at=? WHERE id=?").bind(Math.floor(Date.now()/1000),u.id),env.DB.prepare("DELETE FROM auth_tokens WHERE id=?").bind(u.token_id)]);
    return json({ok:true,message:"Email verified. You can sign in."},200,headers);
  }
  if(path==="/auth/login") {
    const identity=String(body.identity||"").trim().toLowerCase(), password=String(body.password||"");
    const u=await env.DB.prepare("SELECT id,email,username,password_salt,password_hash,verified_at FROM users WHERE email=? OR username=?").bind(identity,identity).first();
    if(!u||!(await passwordMatches(password,u.password_salt,u.password_hash)))return json({error:"Email/username or password is incorrect."},401,headers);
    if(!u.verified_at)return json({error:"Verify your email before signing in."},403,headers);
    const token=randomToken(32), digest=hex(await crypto.subtle.digest("SHA-256",encoder.encode(token))), now=Math.floor(Date.now()/1000);
    await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(digest,u.id,now+2592000).run();
    return json({ok:true,user:{id:u.id,email:u.email,username:u.username}},200,{...headers,"Set-Cookie":cookie("ramn_session",token,2592000)});
  }
  if(path==="/auth/logout") {
    const token=getCookie(req,"ramn_session"); if(token){const digest=hex(await crypto.subtle.digest("SHA-256",encoder.encode(token)));await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(digest).run();}
    return json({ok:true},200,{...headers,"Set-Cookie":cookie("ramn_session","",0)});
  }
  if(path==="/auth/forgot") {
    const email=String(body.email||"").trim().toLowerCase(); if(!validEmail(email))return json({ok:true,message:"If that account exists, a reset link will be sent."},200,headers);
    const u=await env.DB.prepare("SELECT id,email,username FROM users WHERE email=? AND verified_at IS NOT NULL").bind(email).first();
    if(u)try{await issueMailToken(env,u,"reset");}catch{return json({error:"Gmail delivery is not configured yet."},503,headers);}
    return json({ok:true,message:"If that account exists, a reset link will be sent."},200,headers);
  }
  if(path==="/auth/reset") {
    const token=String(body.token||""), password=String(body.password||""); if(password.length<10||password.length>128)return json({error:"Password must be 10–128 characters."},400,headers);
    const u=await tokenUser(env,token,"reset"); if(!u)return json({error:"Invalid or expired reset link."},400,headers);
    const hp=await passwordHash(password);
    await env.DB.batch([env.DB.prepare("UPDATE users SET password_salt=?,password_hash=? WHERE id=?").bind(hp.salt,hp.hash,u.id),env.DB.prepare("DELETE FROM auth_tokens WHERE id=?").bind(u.token_id),env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(u.id)]);
    return json({ok:true,message:"Password updated. Sign in with your new password."},200,headers);
  }
  return json({error:"Not found."},404,headers);
}
export default { async fetch(request,env) { try { return await handle(request,env); } catch { return json({error:"The server could not complete that request."},500,{"Access-Control-Allow-Origin":ORIGIN,"Access-Control-Allow-Credentials":"true"}); } } };
