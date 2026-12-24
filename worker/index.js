const encoder = new TextEncoder();
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", ...headers } });
const randomToken = (bytes = 32) => { const a = new Uint8Array(bytes); crypto.getRandomValues(a); return [...a].map(x => x.toString(16).padStart(2, "0")).join(""); };
const sha256 = async value => [...new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)))].map(x => x.toString(16).padStart(2, "0")).join("");
const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const html = value => String(value).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function passwordHash(password, saltHex) {
  const salt = saltHex ? Uint8Array.from(saltHex.match(/../g), x => parseInt(x,16)) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name:"PBKDF2", salt, iterations:310000, hash:"SHA-256" }, key, 256);
  return { salt:[...salt].map(x=>x.toString(16).padStart(2,"0")).join(""), hash:b64url(bits) };
}
function cors(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = env.ALLOWED_ORIGIN || "";
  return { "access-control-allow-origin": origin === allowed ? origin : allowed, "access-control-allow-headers":"content-type,authorization", "access-control-allow-methods":"GET,POST,OPTIONS", "vary":"Origin" };
}
async function sendEmail(env, to, subject, bodyText) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.GOOGLE_REFRESH_TOKEN || !env.GMAIL_SENDER) throw new Error("Gmail OAuth secrets are not configured.");
  const tokenRes = await fetch("https://oauth2.googleapis.com/token", { method:"POST", headers:{"content-type":"application/x-www-form-urlencoded"}, body:new URLSearchParams({client_id:env.GOOGLE_CLIENT_ID,client_secret:env.GOOGLE_CLIENT_SECRET,refresh_token:env.GOOGLE_REFRESH_TOKEN,grant_type:"refresh_token"}) });
  const tokenData = await tokenRes.json();
  if (!tokenRes.ok || !tokenData.access_token) throw new Error("Could not obtain a Gmail access token.");
  const raw = ["To: "+to,"From: RAMN CHAT <"+env.GMAIL_SENDER+">","Subject: "+subject,"MIME-Version: 1.0","Content-Type: text/plain; charset=UTF-8","",bodyText].join("\r\n");
  const encoded = btoa(unescape(encodeURIComponent(raw))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  const mailRes = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/messages/send", { method:"POST", headers:{authorization:"Bearer "+tokenData.access_token,"content-type":"application/json"}, body:JSON.stringify({raw:encoded}) });
  if (!mailRes.ok) throw new Error("Gmail could not send the message.");
}
async function issueEmailToken(env, user, purpose) {
  const token = randomToken();
  const expires = Math.floor(Date.now()/1000) + (purpose === "verify" ? 86400 : 3600);
  await env.DB.prepare("DELETE FROM email_tokens WHERE user_id=? AND purpose=?").bind(user.id,purpose).run();
  await env.DB.prepare("INSERT INTO email_tokens(token_hash,user_id,purpose,expires_at,created_at) VALUES(?,?,?,?,?)").bind(await sha256(token),user.id,purpose,expires,Math.floor(Date.now()/1000)).run();
  const link = (env.APP_URL || "").replace(/\/$/,"") + (purpose === "verify" ? "/?verify=" : "/?reset=") + token;
  const subject = purpose === "verify" ? "Verify your RAMN CHAT email" : "Reset your RAMN CHAT password";
  const instruction = purpose === "verify" ? "Verify your email address" : "Choose a new password";
  await sendEmail(env,user.email,subject,instruction+": "+link+"\n\nThis link expires in "+(purpose === "verify" ? "24 hours." : "1 hour.")+" If you did not request this, you can ignore this email.");
}
async function currentUser(request, env) {
  const bearer = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i,"");
  if (!bearer) return null;
  const row = await env.DB.prepare("SELECT u.id,u.email,u.username,u.email_verified_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(await sha256(bearer),Math.floor(Date.now()/1000)).first();
  return row || null;
}
export default {
 async fetch(request, env) {
  const headers = cors(request,env);
  if (request.method === "OPTIONS") return new Response(null,{status:204,headers});
  const url = new URL(request.url), path=url.pathname;
  try {
   if (request.method !== "POST") return json({error:"Method not allowed"},405,headers);
   const body = await request.json().catch(()=>({}));
   if (path === "/api/auth/register") {
    const email=String(body.email||"").trim().toLowerCase(), username=String(body.username||"").trim().toLowerCase(), password=String(body.password||"");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>254) return json({error:"Enter a valid email address."},400,headers);
    if (!/^[a-z0-9_]{3,20}$/.test(username)) return json({error:"Username must be 3–20 letters, numbers or underscores."},400,headers);
    if (password.length<10 || password.length>128) return json({error:"Password must be 10–128 characters."},400,headers);
    const id=crypto.randomUUID(), cred=await passwordHash(password);
    await env.DB.prepare("INSERT INTO users(id,email,username,password_hash,password_salt) VALUES(?,?,?,?,?)").bind(id,email,username,cred.hash,cred.salt).run();
    await issueEmailToken(env,{id,email},"verify");
    return json({ok:true,message:"Check your inbox to verify your email."},201,headers);
   }
   if (path === "/api/auth/login") {
    const identity=String(body.identity||"").trim().toLowerCase(), password=String(body.password||"");
    const u=await env.DB.prepare("SELECT * FROM users WHERE email=? OR username=?").bind(identity,identity).first();
    if (!u) return json({error:"Email/username or password is incorrect."},401,headers);
    const cred=await passwordHash(password,u.password_salt);
    if (cred.hash!==u.password_hash) return json({error:"Email/username or password is incorrect."},401,headers);
    if (!u.email_verified_at) return json({error:"Please verify your email before logging in."},403,headers);
    const token=randomToken(); await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)").bind(await sha256(token),u.id,Math.floor(Date.now()/1000)+2592000,Math.floor(Date.now()/1000)).run();
    return json({ok:true,token,user:{id:u.id,email:u.email,username:u.username}},200,headers);
   }
   if (path === "/api/auth/verify" || path === "/api/auth/reset") {
    const purpose=path.endsWith("verify")?"verify":"reset", token=String(body.token||"");
    const row=await env.DB.prepare("SELECT t.*,u.email,u.id FROM email_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.purpose=? AND t.expires_at>?").bind(await sha256(token),purpose,Math.floor(Date.now()/1000)).first();
    if (!row) return json({error:"This link is invalid or expired."},400,headers);
    if (purpose==="verify") await env.DB.prepare("UPDATE users SET email_verified_at=datetime('now') WHERE id=?").bind(row.user_id).run();
    else {
     const next=String(body.password||""); if(next.length<10||next.length>128)return json({error:"Password must be 10–128 characters."},400,headers);
     const cred=await passwordHash(next); await env.DB.prepare("UPDATE users SET password_hash=?,password_salt=? WHERE id=?").bind(cred.hash,cred.salt,row.user_id).run();
     await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(row.user_id).run();
    }
    await env.DB.prepare("DELETE FROM email_tokens WHERE token_hash=?").bind(row.token_hash).run();
    return json({ok:true},200,headers);
   }
   if (path === "/api/auth/forgot") {
    const email=String(body.email||"").trim().toLowerCase(), u=await env.DB.prepare("SELECT id,email FROM users WHERE email=?").bind(email).first();
    if(u) await issueEmailToken(env,u,"reset");
    return json({ok:true,message:"If that account exists, a reset email has been sent."},200,headers);
   }
   if (path === "/api/auth/logout") {
    const bearer=(request.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"");
    if(bearer) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(bearer)).run();
    return json({ok:true},200,headers);
   }
   if (path === "/api/auth/me") {
    const u=await currentUser(request,env); return u?json({user:u},200,headers):json({error:"Not signed in."},401,headers);
   }
   return json({error:"Not found"},404,headers);
  } catch(e) {
   if (e && e.message && /UNIQUE constraint failed/.test(e.message)) return json({error:"That email or username is already registered."},409,headers);
   return json({error:e.message||"Server error"},500,headers);
  }
 }
};
