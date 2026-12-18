const enc = new TextEncoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const hex = (bytes) => [...new Uint8Array(bytes)].map(x=>x.toString(16).padStart(2,'0')).join('');
export async function hashPassword(password, saltHex) {
  const salt = saltHex ? Uint8Array.from(saltHex.match(/.{2}/g).map(x=>parseInt(x,16))) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:310000,hash:'SHA-256'},key,256);
  return {salt:hex(salt), hash:b64(bits)};
}
export function json(data,status=200){return new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store'}})}
export function cookieToken(request){return (request.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('tmf_session='))?.slice(12)||null}
export async function currentUser(request,env){
  const token=cookieToken(request); if(!token) return null;
  const digest=hex(await crypto.subtle.digest('SHA-256',enc.encode(token)));
  const row=await env.DB.prepare('SELECT u.id,u.username,u.role,u.display_name FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1').bind(digest,Date.now()).first();
  return row||null;
}
export function sessionCookie(token,maxAge=60*60*24*30){return `tmf_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`}
export function clearCookie(){return 'tmf_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0'}
export function randomToken(){return b64(crypto.getRandomValues(new Uint8Array(32)))}
