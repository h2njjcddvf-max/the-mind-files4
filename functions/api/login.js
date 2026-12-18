import {hashPassword,json,randomToken,sessionCookie} from './_auth.js';
export async function onRequestPost({request,env}){
  if(!env.DB) return json({error:'Серверная база данных не подключена.'},503);
  let body;try{body=await request.json()}catch{return json({error:'Некорректный запрос.'},400)}
  const username=String(body.username||'').trim().toLowerCase(),password=String(body.password||'');
  if(!username||!password) return json({error:'Введите логин и пароль.'},400);
  const user=await env.DB.prepare('SELECT id,username,password_hash,password_salt,role,display_name FROM users WHERE username=? AND active=1').bind(username).first();
  if(!user) return json({error:'Неверный логин или пароль.'},401);
  const check=await hashPassword(password,user.password_salt);
  if(check.hash!==user.password_hash) return json({error:'Неверный логин или пароль.'},401);
  const token=randomToken(),digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token)))).map(x=>x.toString(16).padStart(2,'0')).join('');
  const now=Date.now();
  await env.DB.prepare('INSERT INTO sessions (id,user_id,token_hash,expires_at,created_at) VALUES (?,?,?,?,?)').bind(crypto.randomUUID(),user.id,digest,now+30*24*60*60*1000,now).run();
  return new Response(JSON.stringify({ok:true,user:{username:user.username,role:user.role,displayName:user.display_name}}),{headers:{'content-type':'application/json','cache-control':'no-store','set-cookie':sessionCookie(token)}});
}
