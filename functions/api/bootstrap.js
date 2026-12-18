import {hashPassword,json} from './_auth.js';
export async function onRequestPost({request,env}){
  if(!env.DB) return json({error:'База данных не подключена.'},503);
  const key=request.headers.get('x-setup-key');
  if(!env.BOOTSTRAP_KEY || !key || key!==env.BOOTSTRAP_KEY) return json({error:'Неверный ключ первоначальной настройки.'},403);
  const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
  if(count?.n>0) return json({error:'Первоначальная настройка уже выполнена. Повторно создать аккаунты нельзя.'},409);
  let body; try{body=await request.json()}catch{return json({error:'Некорректные данные.'},400)}
  const accounts=body.accounts;
  if(!Array.isArray(accounts)||accounts.length!==3) return json({error:'Нужно передать ровно три аккаунта.'},400);
  const expected=['admin','nastya','roma'];
  if(accounts.map(a=>a.role).sort().join(',')!==expected.sort().join(',')) return json({error:'Нужны роли admin, nastya и roma.'},400);
  for(const a of accounts){
    if(!/^[a-zA-Z0-9._-]{3,32}$/.test(a.username||'')||typeof a.password!=='string'||a.password.length<4||a.password.length>128) return json({error:'Проверьте логины и пароли (пароль от 4 до 128 символов).'},400);
  }
  const ids={};
  for(const a of accounts){
    const {salt,hash}=await hashPassword(a.password);
    const id=crypto.randomUUID(); ids[a.role]=id;
    await env.DB.prepare('INSERT INTO users (id,username,password_hash,password_salt,role,display_name,active,created_at) VALUES (?,?,?,?,?,?,1,?)').bind(id,a.username.toLowerCase(),hash,salt,a.role,a.displayName||a.username,Date.now()).run();
  }
  return json({ok:true,message:'Три аккаунта созданы. Сохраните логины и пароли в надёжном месте.'});
}
