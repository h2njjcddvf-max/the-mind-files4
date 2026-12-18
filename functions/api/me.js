import {currentUser,json} from './_auth.js';
export async function onRequestGet({request,env}){const user=await currentUser(request,env);return user?json({user:{username:user.username,role:user.role,displayName:user.display_name}}):json({user:null},401)}
