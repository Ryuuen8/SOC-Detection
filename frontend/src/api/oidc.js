const SESSION_KEY='siem-oidc-session'
const LOGIN_KEY='siem-oidc-login'
let refreshPromise
let callbackPromise
let discoveredConfig
let configPromise

export async function discoverOidcConfig(){
 if(discoveredConfig)return discoveredConfig
 if(configPromise)return configPromise
 const apiBase=(import.meta.env.VITE_API_BASE_URL||'/api').replace(/\/$/,'')
 configPromise=(async()=>{
  try{const response=await fetch(`${apiBase}/v1/auth/config`);if(response.ok){discoveredConfig=await response.json();return discoveredConfig}}catch{}
  discoveredConfig={oidc_enabled:false,issuer_url:null,client_id:import.meta.env.VITE_OIDC_CLIENT_ID||'soc-ui',api_key_fallback_enabled:true}
  return discoveredConfig
 })().finally(()=>{configPromise=null})
 return configPromise
}

export function getOidcConfig(){
 const authority=(import.meta.env.VITE_OIDC_AUTHORITY||discoveredConfig?.issuer_url||'').replace(/\/$/,'')
 const clientId=import.meta.env.VITE_OIDC_CLIENT_ID||discoveredConfig?.client_id||''
 const redirectUri=import.meta.env.VITE_OIDC_REDIRECT_URI||`${window.location.origin}/auth/callback`
 return authority&&clientId?{authority,clientId,redirectUri}:null
}
export const isOidcConfigured=()=>Boolean(discoveredConfig?.oidc_enabled&&getOidcConfig())

export function readOidcSession(){try{return JSON.parse(sessionStorage.getItem(SESSION_KEY)||'null')}catch{return null}}
export function clearOidcSession(){sessionStorage.removeItem(SESSION_KEY);sessionStorage.removeItem(LOGIN_KEY)}

export function oidcIdentity(){
 const session=readOidcSession(),claims=session?.access_token?decodeJwt(session.access_token):null
 if(!claims)return null
 const roles=claims.realm_access?.roles||[]
 const role=['soc-admin','soc-operator','soc-analyst'].find(value=>roles.includes(value))||'Unassigned role'
 return {name:claims.preferred_username||claims.name||claims.sub,role}
}

export async function beginOidcLogin(){
 const config=getOidcConfig()
 if(!config||!isOidcConfigured())throw new Error('Keycloak SSO is not enabled by the API configuration.')
 const state=randomUrlSafe(32),nonce=randomUrlSafe(32),verifier=randomUrlSafe(64)
 const challenge=base64Url(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier)))
 sessionStorage.setItem(LOGIN_KEY,JSON.stringify({state,nonce,verifier,returnTo:`${location.pathname}${location.search}${location.hash}`}))
 const params=new URLSearchParams({client_id:config.clientId,redirect_uri:config.redirectUri,response_type:'code',scope:'openid profile email',state,nonce,code_challenge:challenge,code_challenge_method:'S256'})
 location.assign(`${config.authority}/protocol/openid-connect/auth?${params}`)
}

export function completeOidcCallback(){
 if(callbackPromise)return callbackPromise
 callbackPromise=exchangeOidcCallback().finally(()=>{callbackPromise=null})
 return callbackPromise
}

async function exchangeOidcCallback(){
 if(location.pathname!=='/auth/callback')return null
 if(!discoveredConfig)await discoverOidcConfig()
 const config=getOidcConfig(),query=new URLSearchParams(location.search)
 if(query.has('error'))throw new Error(query.get('error_description')||query.get('error'))
 const code=query.get('code'),state=query.get('state'),pending=JSON.parse(sessionStorage.getItem(LOGIN_KEY)||'null')
 if(!config||!code||!pending||!state||state!==pending.state)throw new Error('Keycloak login response could not be verified. Start sign-in again.')
 const response=await fetch(`${config.authority}/protocol/openid-connect/token`,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:config.clientId,code,redirect_uri:config.redirectUri,code_verifier:pending.verifier})})
 if(!response.ok){let detail='';try{const failure=await response.json();detail=failure.error_description||failure.error||''}catch{}throw new Error(detail?`Keycloak sign-in failed: ${detail}`:'Keycloak could not exchange the authorization code.')}
 const tokens=await response.json(),idClaims=tokens.id_token?decodeJwt(tokens.id_token):null
 if(!tokens.access_token||!tokens.id_token||idClaims?.nonce!==pending.nonce)throw new Error('Keycloak ID token nonce did not match the login request.')
 sessionStorage.setItem(SESSION_KEY,JSON.stringify({access_token:tokens.access_token,refresh_token:tokens.refresh_token,id_token:tokens.id_token,expires_at:Date.now()+Number(tokens.expires_in||300)*1000}))
 sessionStorage.removeItem(LOGIN_KEY)
 return pending.returnTo||'/'
}

export async function getOidcAccessToken(){
 const config=getOidcConfig(),session=readOidcSession()
 if(!config||!session?.access_token)return null
 if(Number(session.expires_at)>Date.now()+30000)return session.access_token
 if(!session.refresh_token){clearOidcSession();throw new Error('Your Keycloak session expired. Sign in again.')}
 if(refreshPromise)return refreshPromise
 refreshPromise=refreshOidcSession(config,session).finally(()=>{refreshPromise=null})
 return refreshPromise
}

async function refreshOidcSession(config,session){
 const response=await fetch(`${config.authority}/protocol/openid-connect/token`,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'refresh_token',client_id:config.clientId,refresh_token:session.refresh_token})})
 if(!response.ok){clearOidcSession();throw new Error('Your Keycloak session expired. Sign in again.')}
 const tokens=await response.json()
 const next={...session,access_token:tokens.access_token,refresh_token:tokens.refresh_token||session.refresh_token,expires_at:Date.now()+Number(tokens.expires_in||300)*1000}
 sessionStorage.setItem(SESSION_KEY,JSON.stringify(next))
 return next.access_token
}

export function logoutOidc(){
 const config=getOidcConfig(),session=readOidcSession()
 clearOidcSession()
 if(!config)return
 const params=new URLSearchParams({client_id:config.clientId,post_logout_redirect_uri:window.location.origin})
 if(session?.id_token)params.set('id_token_hint',session.id_token)
 location.assign(`${config.authority}/protocol/openid-connect/logout?${params}`)
}

function decodeJwt(token){try{const encoded=token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/');const bytes=Uint8Array.from(atob(encoded.padEnd(Math.ceil(encoded.length/4)*4,'=')),character=>character.charCodeAt(0));return JSON.parse(new TextDecoder().decode(bytes))}catch{return null}}
function randomUrlSafe(length){const values=crypto.getRandomValues(new Uint8Array(length));return base64Url(values)}
function base64Url(bytes){let value='';for(const byte of new Uint8Array(bytes))value+=String.fromCharCode(byte);return btoa(value).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
