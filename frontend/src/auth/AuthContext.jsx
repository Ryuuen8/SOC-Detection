import {createContext,useCallback,useContext,useEffect,useState} from 'react'
import {discoverOidcConfig} from '../api/oidc.js'
import {getAuthMe} from '../api/client.js'

const AuthContext=createContext({config:null,identity:null,refresh:async()=>{}})
export function AuthProvider({children}){
 const[config,setConfig]=useState(null),[identity,setIdentity]=useState(null),[error,setError]=useState('')
 const refresh=useCallback(async()=>{try{const value=await getAuthMe();setIdentity(value);setError('');return value}catch(reason){setIdentity(null);setError(reason?.message||'The API could not validate the Keycloak session.');return null}},[])
 useEffect(()=>{let live=true;discoverOidcConfig().then(value=>{if(live)setConfig(value)}).finally(()=>{if(live)refresh()});return()=>{live=false}},[refresh])
 return <AuthContext.Provider value={{config,identity,error,refresh}}>{children}</AuthContext.Provider>
}
export const useAuth=()=>useContext(AuthContext)
