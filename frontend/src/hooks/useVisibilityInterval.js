import {useEffect,useRef} from 'react'

export default function useVisibilityInterval(callback,delay){
 const callbackRef=useRef(callback)
 useEffect(()=>{callbackRef.current=callback},[callback])
 useEffect(()=>{
  if(delay==null||delay<=0)return
  let timer
  const start=()=>{window.clearInterval(timer);timer=undefined;if(!document.hidden)timer=window.setInterval(()=>callbackRef.current(),delay)}
  const onVisibilityChange=()=>{
   if(document.hidden){window.clearInterval(timer);timer=undefined;return}
   callbackRef.current()
   start()
  }
  start()
  document.addEventListener('visibilitychange',onVisibilityChange)
  return()=>{window.clearInterval(timer);document.removeEventListener('visibilitychange',onVisibilityChange)}
 },[delay])
}
