import axios from 'axios'

export type User = {id:number; username:string; email:string; role:'admin'|'analyst'|'viewer'; is_active:boolean}
export type Row = Record<string, unknown>
export const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || '/api/v1',
  timeout: 15000,
  headers:{'Content-Type':'application/json'}
})
let token = ''
export function setToken(value:string){token=value}
export function hasToken(){return Boolean(token)}
api.interceptors.request.use(config=>{
  if(token) config.headers.Authorization='Bearer '+token
  return config
})
api.interceptors.response.use(r=>r, e=>{
  if(e.response?.status===401 && token && !String(e.config?.url).includes('/auth/login')){
    setToken(''); window.dispatchEvent(new Event('cybershield:expired'))
  }
  return Promise.reject(e)
})
export function errorMessage(e:unknown):string {
  if(axios.isAxiosError(e)){
    const detail=e.response?.data?.detail
    if(typeof detail==='string') return detail
    if(Array.isArray(detail)) return detail.map((d:{loc?:unknown[];msg?:string})=>[(d.loc||[]).slice(1).join('.'),d.msg].filter(Boolean).join(': ')).join('; ')
    if(!e.response) return 'Unable to reach CyberShield. Check that the backend is running on port 8000.'
    return 'Request failed (HTTP '+e.response.status+').'
  }
  return e instanceof Error?e.message:'Unexpected error'
}
export async function get<T=unknown>(path:string){return (await api.get<T>(path)).data}
export async function send(method:'POST'|'PATCH'|'DELETE',path:string,body?:unknown){
  return (await api.request({method,url:path,data:body,timeout:path==='/scans/'?360000:15000})).data
}
