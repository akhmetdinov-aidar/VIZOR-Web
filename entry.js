// The passphrase and decryption keys never leave this document.
const input = document.getElementById('pass')
const eye = document.getElementById('eye')
const submit = document.getElementById('enter')
const message = document.getElementById('msg')
const encoder = new TextEncoder()
const decoder = new TextDecoder()
const bytes = text => encoder.encode(text)
const assetInfo = name => bytes('VIZOR-Web/1/' + name)
const firstFile = 'scanner.bin'
const dbName = 'vizor-web-album-v1'

async function get(name) {
  const res = await fetch(new URL(name, document.baseURI), {credentials:'omit', referrerPolicy:'no-referrer'})
  if (!res.ok) throw new Error('resource unavailable')
  return new Uint8Array(await res.arrayBuffer())
}
async function derive(secret, salt, usages) {
  return crypto.subtle.deriveKey(
    {name:'PBKDF2', hash:'SHA-256', iterations:600000, salt},
    secret, {name:'AES-GCM', length:256}, false, usages)
}
async function decode(key, data, name) {
  return new Uint8Array(await crypto.subtle.decrypt({
    name:'AES-GCM', iv:data.subarray(0,12), additionalData:assetInfo(name)
  }, key, data.subarray(12)))
}
function vault(key) {
  return {
    name: dbName,
    async seal(item) {
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const payload = await crypto.subtle.encrypt({
        name:'AES-GCM', iv, additionalData:bytes(dbName + '/' + item.id)
      }, key, bytes(JSON.stringify(item)))
      return {id:item.id,iv,payload}
    },
    async open(record) {
      const data = await crypto.subtle.decrypt({
        name:'AES-GCM', iv:record.iv, additionalData:bytes(dbName + '/' + record.id)
      }, key, record.payload)
      return JSON.parse(decoder.decode(data))
    }
  }
}
function error(text) {
  message.textContent = text
  message.className = 'bad'
  input.setAttribute('aria-invalid','true')
}
function clear() {
  message.textContent = ''
  message.className = ''
  input.removeAttribute('aria-invalid')
}
function reveal(visible) {
  input.type = visible ? 'text' : 'password'
  eye.setAttribute('aria-pressed',String(visible))
  eye.setAttribute('aria-label',visible?'Скрыть пароль':'Показать пароль')
}
eye.onclick = () => reveal(input.type === 'password')
input.addEventListener('input',clear)
window.addEventListener('pagehide',() => {
  input.value = ''
  if (document.getElementById('viewer')) document.body.hidden = true
})
window.addEventListener('pageshow', event => {
  if (event.persisted) location.reload()
})
let pending = false
if (window.isSecureContext && crypto.subtle) submit.disabled = false
else error('Откройте защищённую ссылку HTTPS в Safari.')
document.getElementById('unlock').onsubmit = async event => {
  event.preventDefault()
  if (pending || submit.disabled) return
  clear()
  const normalized = input.value.toUpperCase().replace(/[\s\u2010-\u2015-]/g,'')
  if (!normalized) return error('Введите пароль VIZOR.')
  pending = true
  input.readOnly = true
  reveal(false)
  eye.disabled = submit.disabled = true
  submit.querySelector('span').textContent = 'Открываем…'
  let url
  try {
    const secret = await crypto.subtle.importKey('raw', bytes(normalized),'PBKDF2',false,['deriveKey'])
    const data = await get(firstFile)
    const salt = data.slice(0,16)
    const key = await derive(secret, salt, ['decrypt'])
    let app
    try { app = await decode(key, data.subarray(16), firstFile) }
    catch {
      error('Пароль не подошёл. Проверьте символы.')
      input.value = ''
      return
    }
    input.value = ''
    const albumKey = await derive(secret, new Uint8Array([...salt, ...bytes('/album')]), ['encrypt','decrypt'])
    const readAsset = async name => decode(key, await get(name), name)
    url = URL.createObjectURL(new Blob([app], {type:'text/javascript'}))
    const scanner = await import(url)
    await scanner.start(readAsset, vault(albumKey))
  } catch {
    if (!input.isConnected) { location.reload(); return }
    error('Не удалось открыть сканер. Проверьте интернет и повторите попытку.')
  } finally {
    if (url) URL.revokeObjectURL(url)
    pending = false
    input.readOnly = false
    eye.disabled = submit.disabled = false
    submit.querySelector('span').textContent = 'Открыть сканер'
  }
}
