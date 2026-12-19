// Offline unit tests for the self-contained viewer. Run with node --test tests/viewer.test.js.
const assert = require('node:assert/strict')
const test = require('node:test')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const html = fs.readFileSync(path.join(__dirname, '../docs/index.html'), 'utf8')
const source = html.split('<script>')[1].split('</script>')[0]

// Minimal table and form stand-ins for exercising the real script without a browser.
class Element {
  constructor() {
    this.children = []
    this.value = ''
    this.textContent = ''
  }
  append(...values) { this.children.push(...values) }
  replaceChildren(...values) { this.children = values; this.value = '' }
  add(option) { this.append(option) }
  insertRow() { const row = new Element(); this.append(row); return row }
  insertCell() { return this.insertRow() }
  setAttribute(key, value) { this[key] = value }
  click() { this.onclick() }
  focus() {}
  getContext() { return {beginPath(){}, stroke(){}, lineTo(){}} }
}
function viewer() {
  const nodes = new Map([...html.matchAll(/id="([^"]+)"/g)].map(match=>[match[1],new Element()]))
  const get = id=>nodes.get(id)
  const document = {getElementById:get,querySelector:()=>new Element(),createElement:()=>new Element()}
  const ctx = vm.createContext({document,Option:class {constructor(label,value){this.label=label;this.value=value}}})
  vm.runInContext(source,ctx)
  const selected = ()=>JSON.parse(JSON.stringify(ctx.selection()))
  const search = query=>{ get('q').value=query; get('q').oninput() }
  return {get,load:ctx.load,selected,search}
}

test('why 2 keeps a silent device with no ports in the export',()=>{
  const {get,search,selected}=viewer()
  assert.equal(get('rows').children.length,5)
  search('why 2')
  assert.equal(get('rows').children.length,2)
  assert.equal(get('rows').children[1].className,'detail')
  assert.deepEqual(selected(),[{host:'192.0.2.11',hostname:'desk',ports:[],state:'unknown',reason:'no-reply'}])
  get('portView').click()
  get('state').value='open'
  get('state').onchange()
  assert.equal(selected().length,2)
})
test('old reports, check-ins and duplicate device names survive an export',()=>{
  const {get,load,selected}=viewer()
  const entries=[{host:'pc',up:false,ports:[]},{host:'pc',state:'observed',reason:'local-check-in',observed_at:'2026-12-19T00:00:00Z'}]
  load({results:entries},'sample')
  assert.equal(selected()[1].observed_at,entries[1].observed_at)
  assert.equal(selected().length,2)
  assert.equal(get('rows').children[0].children[2].children[0].textContent,'Reported down')
  get('portView').click()
  assert.equal(get('save').disabled,true)
  get('hostView').click()
  assert.equal(get('save').disabled,false)
})
test('pagination only affects display, and profiles survive port filtering',()=>{
  const {get,load,search,selected}=viewer()
  const records=Array.from({length:51},(_,i)=>({host:'desk',hostname:'desk',
    host_profile:{os_hint:'Example',device_roles:['Lab']},
    ports:[{port:65535,protocol:'udp',state:'open|filtered',evidence:String(i)}]}))
  load(records,'sample')
  assert.equal(get('rows').children.length,50)
  get('next').click()
  assert.equal(get('rows').children.length,1)
  assert.equal(selected().length,51)
  get('portView').click()
  search('lab')
  const rows=selected()
  assert.equal(rows.length,51)
  assert.equal(rows[20].ports[0].evidence,'20')
  assert.deepEqual(rows[20].host_profile,records[20].host_profile)
  assert.equal(get('openPorts').textContent,'0')
})
test('invalid imports keep the last report, and empty files show no devices',async()=>{
  const {get,load,selected}=viewer()
  const before=selected()
  const change=get('file').onchange
  for (const invalid of ['{','[null]','[{"host":"a","ports":[{"port":99999}]}]']) {
    await change({target:{files:[{name:'bad.json',text:async()=>invalid}]}})
    assert.match(get('msg').textContent,/previous report/)
    assert.deepEqual(selected(),before)
  }
  load([], 'empty')
  assert.equal(get('save').disabled,true)
  assert.deepEqual(selected(),[])
})
test('local snapshots show TCP listeners separately and retain coverage warnings',()=>{
  const {get,load,selected}=viewer()
  load([{host:'workstation',reason:'local-sockets',state:'observed',coverage_note:'Some tables unavailable',
         ports:[{protocol:'tcp',port:8080,state:'listening'},{protocol:'udp',port:53,state:'bound'}]}],'sample.json')
  assert.equal(get('portMetric').textContent,'TCP LISTENERS')
  assert.equal(get('openPorts').textContent,'1')
  assert.equal(get('rows').children[0].children[2].children[0].textContent,'Local snapshot')
  assert.equal(selected()[0].coverage_note,'Some tables unavailable')
})
