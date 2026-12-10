#!/usr/bin/env python3
"""Optional Chromium interaction test. Requires Python Playwright and Chromium.
No network, real wallet, Wails runtime or production CSP is exercised.
"""
from pathlib import Path
from playwright.sync_api import sync_playwright
import os
import json, re
root=Path(__file__).resolve().parents[1] / 'frontend'
addr='ibr1'+ 'a'*40
with sync_playwright() as p:
 browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH') or None)
 page=browser.new_page(viewport={'width':1180,'height':800})
 errors=[]; page.on('pageerror',lambda e:errors.append(str(e)))
 mock = '''(() => { let state={screen:'setup',rotating:true,automaticWelcome:true,allocationMinGB:10,allocationMaxGB:16000}; window.testArgs=[]; window.go={main:{App:{GetState:async()=>state,GenerateWallet:async()=>({mnemonic:Array(12).fill('preview').join(' '),address:%s}),StartNode:async(...args)=>{window.testArgs=args;state={screen:'dashboard',running:true,rotating:true,isValidator:true,automaticWelcome:true,welcomeStatus:'Waiting for confirmation',address:%s,balance:'0.00000000',capacity:args[1]*1000000000,used:0,occupied:0,status:"Online",files:[],payouts:[],logs:[],overview:{height:'0',minted:'0.00000000',burned:'0.00000000',circulating:'0.00000000',welcomeRemaining:'100000.00000000',remainingLifetimeCap:'75000000.00000000'}};return state},GetPriceGovernance:async()=>({status:'Open',currentPrice:'0.50000000',minPrice:'0.37500000',maxPrice:'0.62500000',eligible:true,voted:false,windowStartSlot:12,windowEndSlot:15,activationSlot:15,confirmedSlot:12,secondsRemaining:30,voters:0,eligibleHosts:2,participationBps:0}),VoteStoragePrice:async(...args)=>{window.testVote=args;return 'preview-transaction'},MyContact:async()=>'preview',ParcelOutbox:async()=>[],ParcelInbox:async()=>[]}}}; const timer=window.setTimeout;window.setTimeout=(fn,ms,...args)=>timer(fn,ms===4000 ? 140 : ms,...args);})();''' % tuple(json.dumps(addr) for _ in range(2))
 # Inline the static fixture only for interaction testing; production CSP remains unchanged.
 html=(root/'index.html').read_text(); html=re.sub(r'<meta[^>]+http-equiv="Content-Security-Policy"[^>]*>', '',html,flags=re.I); html=re.sub(r'<link[^>]+href="style.css"[^>]*>', '',html); html=html.replace('<script src="app.js" defer></script>','')
 page.set_content(html); page.add_style_tag(content=(root/'style.css').read_text()); page.evaluate(mock); page.add_script_tag(content=(root/'app.js').read_text())
 page.locator('#toggle-mnemonic').wait_for(); page.wait_for_function("!document.querySelector('#toggle-mnemonic').disabled")
 assert page.locator('#mnemonic-grid').is_hidden()
 page.locator('#toggle-mnemonic').click(); assert page.locator('#mnemonic-grid').is_visible()
 page.locator('#toggle-mnemonic').click(); assert page.locator('#mnemonic-grid').is_hidden()
 page.locator('#recovery-confirm').check(); page.locator('#setup-password').fill('preview-only-password'); page.locator('#setup-password-confirm').fill('preview-only-password'); page.locator('#signing-confirm').check()
 for value in ['4','9','16001','5.5','1e2','']:
  page.locator('#allocation-number').fill(value); assert page.locator('#start-node-button').is_disabled(),value
 for value in ['10','137','16000']:
  page.locator('#allocation-number').fill(value); assert page.locator('#start-node-button').is_enabled(),value
  assert page.locator('#allocation').input_value()==value
 page.locator('[data-allocation="500"]').click(); assert page.locator('#allocation-number').input_value()=='500'
 page.locator('#allocation').fill('191'); assert page.locator('#allocation-number').input_value()=='191'
 page.locator('#allocation-number').fill('137'); page.locator('#start-node-button').click(); page.locator('#dashboard-screen').wait_for()
 assert page.locator('#node-status-label').inner_text() == 'Online'
 def update_state(**fields):
  page.evaluate("async fields => { Object.assign(await window.go.main.App.GetState(), fields) }", fields)
 # Pending earnings never become a spendable wallet balance until confirmed.
 assert page.locator('#welcome-status').inner_text()=='Waiting for confirmation'
 assert page.locator('#network-screen, [data-export-invite], [data-starter-import], #monitor-panel').count()==0
 update_state(balance='0.29689199', accrued='2.34567890', welcomeStatus='Activation confirmed')
 page.wait_for_function("document.querySelector('#hourly-amount').textContent === '2.34567890 IBR'")
 assert page.locator('#welcome-status').inner_text()=='Activation confirmed'
 page.locator('#hourly-rewards').wait_for()
 assert '1.0.0' in page.locator('#network-mode-label').inner_text()
 assert '10-second' in page.locator('#proof-time-label').inner_text()
 assert 'Hourly payouts' in page.locator('#reward-window-label').inner_text()
 assert 'paid storage' in page.locator('#reward-condition').inner_text()
 assert page.locator('#hourly-amount').inner_text() == '2.34567890 IBR'
 assert page.locator('#header-balance').inner_text()=='0.29689199 IBR'
 assert '2.34567890' not in page.locator('#send-balance').text_content()
 assert page.locator('#network-role').text_content()=='Validator + storage node'
 page.locator('#network-about-info').click()
 assert 'Both initial validators' in page.locator('#community-info').inner_text()
 assert 'independently audited' in page.locator('#network-about-dialog').inner_text()
 page.locator('[data-close="network-about-dialog"]').first.click()
 assert page.locator('#stat-peers, #overview-peers, #sidebar-peer-count').count() == 0
 assert page.evaluate('window.testArgs[1]')==137
 assert page.evaluate('window.testArgs.slice(2,4)')==['','']
 assert page.locator('#network-config-path').count()==0
 page.locator('#network-button').click(); assert page.locator('#network-addresses').count()==0; assert page.locator('#network-address-privacy').is_visible(); assert page.locator('#export-network-button').count()==0; assert page.locator('#allow-uploader-form').count()==0; page.locator('[data-close="network-dialog"]').click()
 page.evaluate("""async () => {
   const api = window.go.main.App;
   window.fileMode = 'tor';
   window.modeWrites = [];
   api.GetFileTransport = async () => {
     if (window.unreadableMode) throw Error('Node not ready');
     return window.fileMode;
   };
   api.SetFileTransport = async mode => {
     window.modeWrites.push(mode);
     if (window.rejectMode) throw Error('Unavailable route');
     window.fileMode = mode;
   };
 }""")
 page.locator('#network-button').click()
 page.locator('#settings-transport [data-route=tor][aria-pressed=true]').wait_for()
 assert [v.strip() for v in page.locator('#settings-transport [data-route]').all_text_contents()] == ['Tor', 'Auto', 'Relay only']
 assert page.locator('[data-route=direct],.transport-opt-in').count()==0
 assert 'payments always use Tor' in page.locator('#settings-transport').inner_text()
 assert page.evaluate('window.modeWrites') == []
 page.locator('#settings-transport [data-route=relay]').click()
 assert page.evaluate('window.fileMode') == 'relay'
 page.locator('#settings-transport [data-route=auto]').click()
 assert page.evaluate('window.fileMode') == 'auto'
 page.locator('#settings-transport [data-route=tor]').click()
 assert page.evaluate('window.modeWrites') == ['relay','auto','tor']
 page.evaluate('window.modeWrites = []; window.rejectMode = true')
 page.locator('#settings-transport [data-route=relay]').click()
 assert 'Unavailable route' in page.locator('#settings-transport .transport-error').inner_text()
 assert page.locator('#settings-transport [data-route=tor]').get_attribute('aria-pressed')=='true'
 page.evaluate('window.rejectMode = false')
 page.locator('#settings-transport [data-route=relay]').click()
 assert page.locator('#settings-transport [data-route=relay]').get_attribute('aria-pressed')=='true'
 assert 'third connected node' in page.locator('#settings-transport .transport-status').inner_text()
 assert page.locator('#files-transport [data-route=relay]').get_attribute('aria-pressed')=='true'
 page.locator('[data-close="network-dialog"]').click()
 page.locator('#overview-button').click(); assert page.locator('#overview-welcome').inner_text()=='100000.00000000 IBR'
 assert page.locator('#overview-remaining').inner_text()=='75000000.00000000 IBR'
 page.locator('[data-close="overview-dialog"]').click(); page.locator('#parcel-open').click(); page.locator('#parcel-dialog').wait_for(); assert page.locator('#parcel-contact').count()==0; assert page.locator('#parcel-my-contact').count()==0; assert page.locator('#replica-count').count()==0; assert '50 MB' in page.locator('#parcel-dialog').inner_text()
 page.locator('[data-close="parcel-dialog"]').first.click()
 page.locator('#governance-button').click()
 page.wait_for_function("!document.querySelector('#governance-vote').disabled")
 assert "0.50000000 IBR" in page.locator('#governance-values').inner_text()
 page.locator('#governance-price').fill('0.55')
 page.locator('#governance-vote').click()
 page.wait_for_function("document.querySelector('#governance-result').textContent.includes('preview-transaction')")
 assert page.evaluate('window.testVote') == ['0.55', 12]
 page.locator('[data-close="governance-dialog"]').click()
 page.evaluate("""async () => {
   const api = window.go.main.App;
   const state = await api.GetState();
   state.usage = {since: 1700000000, runningSeconds: 90061, received: 1000, sent: 500, hours: [{start: Math.floor(Date.now()/3600000)*3600, received:1000,sent:500}]};
   state.files = [{id: 'file-a', name: 'sample.txt', status: 'Stored', size: 10, price: '0.01'}];
   window.deleted = [];
   api.DeleteFile = async (id) => {
     window.deleted.push(id);
     if (window.deleted.length === 1) { state.files[0].status = 'Deletion pending'; return 'Deletion pending'; }
     state.files = [];
     return 'Deleted';
   };
   let sent = [{id: 'parcel-a', recipient: 'test-recipient', status: 'Delivered'}];
   let received = [{id: 'parcel-a', sender: 'test-sender'}];
   api.ParcelOutbox = async () => sent;
   api.ParcelInbox = async () => received;
   api.ReadParcel = async () => ({text: 'test message', name: 'message.txt', size: 12});
   api.RecallParcel = async (id) => {
     if (id !== 'parcel-a') throw Error('Wrong delivery selected');
     if (!sent[0].recallPending) {
       sent[0].recallPending = true; sent[0].status = 'Recall pending'; return 'Recall pending';
     }
     sent = []; received = []; return 'Recalled';
   };
 }""")
 page.wait_for_function("document.querySelector('#usage-running').textContent === '1d 1h 1m'")
 assert page.locator('#usage-bars [role=listitem]').count() == 24
 assert '1.5 kB' in page.locator('#usage-scale').inner_text()
 page.locator('#usage-period').select_option("168")
 assert page.locator('#usage-bars [role=listitem]').count() == 7
 page.locator('#nav-files').click()
 page.get_by_role('button', name='Delete file sample.txt').wait_for()
 page.locator('#files-transport [data-route=relay][aria-pressed=true]').wait_for()
 page.evaluate('window.unreadableMode = true')
 page.locator('#files-transport [data-route=tor]').click()
 assert 'Could not verify' in page.locator('#files-transport .transport-error').inner_text()
 assert page.locator('#upload-zone').is_disabled()
 assert page.get_by_role('button',name='Download sample.txt').is_disabled()
 page.evaluate('window.unreadableMode = false')
 page.locator('#files-transport .transport-refresh').click()
 assert page.locator('#files-transport [data-route=tor]').get_attribute('aria-pressed')=='true'
 assert 'paused' in page.locator('#files-transport .transport-status').inner_text()
 assert page.locator('#settings-transport [data-route=tor]').get_attribute('aria-pressed')=='true'
 assert page.evaluate('window.modeWrites')==['relay','relay','tor']
 assert page.locator('#upload-zone').is_enabled()
 assert page.get_by_role('button',name='Download sample.txt').is_enabled()
 page.evaluate("""async () => {
   (await window.go.main.App.GetState()).transfers={'file-a':{direction:'upload',transport:'relay',hosts:2,bytes:14000000,total:28000000,acknowledged:8000000,receiptRate:1000000,rate:2000000,target:1500000}};
 }""")
 page.locator('.transfer-progress progress').wait_for()
 assert page.locator('.transfer-progress progress').get_attribute('value')=='50'
 assert 'Relay only · 2 hosts' in page.locator('.transfer-progress').inner_text()
 assert 'Sending 2 MB/s' in page.locator('.transfer-progress').inner_text()
 assert '8 MB / 28 MB saved on hosts' in page.locator('.transfer-progress').inner_text()
 assert '1 MB/s avg' in page.locator('.transfer-progress').inner_text()
 assert '2 MB/s'  in page.locator('.transfer-progress').inner_text() and '~7 s left' in page.locator('.transfer-progress').inner_text()
 assert page.get_by_role('button',name='Download sample.txt').is_disabled()
 page.evaluate("async () => { (await window.go.main.App.GetState()).transfers={} }")
 page.locator('.transfer-progress').wait_for(state='detached')
 # Rapid cancel/reopen must never apply a new confirmation to the cancelled selection.
 page.evaluate("""() => {
   const remove = document.querySelector('[aria-label="Delete file sample.txt"]');
   remove.click(); document.querySelector('#removal-dialog [value=cancel]').click();
   remove.click(); document.querySelector('#removal-confirm').click();
 }""")
 page.get_by_text('Automatic retry',exact=True).wait_for()
 assert page.evaluate('window.deleted') == ['file-a']
 assert page.get_by_role('button', name='Download sample.txt').count() == 0
 assert page.get_by_role('button', name='Retry deletion of sample.txt').count() == 0
 page.evaluate("async () => { (await window.go.main.App.GetState()).files = [] }")
 page.wait_for_function("!document.querySelector('#file-list .file-row')")
 page.evaluate('''async () => {
   const api=window.go.main.App, state=await api.GetState();
   state.storageChoice = true;
   state.hourlyPayouts = true;
   state.automaticWelcome = true;
   state.status = 'Online · initial wallet';
   state.storageUnitRate = '0.50000000';
   const quote={name:'plan.txt',size:4000,price:'0.00000002',balance:'1.00000000',token:'monthly',untilDeleted:false};
   api.ChooseUpload=async()=>quote;
   api.RequoteStorage=async(token,permanent)=>({...quote,untilDeleted:permanent,token:permanent?'upfront':'monthly2',price:permanent?'0.00000020':quote.price});
   api.Upload=async token=>{window.sentQuote=token;return {name:'plan.txt',status:'Stored'}};
 }''')
 page.wait_for_function("document.querySelector('#node-status-label').textContent === 'Online · initial wallet'")
 page.locator('#upload-zone').click()
 page.locator('#term-choice').wait_for()
 assert 'Tor · Encrypted pieces' in page.locator('#quote-route').inner_text()
 assert 'recovery pieces' in page.locator('#quote-puzzle').inner_text()
 assert page.locator('#quote-spread').is_visible()
 assert '10 hosts' in page.locator('#quote-spread').inner_text()
 assert page.locator('#quote-placement').is_hidden()
 assert page.locator('#term-month').is_checked()
 page.locator('#term-permanent').check()
 page.wait_for_function("document.querySelector('#quote-price').textContent === '0.00000020'")
 assert 'One-time' in page.locator('#upload-dialog [data-storage-fee]').inner_text()
 page.locator('#term-month').check()
 page.wait_for_function("document.querySelector('#quote-price').textContent === '0.00000002'")
 page.locator('#term-permanent').check()
 page.locator('#confirm-upload').click()
 page.wait_for_function("window.sentQuote === 'upfront'")
 page.locator('#inbox-open').click()
 page.get_by_role('button', name='Decrypt', exact=True).click()
 assert page.locator('#parcel-preview-text').inner_text() == 'test message'
 page.locator('[data-close="parcel-dialog"]').first.click()
 page.locator('#outbox-open').click()
 page.get_by_role('button', name='Recall', exact=True).click()
 assert 'test-recipient' in page.locator('#removal-target').inner_text()
 page.get_by_role('button', name='Recall delivery', exact=True).click()
 page.get_by_role('button', name='Check recall').click()
 page.locator('#parcel-preview').wait_for(state='hidden')
 assert page.locator('#parcel-preview-text').inner_text() == ''
 assert page.locator('#parcel-action-result').inner_text() == 'Recalled'
 page.locator('[data-close="parcel-dialog"]').first.click()
 # Simulate an authenticated desktop while verification is still in progress.
 update_state(starting=True, running=False, syncPending=True, status='Checking local ledger', balance='')
 page.locator('#sync-banner').wait_for()
 assert page.locator('#upload-zone').is_enabled()
 page.locator('#nav-host').click()
 assert page.locator('#wallet-balance').inner_text()=='—'
 page.locator('#send-button').click()
 assert page.locator('#confirm-send').is_disabled()
 page.locator('[data-close="wallet-dialog"]').first.click()
 page.locator('#parcel-open').click()
 page.locator('#parcel-text').fill('Draft during startup')
 assert page.locator('#parcel-quote').is_disabled()
 update_state(starting=False,running=True,syncPending=True,balance='0.50000000',status='Peer connected · ledger sync pending')
 page.wait_for_function("document.querySelector('#wallet-balance').textContent === '0.50000000'")
 assert page.locator('#parcel-quote').is_disabled()
 update_state(syncPending=False,status='Online')
 page.locator('#sync-banner').wait_for(state='hidden')
 assert page.locator('#parcel-quote').is_enabled()
 assert page.locator('#parcel-text').input_value()=='Draft during startup'
 page.locator('[data-close="parcel-dialog"]').first.click()
 page.locator('#nav-files').click()
 page.evaluate("""() => { window.go.main.App.ChooseUpload = () => new Promise(resolve => {
   window.finishQuote = () => resolve({name:'delayed.txt',size:4000,token:'test',price:'0.00000002',balance:'0.50000000'});
 }); }""")
 page.locator('#upload-zone').click()
 page.locator('#nav-host').click()
 assert page.locator('#busy-overlay').is_hidden()
 page.evaluate("window.finishQuote()")
 assert page.locator('#upload-dialog').is_hidden()
 page.locator('#nav-files').click()
 page.locator('#pending-quote').click()
 page.locator('#upload-dialog').wait_for()
 assert 'delayed.txt' in page.locator('#quote-name').inner_text()
 assert not errors,errors
 def check_startup(script):
  fresh=browser.new_page(viewport={'width':850,'height':650})
  fresh.on('pageerror',lambda e:errors.append(str(e)))
  fresh.set_content(html)
  fresh.add_style_tag(content=(root/'style.css').read_text())
  fresh.evaluate(mock)
  fresh.evaluate(script)
  fresh.add_script_tag(content=(root/'app.js').read_text())
  return fresh
 rotating=check_startup("""async () => {
   const api=window.go.main.App;
   const state=await api.GetState();
   Object.assign(state, {hourlyPayouts:true, rotating:true, allocationMaxGB:1000, allocationMinGB:10,
     automaticWelcome:true, genesisID:'c'.repeat(64), chainID:'community-open'});
   const originalStart=api.StartNode;
   api.StartNode=async (...args) => Object.assign(await originalStart(...args), state, {
     screen:'dashboard',validatorStatus:'verifying',validatorCount:3,validatorQuorum:2,
     validatorRounds:57,validatorSpan:359,validatorRecent:false
   });
   api.GetFileTransport=async()=> 'auto';
   window.exportsAttempted=0;
   api.ExportPeerHints=async()=>{
     window.exportsAttempted++;
     if (window.exportsAttempted===1) throw Error('Tor service is starting');
     return window.exportsAttempted===2 ? '' : '/private-path/brivacoin-peers.json';
   };
   // Accelerate only the state poll in this isolated fixture.
   const timer=window.setTimeout;
   window.setTimeout=(fn,ms,...args)=>timer(fn,ms===4000 ? 120 : ms,...args);
 }""")
 rotating.locator('#setup-network-pin').wait_for()
 assert rotating.locator('#setup-genesis').inner_text()=='c'*64
 assert 'Both initial validators' in rotating.locator('#setup-network-help').inner_text()
 assert rotating.locator('#start-node-button').is_disabled()
 rotating.locator('#signing-confirm').wait_for()
 assert 'same height, parent and ballot' in rotating.locator('#signing-risk').inner_text()
 assert 'Connection failures never trigger a ban' in rotating.locator('#signing-risk').inner_text()
 assert 'even when empty' in rotating.locator('#setup-network-help').inner_text()
 assert '100 eligible wallets' in rotating.locator('#governance-term').locator('..').text_content()
 assert rotating.evaluate('document.documentElement.scrollWidth<=innerWidth')
 rotating.locator('#toggle-mnemonic').click()
 rotating.locator('#recovery-confirm').check()
 rotating.locator('#setup-password').fill('preview-only-password')
 rotating.locator('#setup-password-confirm').fill('preview-only-password')
 assert rotating.locator('#start-node-button').is_disabled()
 rotating.locator('#signing-confirm').check()
 rotating.locator('#allocation-number').fill('9')
 assert rotating.locator('#start-node-button').is_disabled()
 rotating.locator('#allocation-number').fill('10')
 assert rotating.locator('#start-node-button').is_enabled()
 rotating.locator('#signing-confirm').uncheck()
 assert rotating.locator('#start-node-button').is_disabled()
 rotating.locator('#signing-confirm').check()
 rotating.locator('#allocation-number').fill('9')
 assert rotating.locator('#start-node-button').is_disabled()
 rotating.locator('#allocation-number').fill('10')
 rotating.locator('#start-node-button').click()
 rotating.locator('#validator-summary').wait_for()
 assert rotating.locator('#validator-badge').inner_text()=='Verifying'
 assert 'Original validators still required' in rotating.locator('#validator-network').inner_text()
 assert '2 of 3' in rotating.locator('#validator-network').inner_text()
 assert rotating.evaluate('document.documentElement.scrollWidth<=innerWidth')
 rotating.locator('#network-about-info').click()
 assert 'majority' in rotating.locator('#rotation-info').inner_text()
 rotating.locator('[data-close="network-about-dialog"]').first.click()
 rotating.locator('#validator-details').click()
 assert rotating.locator('#validation-panel').is_visible()
 assert rotating.locator('#validator-rounds').inner_text()=='57 / 60'
 assert rotating.locator('#validator-span').inner_text()=='59 / 60 min'
 assert rotating.locator('#validator-recent').inner_text()=='No'
 assert rotating.locator('#network-dialog').evaluate('el=>el.scrollWidth<=el.clientWidth')
 assert 'one year' in rotating.locator('#export-peer-help').inner_text()
 assert rotating.evaluate('window.exportsAttempted')==0
 rotating.locator('#export-peer-hints').click()
 assert 'Tor service is starting' in rotating.locator('#export-peer-error').inner_text()
 rotating.locator('#export-peer-hints').click()
 assert rotating.locator('#export-peer-error').is_hidden() and rotating.locator('#export-peer-result').is_hidden()
 rotating.locator('#export-peer-hints').click()
 assert 'Contact saved' in rotating.locator('#export-peer-result').inner_text()
 assert 'private-path' not in rotating.locator('#network-dialog').inner_text()
 def set_validator(expected, **fields):
  rotating.evaluate("async fields => { Object.assign(await window.go.main.App.GetState(), fields) }",fields)
  rotating.wait_for_function("label => document.querySelector('#validator-badge').textContent===label",arg=expected)
 set_validator('Eligible', validatorStatus='eligible', validatorRounds=60, validatorSpan=360, validatorRecent=True)
 assert rotating.locator('#validator-recent').inner_text()=='Yes'
 assert rotating.locator('#validator-span').inner_text()=='60 / 60 min'
 set_validator('Launch validator', validatorStatus='founder',isValidator=True)
 set_validator('Active validator',validatorStatus='active',validatorCount=4,validatorQuorum=3,communityIndependent=True)
 assert '3 of 4' in rotating.locator('#quorum-state').inner_text()
 assert 'Original validators still required' not in rotating.locator('#validator-network').text_content()
 set_validator('Rotated out',validatorStatus='retired',isValidator=False)
 set_validator('Banned',validatorStatus='banned')
 assert 'permanently barred' in rotating.locator('#validator-state').inner_text()
 set_validator('Checking status',syncPending=True)
 assert '3 of 4' not in rotating.locator('#quorum-state').inner_text()
 rotating.close()
 missing=check_startup("""() => {window.go.main.App.GetState=async()=>{throw Error("Missing brivacoin-public.json")}}""")
 missing.get_by_text('Could not open the local node').wait_for()
 assert 'brivacoin-public.json' in missing.locator('#loading-screen').inner_text()
 assert missing.locator('#setup-screen').is_hidden()
 missing.close()
 assert not errors,errors
 browser.close()
print('PASS: Chromium with mocked bindings — phrase concealment, exact capacity 137 GB, range validation, preset and slider synchronization, exact numeric backend argument, ledger overview, automatic activation status, three private routes, hourly accrual separation, genesis display, signing consent, validator handover and Tor contact export, missing profile, background startup, pending quotes, mode errors and retries, displayed transport, host counts and saved speed, puzzle quotes, and private-delivery sidebar. Native bindings and consensus not exercised.')
