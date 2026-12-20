from playwright.sync_api import sync_playwright
from urllib.parse import urlsplit,parse_qs
from urllib.request import urlopen
from pathlib import Path
import base64,time,json,subprocess
found=[]
def capture(r):
    u=urlsplit(r.url)
    if r.status==200 and u.hostname=='trkvz-live.ercdn.net' and u.path in ('/atvavrupa/atvavrupa_576p.m3u8','/atvavrupa/atvavrupa.m3u8'):
        q=parse_qs(u.query)
        if q.get('st') and q.get('e',[''])[0].isdigit() and int(q['e'][0])>time.time()+300:
            found.append((u.path.endswith('_576p.m3u8'),r.url,int(q['e'][0])))
with sync_playwright() as pw:
    b=pw.chromium.launch(executable_path='/usr/bin/google-chrome')
    p=b.new_page()
    p.on('response',capture)
    p.goto('https://www.atvavrupa.tv/canli-yayin',wait_until='domcontentloaded',timeout=45000)
    p.wait_for_timeout(5000)
    if p.locator('video').count():
        p.locator('video').first.evaluate('v=>{v.muted=true;v.play().catch(()=>{})}')
    p.wait_for_timeout(9500)
    b.close()
for variant,url,expiry in sorted(set(found),reverse=True):
    try:
        with urlopen(url,timeout=10) as r:
            data=r.read(128000)
            if not data.startswith(b'#EXTM3U') or not (b'#EXTINF' in data or b'#EXT-X-STREAM-INF' in data): continue
        encrypted=subprocess.check_output(['openssl','pkeyutl','-encrypt','-pubin','-inkey','scripts/atv-public.pem','-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256','-pkeyopt','rsa_mgf1_md:sha256'],input=url.encode())
        Path('worldwide/atv-avrupa.json').write_text(json.dumps({'v':1,'until':expiry,'data':base64.b64encode(encrypted).decode()})+'\n')
        print('ATV_OK', '576p' if variant else 'auto', 'seconds',int(expiry-time.time()))
        break
    except Exception as e:print('ATV_CHECK',type(e).__name__,getattr(e,'code',0))
else:raise SystemExit('ATV_FAIL '+str(len(found)))
