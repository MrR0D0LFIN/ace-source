#!/usr/bin/env python3
"""Build an unofficial AltStore Classic source from verified upstream IPA assets."""
import hashlib, json, os, pathlib, plistlib, re, struct, tempfile, urllib.request, zipfile, zlib

ROOT = pathlib.Path(__file__).resolve().parent
PROJECTS = (
    ('YTKACE', 'ytkace', 'com.google.ios.youtube', r'YTKACE_[\d.]+_YouTube_[\d.]+\.ipa'),
    ('YTMACE', 'ytmace', 'com.google.ios.youtubemusic', r'YTMACE_[\d.]+_YouTubeMusic_[\d.]+\.ipa'),
)

def request(url, api=False):
    headers = {'User-Agent': 'ace-altstore-source/1.0'}
    if api:
        headers['Accept'] = 'application/vnd.github+json'
        # Public upstream releases are queried anonymously; never send repo credentials to a download.
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120)

def api_json(url):
    with request(url, True) as r:
        return json.load(r)

def select_asset(assets, pattern):
    matches = [a for a in assets if re.fullmatch(pattern, a['name'], re.I)]
    if len(matches) != 1:
        raise ValueError(f'Expected exactly one modern IPA, got {[a["name"] for a in matches]}')
    return matches[0]

def macho_entitlements(data):
    """Read XML entitlement slots; reject DER-only signatures rather than guess."""
    def unpack(fmt, off):
        return struct.unpack_from(fmt, data, off)
    magic = data[:4]
    fat = {b'\xca\xfe\xba\xbe':('>',False), b'\xbe\xba\xfe\xca':('<',False), b'\xca\xfe\xba\xbf':('>',True), b'\xbf\xba\xfe\xca':('<',True)}
    if magic in fat:
        endian, wide = fat[magic]
        n, = unpack(endian+'I',4)
        result = set()
        for i in range(n):
            off = 8+i*(32 if wide else 20)
            _,_,start,size,*_ = unpack(endian+('IIQQII' if wide else 'IIIII'),off)
            if start+size > len(data): raise ValueError('Invalid fat Mach-O slice')
            result |= macho_entitlements(data[start:start+size])
        return result
    thin = {b'\xcf\xfa\xed\xfe':('<',32),b'\xfe\xed\xfa\xcf':('>',32),b'\xce\xfa\xed\xfe':('<',28),b'\xfe\xed\xfa\xce':('>',28)}
    if magic not in thin: raise ValueError('Unknown Mach-O format')
    endian, pos = thin[magic]
    ncmds, = unpack(endian+'I',16)
    result = set()
    for _ in range(ncmds):
        cmd, cmdsize = unpack(endian+'II',pos)
        if cmdsize < 8 or pos+cmdsize > len(data): raise ValueError('Invalid load command')
        if cmd == 0x1d:
            start,size = unpack(endian+'II',pos+8)
            if start+size > len(data): raise ValueError('Invalid signature bounds')
            if size:
                sig = data[start:start+size]
                m, length, count = struct.unpack_from('>III',sig)
                if m != 0xfade0cc0 or length>len(sig): raise ValueError('Unknown signature blob')
                xml = False; der = False
                for i in range(count):
                    slot, off = struct.unpack_from('>II',sig,12+i*8)
                    bm, bl = struct.unpack_from('>II',sig,off)
                    if bl<8 or off+bl>length: raise ValueError('Invalid embedded signature blob')
                    if bm == 0xfade7171:
                        result.update(plistlib.loads(sig[off+8:off+bl].rstrip(b'\0')).keys()); xml=True
                    if bm == 0xfade7172: der=True
                if der and not xml: raise ValueError('DER-only entitlements require manual review')
        pos += cmdsize
    return result

def inspect_ipa(path, expected):
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        main = [n for n in names if re.fullmatch(r'Payload/[^/]+\.app/Info\.plist', n)]
        if len(main)!=1: raise ValueError('Expected one main application')
        info = plistlib.loads(z.read(main[0]))
        if info['CFBundleIdentifier'] != expected: raise ValueError('Unexpected bundle identifier: '+info['CFBundleIdentifier'])
        entitlements, privacy = set(), {}
        root = main[0].rsplit('/',1)[0]
        bundle_plists = [main[0]] + [n for n in names if n.startswith(root+'/') and re.search(r'\.(?:appex|app)/Info\.plist$',n)]
        for n in bundle_plists:
            p = plistlib.loads(z.read(n))
            for k,v in p.items():
                if 'UsageDescription' in k and isinstance(v,str): privacy.setdefault(k,v)
            executable = n.rsplit('/',1)[0]+'/'+p['CFBundleExecutable']
            entitlements |= macho_entitlements(z.read(executable))
        return info, {'entitlements':sorted(entitlements), 'privacy':dict(sorted(privacy.items()))}

def download(asset, path, repo):
    url = asset['browser_download_url']
    if not url.lower().startswith(f'https://github.com/itzzace/{repo}/releases/download/'):
        raise ValueError('Asset URL outside upstream project')
    sha = hashlib.sha256(); size=0
    with request(url) as response, path.open('wb') as f:
        while block := response.read(1024*1024):
            size += len(block)
            if size > 2*1024**3: raise ValueError('IPA exceeds 2 GiB')
            sha.update(block); f.write(block)
    digest = sha.hexdigest()
    if size != asset['size']: raise ValueError('Asset size mismatch')
    if asset.get('digest') and asset['digest'] != 'sha256:'+digest: raise ValueError('Asset digest mismatch')
    return digest, size

def generate(base_url):
    apps, news = [], []
    for name, repo, bundle, pattern in PROJECTS:
        release = api_json(f'https://api.github.com/repos/itzzace/{repo}/releases/latest')
        if release['draft'] or release['prerelease']: raise ValueError('Expected a stable release')
        asset = select_asset(release['assets'], pattern)
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)/'app.ipa'
            digest,size = download(asset,path,repo)
            info, permissions = inspect_ipa(path,bundle)
        tag = release['tag_name']; published=release['published_at']
        version = {'version':str(info['CFBundleShortVersionString']), 'buildVersion':str(info['CFBundleVersion']), 'marketingVersion':tag, 'date':published, 'localizedDescription':f'{name} {tag}. See upstream release: {release["html_url"]}', 'downloadURL':asset['browser_download_url'], 'size':size, 'sha256':digest}
        if info.get('MinimumOSVersion'): version['minOSVersion']=str(info['MinimumOSVersion'])
        apps.append({'name':name,'bundleIdentifier':bundle,'developerName':'itzzace','subtitle':'YouTube' if repo=='ytkace' else 'YouTube Music','localizedDescription':f'Unofficial catalogue entry linking directly to the original {name} release.','iconURL':f'{base_url}/icons/{repo}.png','tintColor':'#E02737','category':'entertainment','versions':[version],'appPermissions':permissions})
        news.append({'title':f'{name} {tag}', 'identifier':f'{repo}-{tag}-{digest[:12]}','caption':'New upstream release. If Update is unavailable, check the internal app version/build.','date':published,'notify':True,'url':release['html_url'],'appID':bundle})
        print(f'{name}: {tag}, app {version["version"]} ({version["buildVersion"]}), {size} bytes',flush=True)
    validate(apps)
    return {'name':'ACE Source (unofficial)','subtitle':'YTKACE + YTMACE','description':'Personal catalogue; links to original itzzace GitHub release assets, without repackaging.','iconURL':f'{base_url}/icons/ytkace.png','tintColor':'#E02737','nsfw':False,'apps':apps,'news':news}

def validate(apps):
    ids = [a['bundleIdentifier'] for a in apps]
    if len(ids)!=2 or set(ids)!={p[2] for p in PROJECTS}: raise ValueError('Missing or duplicate bundle identifier')
    for a in apps:
        v=a['versions'][0]
        if not all(v.get(k) for k in ('version','buildVersion','date','downloadURL','size')): raise ValueError('Incomplete version')
        if 'appPermissions' not in a: raise ValueError('Missing permissions')

def write_icons():
    # Independent catalogue artwork, not copies of official icons.
    def chunk(kind, data):
        return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data)&0xffffffff)
    folder=ROOT/'icons'; folder.mkdir(exist_ok=True)
    for name in ('ytkace','ytmace'):
        rows=[]
        for y in range(128):
            row=bytearray([0])
            for x in range(128):
                d=(x-64)**2+(y-64)**2
                play=45<=x<=85 and abs(y-64)<= (85-x)*0.65
                ring=name=='ytmace' and 32**2<=d<=36**2
                row.extend((255,255,255) if play or ring else (208,31,49))
            rows.append(row)
        png=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',128,128,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b''.join(rows)))+chunk(b'IEND',b'')
        (folder/(name+'.png')).write_bytes(png)

def main():
    repo=os.environ.get('GITHUB_REPOSITORY','')
    branch=os.environ.get('GITHUB_REF_NAME','main')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo): raise SystemExit('Set GITHUB_REPOSITORY=owner/repo')
    if branch!='main': raise SystemExit('Run on main')
    result=generate(f'https://raw.githubusercontent.com/{repo}/main')
    write_icons()
    temp=ROOT/'apps.json.tmp'
    temp.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    temp.replace(ROOT/'apps.json')

if __name__=='__main__': main()
