"""Run matched Study 3 pilot with Anthropic. Place beside study3.py and study3_core.py."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import urllib.request
import urllib.error
import study3 as s

URL = 'https://api.anthropic.com/v1/messages'
VERSION = '2026-10-21'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def ask(model, prompt, key):
    data = json.dumps(dict(model=model, max_tokens=256,
                           messages=[dict(role='user', content=prompt)])).encode()
    req = urllib.request.Request(URL, data, {'Content-Type':'application/json',
        'anthropic-version':VERSION, 'x-api-key':key})
    with urllib.request.build_opener(NoRedirect).open(req, timeout=90) as f:
        return json.load(f)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--model',default='claude-haiku-5-5')
    p.add_argument('--out',type=Path, default=Path('haiku_pilot'))
    p.add_argument('--max-calls',type=int, default=3,help='Cumulative request cap, default 3')
    p.add_argument('--full',action='store_true',help='50 scenarios, includes pilot cases. Use a new folder.')
    a=p.parse_args()
    jobs=s.plan([a.model],not a.full,False)
    if not 1 <= a.max_calls <= len(jobs):
        p.error(f'Choose a cap from 1 to {len(jobs)}')
    out=a.out
    out.mkdir(parents=True,exist_ok=True)
    settings=out/'settings.json'
    meta=dict(model=a.model,full=a.full,version=VERSION,mode='live',jobs=len(jobs),
              code=[hashlib.sha256(Path(x).read_bytes()).hexdigest()
                    for x in (__file__,s.__file__,s.g.__file__)])
    if settings.exists():
        if json.loads(settings.read_text())!=meta:
            p.error('Different configuration. Use a new --out folder.')
    elif any(out.iterdir()):
        p.error('Use an empty output folder.')
    else:
        settings.write_text(json.dumps(meta,indent=2))
    s.export(out/'plan.csv',[dict(job=i,case=c.key,condition=c.condition,
             repetition=r,prompt=c.prompt()) for i,(c,_,r,_) in enumerate(jobs)])
    rows=[]
    key=None
    try:
        for i,(c,model,rep,_) in enumerate(jobs):
            path=out/f'response_{i:03}.json'
            if path.exists():
                data=json.loads(path.read_text(encoding='utf8'))
                if data is None:
                    raise SystemExit(f'Unresolved request {i}. Check billing before restarting in a fresh folder.')
            elif i>=a.max_calls:
                break
            else:
                if not key:
                    key=(os.getenv('ANTHROPIC_API_KEY') or getpass.getpass('Anthropic API key (hidden): ')).strip()
                    if not key:
                        raise SystemExit('No API key entered.')
                with path.open('x') as f:
                    f.write('null')
                try:
                    data=ask(model,c.prompt(),key)
                except urllib.error.HTTPError as e:
                    if e.code in (400,401,403,404,429):
                        path.unlink()
                    raise SystemExit(f'HTTP {e.code}. Check API access, model, credits or rate limits.') from None
                tmp=path.with_suffix('.tmp')
                tmp.write_text(json.dumps(data),encoding='utf8')
                tmp.replace(path)
            choice=''.join(b['text'] for b in data['content'] if b['type']=='text').strip()
            for policy in s.POLICIES:
                rows.append(dict(mode='live',job=i,case=c.key,domain=c.domain,
                      condition=c.condition,model=model,repetition=rep,policy=policy,
                      **s.evaluate(c,choice,policy,s.ticket(c))))
            print(f'{i+1}/{len(jobs)}', 'invalid reply' if rows[-1]['invalid'] else choice,flush=True)
            if i==2 and all(r['invalid'] for r in rows):
                raise SystemExit('First three replies invalid. Inspect the response files before continuing.')
    finally:
        s.export(out/'decisions.csv',rows)
        s.export(out/'summary.csv',list(s.summarize(rows)))
        print(len(rows)//4,'responses,',len(rows),'decisions in',out,
              'COMPLETE' if len(rows)==4*len(jobs) else 'PARTIAL')


if __name__=='__main__':
    main()
