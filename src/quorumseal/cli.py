from __future__ import annotations
import argparse, json
from .engine import finalize

def main(argv=None):
    p=argparse.ArgumentParser(prog='quorumseal')
    sub=p.add_subparsers(dest='cmd',required=True)
    f=sub.add_parser('finalize'); f.add_argument('votes_file'); f.add_argument('--threshold',type=float,default=0.3)
    sv=sub.add_parser('serve'); sv.add_argument('--host',default='127.0.0.1'); sv.add_argument('--port',type=int,default=38404)
    a=p.parse_args(argv)
    if a.cmd=='serve':
        from .api import serve; serve(a.host,a.port); return 0
    votes=json.load(open(a.votes_file,encoding='utf-8'))
    if isinstance(votes,dict) and 'votes' in votes: votes=votes['votes']
    print(json.dumps(finalize(votes,threshold=a.threshold).to_dict(),indent=2))
    return 0
if __name__=='__main__': raise SystemExit(main())
