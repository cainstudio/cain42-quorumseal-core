from __future__ import annotations
import copy, hashlib, hmac, json, math, os, threading, time, unicodedata, uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

def _canon(o): return json.dumps(o, sort_keys=True, separators=(',',':'), allow_nan=False).encode()

@dataclass
class DecisionResult:
    decision_id: str
    status: str
    votes_for: float
    votes_against: float
    dissent_ratio: float
    threshold: float
    votes: List[Dict[str,Any]]

    def to_dict(self):
        return {"decision_id":self.decision_id,"status":self.status,"votes_for":self.votes_for,"votes_against":self.votes_against,
                "dissent_ratio":self.dissent_ratio,"threshold":self.threshold,"votes":self.votes,"product":"quorumseal-core"}


def _name(x) -> str:
    """One person, one vote: spelling variants are the same voter. '' if not plain ASCII."""
    if not isinstance(x,str): return ''
    n=' '.join(''.join(c for c in unicodedata.normalize('NFKC',x) if unicodedata.category(c) not in ('Cf','Cc')).split()).casefold()
    return n if n.isascii() else ''

def _num(x, what, lo, hi=math.inf):
    if isinstance(x,bool) or not isinstance(x,(int,float)) or not lo<=x<=hi or x==math.inf: raise ValueError(f'{what} must be a number from {lo} to {hi}')
    return float(x)

def finalize(votes: List[Dict[str,Any]], *, threshold: float=0.3, decision_id: Optional[str]=None, voters: Optional[Dict[str,float]]=None, min_voters: int=1) -> DecisionResult:
    """Count votes {"voter_id", "vote": "for"/"against", "weight"}. An invalid or repeated vote is an error, not skipped.

    voters: registered voter -> weight. Pass it: without it anyone can appear in `votes` with any weight, and the result is
    only as good as whoever built the list. This function does not authenticate voters."""
    if not isinstance(votes, list) or not votes: raise ValueError('votes required')
    threshold=_num(threshold,'threshold',0,1)
    if type(min_voters) is not int or min_voters<1: raise ValueError('min_voters must be a whole number, 1 or more')
    known=None if voters is None else {_name(k):_num(w,'weight',0) for k,w in voters.items()}
    if known is not None and ('' in known or len(known)!=len(voters)): raise ValueError('voter names must be distinct plain ASCII')
    seen=set(); vf=va=0.0
    for v in votes:
        who=_name(v.get('voter_id')) if isinstance(v,dict) else ''
        if not who: raise ValueError('every vote needs a voter_id in plain ASCII')
        if who in seen: raise ValueError(f'{who} voted more than once')
        if known is not None and who not in known: raise ValueError(f'{who} is not a registered voter')
        seen.add(who); weight=known[who] if known is not None else _num(v.get('weight',1.0),'weight',0)
        choice=v.get('vote'); choice=choice.lower() if isinstance(choice,str) else choice
        if choice=='for': vf+=weight
        elif choice=='against': va+=weight
        else: raise ValueError('vote must be "for" or "against"')
    total = vf+va
    if not math.isfinite(total): raise ValueError('weights are too large')
    dissent = (va/total) if total else 0.0
    if total == 0 or len(seen) < min_voters:
        status='rejected'
    elif dissent >= float(threshold):
        status='escalated'
    elif vf > va:
        status='passed'
    else:
        status='rejected'
    did = decision_id or ('dec_'+uuid.uuid4().hex[:16])
    return DecisionResult(did,status,float(vf),float(va),float(dissent),float(threshold),copy.deepcopy(votes))

class AuditLog:
    """Hash-chained log. `key` (yours, 16 bytes or more) lets verify_audit check a copy; compare `prev` with a head kept
    elsewhere to notice a log that was cut short."""
    def __init__(self, key: Optional[bytes]=None):
        if key is not None and (not isinstance(key,bytes) or len(key)<16): raise ValueError('key must be at least 16 bytes')
        self._key=key or os.urandom(32)
        self.entries: List[Dict[str,Any]] = []
        self.prev = '0'*64; self._lock = threading.Lock()
    def append(self, event: Dict[str,Any]) -> Dict[str,Any]:
        with self._lock:
            entry = {"seq":len(self.entries)+1, "ts":time.time(), "event":copy.deepcopy(event), "prev":self.prev}
            entry['hash']=_mac(self._key,entry)
            self.prev=entry['hash']
            self.entries.append(entry)
        return copy.deepcopy(entry)
    def verify(self, expected_head: Optional[str]=None) -> Dict[str,Any]:
        return verify_audit(self.entries, key=self._key, expected_head=expected_head or self.prev)

def _mac(key, body): return hmac.new(key,_canon(body),hashlib.sha256).hexdigest()

def verify_audit(entries: List[Dict[str,Any]], *, key: Optional[bytes]=None, expected_head: Optional[str]=None) -> Dict[str,Any]:
    """Without the key nothing can be confirmed, because anyone could have built the list: the result is 'broken'."""
    prev='0'*64; n=len(entries)
    for i,e in enumerate(entries):
        body={k:v for k,v in e.items() if k!='hash'}
        if not key or body.get('prev')!=prev or body.get('seq')!=i+1 or not hmac.compare_digest(_mac(key,body),str(e.get('hash'))):
            return {"integrity":"broken","verified":i,"failed":n-i}
        prev=e['hash']
    if expected_head is not None and prev!=expected_head: return {"integrity":"broken","verified":n,"failed":0,"reason":"cut short or replaced"}
    return {"integrity":"ok","verified":n,"failed":0,"head":prev}
