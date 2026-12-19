from __future__ import annotations
import hashlib, json, time, uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

def _canon(o): return json.dumps(o, sort_keys=True, separators=(',',':')).encode()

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


def finalize(votes: List[Dict[str,Any]], *, threshold: float=0.3, decision_id: Optional[str]=None) -> DecisionResult:
    # vote: {"voter_id":..., "vote":"for"/"against", "weight":1.0}
    if not isinstance(votes, list) or not votes:
        raise ValueError('votes required')
    if not (0 <= float(threshold) <= 1):
        raise ValueError('threshold must be 0..1')
    vf = sum(float(v.get('weight',1.0)) for v in votes if str(v.get('vote')).lower()=='for')
    va = sum(float(v.get('weight',1.0)) for v in votes if str(v.get('vote')).lower()=='against')
    total = vf+va
    dissent = (va/total) if total else 0.0
    if total == 0:
        status='rejected'
    elif dissent >= float(threshold):
        status='escalated'
    elif vf > va:
        status='passed'
    else:
        status='rejected'
    did = decision_id or ('dec_'+uuid.uuid4().hex[:16])
    return DecisionResult(did,status,float(vf),float(va),float(dissent),float(threshold),votes)

# simple hash-chained audit log
class AuditLog:
    def __init__(self):
        self.entries: List[Dict[str,Any]] = []
        self.prev = '0'*64
    def append(self, event: Dict[str,Any]) -> Dict[str,Any]:
        entry = {"seq":len(self.entries)+1, "ts":time.time(), "event":event, "prev":self.prev}
        entry['hash']=hashlib.sha256(_canon(entry)).hexdigest()
        self.prev=entry['hash']
        self.entries.append(entry)
        return entry
    def verify(self) -> Dict[str,Any]:
        prev='0'*64
        for i,e in enumerate(self.entries):
            body={k:v for k,v in e.items() if k!='hash'}
            if body.get('prev')!=prev: return {"integrity":"broken","verified":i,"failed":len(self.entries)-i}
            h=hashlib.sha256(_canon(body)).hexdigest()
            if h!=e.get('hash'): return {"integrity":"broken","verified":i,"failed":len(self.entries)-i}
            prev=e['hash']
        return {"integrity":"ok","verified":len(self.entries),"failed":0}

def verify_audit(entries: List[Dict[str,Any]]) -> Dict[str,Any]:
    log=AuditLog(); log.entries=entries; log.prev = entries[-1]['hash'] if entries else '0'*64
    # reverify from scratch
    prev='0'*64
    for i,e in enumerate(entries):
        body={k:v for k,v in e.items() if k!='hash'}
        if body.get('prev')!=prev: return {"integrity":"broken","verified":i,"failed":len(entries)-i}
        h=hashlib.sha256(_canon(body)).hexdigest()
        if h!=e.get('hash'): return {"integrity":"broken","verified":i,"failed":len(entries)-i}
        prev=e['hash']
    return {"integrity":"ok","verified":len(entries),"failed":0}
