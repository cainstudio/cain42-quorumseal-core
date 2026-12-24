from __future__ import annotations
import json, uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
from .engine import finalize, AuditLog

def serve(host='127.0.0.1', port=38404):
    decisions={}; audit=AuditLog()
    class H(BaseHTTPRequestHandler):
        def _json(self, code,obj):
            b=json.dumps(obj,ensure_ascii=False).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
        def _body(self): n=int(self.headers.get('Content-Length','0')); return json.loads(self.rfile.read(n) or b'{}')
        def do_GET(self):
            p=urlparse(self.path).path
            if p in ('/health','/v1/health'): return self._json(200,{'ok':True,'service':'quorumseal-core','version':'0.3.0'})
            if p=='/v1/audit/verify': return self._json(200,audit.verify())
            return self._json(404,{'error':'not found'})
        def do_POST(self):
            p=urlparse(self.path).path
            try: body=self._body()
            except Exception: return self._json(400,{'error':'invalid json'})
            if p=='/v1/decisions':
                did='dec_'+uuid.uuid4().hex[:16]
                decisions[did]={'decision_id':did,'threshold':float(body.get('escalation_threshold',0.3)),'votes':[],'subject':body.get('subject')}
                audit.append({'action':'create','decision_id':did})
                return self._json(200, decisions[did])
            parts=p.strip('/').split('/')
            if len(parts)==4 and parts[0]=='v1' and parts[1]=='decisions' and parts[3]=='votes':
                did=parts[2]; d=decisions.get(did)
                if not d: return self._json(404,{'error':'not found'})
                d['votes'].append(body); audit.append({'action':'vote','decision_id':did,'vote':body.get('vote')})
                return self._json(200,{'ok':True,'decision_id':did,'count':len(d['votes'])})
            if len(parts)==4 and parts[0]=='v1' and parts[1]=='decisions' and parts[3]=='finalize':
                did=parts[2]; d=decisions.get(did)
                if not d: return self._json(404,{'error':'not found'})
                res=finalize(d['votes'], threshold=d['threshold'], decision_id=did)
                audit.append({'action':'finalize','decision_id':did,'status':res.status})
                out=res.to_dict()
                if body.get('format')=='siem': return self._json(200, {'event_type':'quorumseal.finalize','decision_id':did,'status':out.get('status'),'votes_for':out.get('votes_for'),'votes_against':out.get('votes_against')})
                return self._json(200,out)
            return self._json(404,{'error':'not found'})
        def log_message(self, fmt,*args): pass
    HTTPServer((host,port),H).serve_forever()
