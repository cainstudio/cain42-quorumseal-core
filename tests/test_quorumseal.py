from quorumseal.engine import finalize, AuditLog, verify_audit


def test_pass():
    r=finalize([{"voter_id":"a","vote":"for","weight":1},{"voter_id":"b","vote":"for","weight":1},{"voter_id":"c","vote":"against","weight":1}], threshold=0.5)
    assert r.status=='passed'
    assert r.votes_for==2
    assert r.votes_against==1


def test_escalated_on_dissent():
    r=finalize([{"voter_id":"a","vote":"for","weight":1},{"voter_id":"b","vote":"against","weight":1}], threshold=0.3)
    assert r.status=='escalated'
    assert abs(r.dissent_ratio-0.5)<1e-9


def test_rejected():
    r=finalize([{"voter_id":"a","vote":"against","weight":2},{"voter_id":"b","vote":"for","weight":1}], threshold=0.8)
    assert r.status=='rejected'


def test_audit_log_verify():
    log=AuditLog()
    log.append({"action":"create"})
    log.append({"action":"vote"})
    v=log.verify()
    assert v['integrity']=='ok'
    assert v['verified']==2
    # tamper
    bad=list(log.entries)
    bad[0]['event']['action']='HACK'
    v2=verify_audit(bad)
    assert v2['integrity']=='broken'
