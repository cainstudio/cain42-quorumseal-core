import hashlib, json, pytest
from quorumseal.engine import finalize, AuditLog, verify_audit
V = lambda who, vote='for', **k: {'voter_id':who,'vote':vote,**k}

@pytest.mark.parametrize('votes', [[V('a'),V('a')], [V('a'),V(' A ')], [V('a'),V('\uff41')], [V('a'),V('a\u200b')], [V('\u0430dmin')], [{'vote':'for'}], ['x'],
    [V('a','maybe')], [V('a',weight=-5)], [V('a',weight=float('inf'))], [V('a',weight=float('nan'))], [V('a',weight='5')], [V('a',weight=1e308),V('b',weight=1e308)]])
def test_invalid_votes_stop_the_count(votes):
    with pytest.raises(ValueError): finalize(votes)

def test_registered_voters_and_their_weights():
    r = finalize([V('a',weight=999),V('b','against')], voters={'a':1,'b':3}, threshold=1); assert (r.votes_for,r.votes_against,r.status) == (1,3,'rejected')
    with pytest.raises(ValueError): finalize([V('mallory')], voters={'a':1})
    assert finalize([V('a')], voters={'a':1,'b':1}, min_voters=2).status == 'rejected'

@pytest.mark.parametrize('t', [float('nan'), True, '0.3', 2])
def test_unusable_threshold(t):
    with pytest.raises(ValueError): finalize([V('a')], threshold=t)

def test_log_needs_its_key_and_shows_cuts():
    k = b'k'*16; log = AuditLog(k); [log.append({'n':i}) for i in range(3)]; head = log.prev
    assert verify_audit(log.entries, key=k, expected_head=head)['integrity'] == 'ok'
    assert verify_audit(log.entries)['integrity'] == 'broken' and verify_audit(log.entries[:2], key=k, expected_head=head)['integrity'] == 'broken'
    log.entries.pop(); assert log.verify()['integrity'] == 'broken'
