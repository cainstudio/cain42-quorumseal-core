import sys, threading

def together(work, n=8):
    old = sys.getswitchinterval(); sys.setswitchinterval(1e-6); go = threading.Barrier(n)
    def run(): go.wait(); work()
    try:
        ts = [threading.Thread(target=run) for _ in range(n)]; [t.start() for t in ts]; [t.join() for t in ts]
    finally: sys.setswitchinterval(old)

def test_parallel_appends_keep_the_chain():
    from quorumseal.engine import AuditLog
    log = AuditLog(); together(lambda: [log.append({'n': i}) for i in range(100)])
    assert log.verify()['integrity'] == 'ok' and len(log.entries) == 800
