#!/usr/bin/env python3
# v3excl.py HOST EXPORT AREA... [--udp] [--nfsport N] [--mntport N]
#     [--wait SECS] [--restart CMD]
# The SETATTR after an NFSv3 EXCLUSIVE CREATE (RFC 1813 3.3.8), sent by
# hand so that who sends it, and when, is ours to choose; a client's
# open(O_EXCL) always sends its own at once, as the creator.  AUTH_SYS
# from a reserved port, so run as root.  Each AREA is a directory below
# the export; an area whose name has "or-" in it is expected to have
# OWNER_RIGHTS@ (read_acl only) inherited by its files, any other is the
# control.  Prints one line per step and "v3excl: N mismatches" last;
# exits 1 if any step went other than expected.
import os, random, socket, struct, subprocess, sys, time

M1, M2, PROJ = 2001, 2002, 3000
OK, PERM, EXIST, ACCES = 0, 1, 17, 13

def p32(v): return struct.pack('>I', v & 0xffffffff)
def popaque(b): return p32(len(b)) + b + b'\0' * (-len(b) % 4)

class U:
    def __init__(s, b): s.b, s.i = b, 0
    def u32(s):
        v, = struct.unpack_from('>I', s.b, s.i); s.i += 4; return v
    def u64(s):
        v, = struct.unpack_from('>Q', s.b, s.i); s.i += 8; return v
    def opaque(s, n=None):
        if n is None: n = s.u32()
        v = s.b[s.i:s.i + n]; s.i += n + (-n % 4); return v

class RPC:
    def __init__(s, host, port, udp):
        s.host, s.port, s.udp = host, port, udp
        s.connect()
    def connect(s):
        for lp in range(1023, 600, -1):
            so = socket.socket(socket.AF_INET,
                socket.SOCK_DGRAM if s.udp else socket.SOCK_STREAM)
            try:
                so.bind(('', lp)); break
            except OSError:
                so.close()
        so.settimeout(20)
        so.connect((s.host, s.port))
        s.so = so
    def call(s, prog, vers, proc, args, uid=0, gids=()):
        xid = random.getrandbits(32)
        mach = b'v3excl'
        cred = p32(0) + popaque(mach) + p32(uid) + p32(gids[0] if gids else uid)
        cred += p32(len(gids)) + b''.join(p32(g) for g in gids)
        msg = p32(xid) + p32(0) + p32(2) + p32(prog) + p32(vers) + p32(proc)
        msg += p32(1) + popaque(cred) + p32(0) + p32(0) + args
        for _ in range(5):
            try:
                if s.udp:
                    s.so.send(msg); r = s.so.recv(65536)
                else:
                    s.so.sendall(p32(0x80000000 | len(msg)) + msg)
                    r = b''
                    while True:
                        h = s.recvn(4); n, = struct.unpack('>I', h)
                        r += s.recvn(n & 0x7fffffff)
                        if n & 0x80000000: break
                u = U(r)
                if u.u32() != xid: continue
                break
            except socket.timeout:
                if not s.udp: raise
        else:
            raise RuntimeError('no reply')
        assert u.u32() == 1                      # REPLY
        if u.u32() != 0: raise RuntimeError('rpc denied')
        u.u32(); u.opaque()                      # verf
        st = u.u32()
        if st != 0: raise RuntimeError('accept_stat %d' % st)
        return u
    def recvn(s, n):
        b = b''
        while len(b) < n:
            c = s.so.recv(n - len(b))
            if not c: raise RuntimeError('eof')
            b += c
        return b

def skip_fattr(u):
    u.i += 84
def skip_postop(u):
    if u.u32(): skip_fattr(u)
def skip_wcc(u):
    if u.u32(): u.i += 24
    skip_postop(u)
def fattr_mode(u):
    u.u32(); mode = u.u32(); u.u32(); uid = u.u32(); u.i += 84 - 16
    return mode, uid

class NFS3:
    def __init__(s, rpc): s.r = rpc
    def lookup(s, dfh, name, uid=0):
        u = s.r.call(100003, 3, 3, popaque(dfh) + popaque(name.encode()), uid)
        st = u.u32()
        return (st, u.opaque() if st == 0 else None)
    def getattr(s, fh):
        u = s.r.call(100003, 3, 1, popaque(fh))
        st = u.u32()
        return fattr_mode(u) if st == 0 else (None, None)
    def create_excl(s, dfh, name, verf, uid):
        a = popaque(dfh) + popaque(name.encode()) + p32(2) + verf
        u = s.r.call(100003, 3, 8, a, uid, (uid, PROJ))
        st = u.u32(); fh = None
        if st == 0:
            if u.u32(): fh = u.opaque()
        return st, fh
    def setattr(s, fh, uid, mode=None, times=False):
        a = popaque(fh)
        a += (p32(1) + p32(mode)) if mode is not None else p32(0)
        a += p32(0) + p32(0) + p32(0)            # uid gid size
        a += (p32(1) + p32(1)) if times else (p32(0) + p32(0))  # SERVER_TIME
        a += p32(0)                              # no guard
        u = s.r.call(100003, 3, 2, a, uid, (uid, PROJ))
        return u.u32()
    def remove(s, dfh, name):
        s.r.call(100003, 3, 12, popaque(dfh) + popaque(name.encode()))

def mount(host, port, udp, path):
    r = RPC(host, port, udp)
    u = r.call(100005, 3, 1, popaque(path.encode()))
    st = u.u32()
    if st != 0: raise RuntimeError('MNT %s: %d' % (path, st))
    return u.opaque()

def main():
    a = sys.argv[1:]
    opt = {'--udp': False, '--nfsport': '2049', '--mntport': '4046',
           '--wait': '70', '--restart': ''}
    pos = []
    while a:
        x = a.pop(0)
        if x == '--udp': opt[x] = True
        elif x in opt: opt[x] = a.pop(0)
        else: pos.append(x)
    host, export, areas = pos[0], pos[1], pos[2:]
    udp = opt['--udp']
    root = mount(host, int(opt['--mntport']), udp, export)
    n = NFS3(RPC(host, int(opt['--nfsport']), udp))
    bad = [0]
    tag = '%x' % random.getrandbits(24)

    def chk(area, what, got, want):
        ok = got == want
        if not ok: bad[0] += 1
        print('%-14s %-44s got %-3s want %-3s %s' % (area, what, got, want,
              'ok' if ok else 'MISMATCH'), flush=True)

    plan = []
    for area in areas:
        st, d = n.lookup(root, area)
        if st != 0: raise RuntimeError('lookup %s: %d' % (area, st))
        o = 'or-' in area
        den = PERM if o else OK
        def mk(name, d=d):
            v = os.urandom(8)
            st, fh = n.create_excl(d, name + '-' + tag, v, M1)
            if fh is None and st == 0:
                st, fh = n.lookup(d, name + '-' + tag)
            return st, fh, v
        # 1. The creator's first mode, then a second.
        st, fh, v = mk('x1')
        chk(area, 'create m1', st, OK)
        chk(area, 'mode 000 after create', '%o' % (n.getattr(fh)[0] & 0o7777), '0')
        chk(area, 'setattr m1 mode 644 (first)', n.setattr(fh, M1, 0o644, True), OK)
        chk(area, 'mode now', '%o' % (n.getattr(fh)[0] & 0o7777), '644')
        chk(area, 'setattr m1 mode 600 (second)', n.setattr(fh, M1, 0o600), den)
        # 2. Somebody else first: refused, and the creator keeps the turn.
        st, fh, v = mk('x2')
        chk(area, 'create m1', st, OK)
        chk(area, 'setattr m2 mode 666 (not the creator)', n.setattr(fh, M2, 0o666), PERM)
        chk(area, 'setattr m1 mode 640 (after m2)', n.setattr(fh, M1, 0o640), OK)
        chk(area, 'setattr m2 mode 666 again', n.setattr(fh, M2, 0o666), PERM)
        # 3. A setattr without the mode does not use the turn.
        st, fh, v = mk('x3')
        chk(area, 'setattr m1 times only', n.setattr(fh, M1, None, True), OK)
        chk(area, 'setattr m1 mode 644 after times', n.setattr(fh, M1, 0o644), OK)
        # 4. The same CREATE again (the verifier matches) gives no turn.
        st, fh, v = mk('x4')
        st2, _ = n.create_excl(d, 'x4-' + tag, v, M1)
        chk(area, 'create m1 again, same verifier', st2, OK)
        chk(area, 'setattr m1 mode 644, times', n.setattr(fh, M1, 0o644, True), OK)
        chk(area, 'setattr m1 mode 600 (second)', n.setattr(fh, M1, 0o600), den)
        st2, _ = n.create_excl(d, 'x4-' + tag, v, M1)
        chk(area, 'create m1 again after setattr', st2, EXIST)
        chk(area, 'setattr m1 mode 600 after that', n.setattr(fh, M1, 0o600), den)
        # 5. Out of time.
        st, fh, v = mk('x5')
        plan.append((area, fh, den))
        # 6. Lost with the server's restart.
        if opt['--restart']:
            st, fh, v = mk('x6')
            plan.append((area + ' restart', fh, den))
    if opt['--restart']:
        print('restarting the server: %s' % opt['--restart'], flush=True)
        # As the user that sudo(8) came from: its ssh knows the VM.
        c = ['sh', '-c', opt['--restart']]
        if os.environ.get('SUDO_USER'):
            c = ['sudo', '-H', '-u', os.environ['SUDO_USER']] + c
        subprocess.run(c, check=True)
        n = NFS3(RPC(host, int(opt['--nfsport']), udp))
        for area, fh, den in [p for p in plan if p[0].endswith('restart')]:
            chk(area, 'setattr m1 mode 644 after restart', n.setattr(fh, M1, 0o644), den)
    w = int(opt['--wait'])
    print('waiting %d s' % w, flush=True)
    time.sleep(w)
    for area, fh, den in [p for p in plan if not p[0].endswith('restart')]:
        chk(area, 'setattr m1 mode 644 out of time', n.setattr(fh, M1, 0o644), den)
    print('v3excl: %d mismatches' % bad[0])
    sys.exit(1 if bad[0] else 0)

main()
