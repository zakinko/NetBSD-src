#!/usr/bin/env python3
"""What is left of draft-ietf-nfsv4-acls-update-06, and ACL_Choice: the
items of the NetBSD column of zakinko-doc's
netbsd-zfs/2026-12-09-draft06-rest/PLAN.md, by its numbers (C1, R1, ...)
and the draft's sections.

From pynfs's nfs4.1 directory, with "ssh netbsd" reaching the server:
    draft06.py POOL
POOL is a ZFS pool (as /tank) with the datasets x (aclmode=passthrough) and
d (discard) of in-vm.sh, both exported; d is set to aclmode=full for a
while here, and set back.  Every
line is a check; the exit status is the number that failed.
"""
import os, subprocess, sys
import nfs_ops, nfs4client, nfs4lib
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from rpc.security import AuthSys
from server41tests.environment import use_obj
op = nfs_ops.NFS4ops()

POOL = sys.argv[1].strip('/')
CHOICE = 94
XDACL = 95
stamp = b'%d' % os.getpid()
fails = 0

# Of the draft; see sys/fs/nfsv4/nfsv4_proto.h for where the numbers are.
ACE4_READ_EXT_ATTRS = 0x00200000
ACE4_WRITE_EXT_ATTRS = 0x00400000
ACE4_SACL_ACCESS = 0x00800000
ACE4_WRITE_RETENTION = 0x00000200
NFS4ERR_ACLST_POORFIT, NFS4ERR_ACLST_NOFIT = 10195, 10196
NFS4ERR_ACLST_TOOBIG, NFS4ERR_ACLFT_TOOBIG = 10197, 10198
ERR = {10195: 'NFS4ERR_ACLST_POORFIT', 10196: 'NFS4ERR_ACLST_NOFIT',
       10197: 'NFS4ERR_ACLST_TOOBIG', 10198: 'NFS4ERR_ACLFT_TOOBIG'}
# pynfs refuses a status it has no name for.
import xdrdef.nfs4_pack
xdrdef.nfs4_pack.NFS4Unpacker.unpack_nfsstat4 = lambda self: self.unpack_int()
BN = dict(SEPFWX=1, MBCA=7, SMJUST3=8, SMOLD=9, SMFULL=10, AUTHWHO=12,
          INHFULL=14, RVINV=16, OTHWHO=17, SVTX=18, SVTXOLD=19, CRWHO=20,
          ORIGHTSWHO=21)

# fattr4_ACL_Choice, 5.9.1, as (bits, [(offset, length)], pool).
def unpack_choice(self):
    n = self.unpack_uint()
    bits = [self.unpack_uint() for i in range(n)]
    n = self.unpack_uint()
    items = [(self.unpack_uint(), self.unpack_uint()) for i in range(n)]
    pool = self.unpack_opaque()
    return (bits, items, pool)
def pack_choice(self, v):
    bits, items, pool = v
    self.pack_uint(len(bits))
    for b in bits:
        self.pack_uint(b)
    self.pack_uint(len(items))
    for o, l in items:
        self.pack_uint(o)
        self.pack_uint(l)
    self.pack_opaque(pool)
nfs4lib.FancyNFS4Unpacker.unpack_acl_choice = unpack_choice
nfs4lib.FancyNFS4Packer.pack_acl_choice = pack_choice
def numbers(choice, xdacl):
    for n in list(nfs4lib.bitnum2unpacker):
        if n > 76:
            del nfs4lib.bitnum2unpacker[n]
            del nfs4lib.bitnum2packer[n]
    nfs4lib.bitnum2unpacker[choice] = 'unpack_acl_choice'
    nfs4lib.bitnum2packer[choice] = 'pack_acl_choice'
    nfs4lib.bitnum2unpacker[xdacl] = 'unpack_fattr4_dacl'
    nfs4lib.bitnum2packer[xdacl] = 'pack_fattr4_dacl'
numbers(CHOICE, XDACL)

def name(st):
    if isinstance(st, bool):
        return str(st)
    if isinstance(st, int):
        return ERR.get(st, nfsstat4.get(st, st))
    return st
def t(what, got, want):
    global fails
    # A list of statuses is any of them; any other list is the one value.
    if not isinstance(want, list) or not want or \
       not all(isinstance(w, int) and not isinstance(w, bool) for w in want) \
       or isinstance(got, list):
        want = [want]
    ok = got in want
    print('%s %s: got %s, want %s' % ('ok    ' if ok else 'FAILED', what,
          name(got), [name(w) for w in want]))
    sys.stdout.flush()
    fails += not ok

def srv(cmd):
    r = subprocess.run(['ssh', 'netbsd', cmd], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()
def sysctl(k, v):
    rc, out = srv('sysctl -w %s=%s' % (k, v))
    if rc != 0:
        print('FAILED sysctl %s=%s: %s' % (k, v, out))

def session(tag, uid, gid, gids):
    c = nfs4client.NFS4Client(b'127.0.0.1', 2049, 1)
    c.set_cred(AuthSys().init_cred(uid=uid, gid=gid, name=b'x', gids=gids))
    return c.new_client_session(b'd6-' + tag + stamp)
root = session(b'root', 0, 0, [])
m1 = session(b'm1', 2001, 100, [3000])
m2 = session(b'm2', 2002, 100, [3000])
ZERO = stateid4(0, b'\0' * 12)
# RFC 8881 s18.16.3: pynfs answers no recall, so none are taken.
WANT_NO_DELEG = 0x0400

ALLOW, DENY = ACE4_ACCESS_ALLOWED_ACE_TYPE, ACE4_ACCESS_DENIED_ACE_TYPE
AUDIT = ACE4_SYSTEM_AUDIT_ACE_TYPE
FD = ACE4_FILE_INHERIT_ACE | ACE4_DIRECTORY_INHERIT_ACE
IO = ACE4_INHERIT_ONLY_ACE
RD = ACE4_READ_DATA | ACE4_READ_ATTRIBUTES | ACE4_READ_ACL | ACE4_SYNCHRONIZE
RW = RD | ACE4_WRITE_DATA | ACE4_APPEND_DATA
ALL = RW | ACE4_EXECUTE | ACE4_WRITE_ATTRIBUTES | ACE4_WRITE_ACL | \
    ACE4_DELETE_CHILD | ACE4_DELETE
def ace(who, mask=RD, flag=0, typ=ALLOW):
    return nfsace4(typ, flag, mask, who)
def show(l):
    if not isinstance(l, list):
        return name(l)
    return '[' + ' '.join('%s:%x:%x%s' % (e.who.decode(), e.flag,
        e.access_mask, '/D' if e.type == DENY else '') for e in l) + ']'
OPEN_EVERY = [ace(b'OWNER@', ALL), ace(b'EVERYONE@', ALL)]

def path(*p):
    return [POOL.encode()] + [x if isinstance(x, bytes) else x.encode()
                              for x in p]
def fh_of(p, s=None):
    r = (s or root).compound(use_obj(p) + [op.getfh()])
    return r.resarray[-1].object if r.status == NFS4_OK else None
def mkdir(p, mode=0o777, s=None):
    s = s or root
    r = s.compound(use_obj(p[:-1]) + [op.create(createtype4(NF4DIR),
        p[-1], {FATTR4_MODE: mode} if mode is not None else {}),
        op.getfh()])
    return r.resarray[-1].object if r.status == NFS4_OK else r.status
def mkfile(p, mode=0o666, s=None, data=b''):
    s = s or root
    attrs = {FATTR4_MODE: mode} if mode is not None else {}
    r = s.compound(use_obj(p[:-1]) + [op.open(0,
        OPEN4_SHARE_ACCESS_BOTH | WANT_NO_DELEG, OPEN4_SHARE_DENY_NONE,
        open_owner4(0, b'd6' + stamp),
        openflag4(OPEN4_CREATE, createhow4(GUARDED4, attrs)),
        open_claim4(CLAIM_NULL, p[-1])), op.getfh()])
    if r.status != NFS4_OK:
        return r.status
    fh = r.resarray[-1].object
    sid = r.resarray[-2].stateid
    if data:
        s.compound([op.putfh(fh), op.write(sid, 0, FILE_SYNC4, data)])
    s.compound([op.putfh(fh), op.close(0, sid)])
    return fh
def getattrs(s, fh, attrs):
    r = s.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap(attrs))])
    if r.status != NFS4_OK:
        return r.status
    return r.resarray[-1].obj_attributes
def get(s, fh, attr):
    v = getattrs(s, fh, [attr])
    if not isinstance(v, dict):
        return v
    v = v.get(attr)
    if v is None or attr in (FATTR4_ACL, CHOICE):
        return v
    return v.na41_aces
def put(s, fh, attrs):
    return s.compound([op.putfh(fh), op.setattr(ZERO, attrs)]).status
def setacl(s, fh, aces):
    return put(s, fh, {FATTR4_ACL: aces})
def setx(fh, aces, flag=0):
    st = put(root, fh, {XDACL: nfsacl41(flag, aces)})
    if st != NFS4_OK:
        t('set the ACL through the xdacl', st, NFS4_OK)
def truth(fh):
    return get(root, fh, XDACL)
def mode(fh):
    return getattrs(root, fh, [FATTR4_MODE])[FATTR4_MODE]
def chmod(fh, m, s=None):
    return put(s or root, fh, {FATTR4_MODE: m})
def remove(s, p):
    return s.compound(use_obj(p[:-1]) + [op.remove(p[-1])]).status
def supported(fh):
    return getattrs(root, fh, [FATTR4_SUPPORTED_ATTRS])[FATTR4_SUPPORTED_ATTRS]
def hasbit(bm, n):
    return (bm >> n) & 1 if isinstance(bm, int) else \
        (len(bm) > n // 32 and (bm[n // 32] >> (n % 32)) & 1)

base = path('x', 'd6-%s' % stamp.decode())
def aclmode(m):
    rc, out = srv('LD_LIBRARY_PATH=/lib zfs set aclmode=%s %s/d' % (m, POOL))
    if rc != 0:
        print('FAILED zfs set aclmode=%s: %s' % (m, out))
srv('sysctl -w vfs.nfsv4.xdacl=1; sysctl -w vfs.generic.acl_nfs4_extwho=0')
B = mkdir(base)
t('a directory to work in', isinstance(B, bytes), True)
if not isinstance(B, bytes):
    print('failures: 1'); sys.exit(1)
setx(B, OPEN_EVERY)

print('=== C1: ACL_Choice (5.9, 12)')
F = mkfile(base + [b'c1'])
sysctl('vfs.nfsv4.acl_choice', 0)
t('off: not in supported_attrs', hasbit(supported(F), CHOICE), 0)
t('off: GETATTR leaves it out', get(root, F, CHOICE), None)
t('off: SETATTR is of an attribute not known',
  put(root, F, {CHOICE: ([0], [], b'')}), NFS4ERR_ATTRNOTSUPP)
sysctl('vfs.nfsv4.acl_choice', 1)
t('on: in supported_attrs', hasbit(supported(F), CHOICE), 1)
v = get(root, F, CHOICE)
t('on: GETATTR returns it', v is not None, True)
import struct
def words(pool, item):
    o, l = item
    return list(struct.unpack('>%dI' % (l // 4), pool[o:o + l]))
if v is not None:
    bits, items, pool = v
    b = bits[0] if bits else 0
    print('       aca_bits %#x items %s pool %d bytes' % (b, items, len(pool)))
    for k, want in (('SEPFWX', 1), ('INHFULL', 1), ('ORIGHTSWHO', 1),
                    ('CRWHO', 1), ('SVTX', 1), ('SVTXOLD', 0), ('SMOLD', 1),
                    ('SMJUST3', 0), ('SMFULL', 0), ('AUTHWHO', 0),
                    ('OTHWHO', 0), ('MBCA', 0), ('RVINV', 0)):
        t('aca_bits %s on aclmode=passthrough' % k, (b >> BN[k]) & 1, want)
    t('six data items', len(items), 6)
    if len(items) == 6:
        inf = words(pool, items[0])
        t('INFMB is an ace4maskinfo (8 words)', len(inf), 8)
        if len(inf) == 8:
            t('INFMB acmi_defown', inf[7], ACE4_READ_ACL | ACE4_WRITE_ACL)
            t('INFMB acmi_defall',
              inf[6], ACE4_READ_ATTRIBUTES | ACE4_READ_ACL |
              ACE4_SYNCHRONIZE | ACE4_DELETE)
            t('INFMB acms_needed', inf[2],
              ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_EXECUTE)
            t('INFMB acmi_ofo takes the new mask bits',
              inf[3] & (ACE4_READ_EXT_ATTRS | ACE4_WRITE_EXT_ATTRS |
                        ACE4_SACL_ACCESS),
              ACE4_READ_EXT_ATTRS | ACE4_WRITE_EXT_ATTRS | ACE4_SACL_ACCESS)
        t('ODDMB not returned', items[1], (0, 0))
        t('STOREUA not returned', items[2], (0, 0))
        t('TSUPP ALLOW and DENY', words(pool, items[3]), [[3]])
        t('WINSA A4A_WINPOB, A4PT_ATEND', words(pool, items[4]), [[3, 0]])
        t('ASLIM', words(pool, items[5]),
          [[124, 124, 2 + 254 * 36, 0, 0, 0, 124, 124, 2 + 254 * 36, 0]])
    t('SETATTR of a read-only attribute', put(root, F, {CHOICE: v}),
      NFS4ERR_INVAL)
    r = root.compound([op.putfh(F), op.verify({CHOICE: v})])
    t('VERIFY with its own value', r.status, NFS4_OK)
    r = root.compound([op.putfh(F), op.nverify({CHOICE: v})])
    t('NVERIFY with its own value', r.status, NFS4ERR_SAME)
for m, k in (('discard', 'SMJUST3'), ('full', 'SMFULL')):
    aclmode(m)
    v = get(root, fh_of(path('d')), CHOICE)
    t('aca_bits %s on aclmode=%s' % (k, m), v and (v[0][0] >> BN[k]) & 1, 1)
aclmode('discard')
sysctl('vfs.zfs.acl_delete_old', 1)
v = get(root, F, CHOICE)
t('aca_bits SVTXOLD with vfs.zfs.acl_delete_old=1',
  v and ((v[0][0] >> BN['SVTXOLD']) & 1, (v[0][0] >> BN['SVTX']) & 1), (1, 0))
t('INFMB defall without DELETE then', v and words(v[2], v[1][0])[6],
  ACE4_READ_ATTRIBUTES | ACE4_READ_ACL | ACE4_SYNCHRONIZE)
sysctl('vfs.zfs.acl_delete_old', 0)
# Another number, before the xdacl's: both come, in the order of numbers.
sysctl('vfs.nfsv4.acl_choice_attr', 93)
numbers(93, XDACL)
v = getattrs(root, F, [93, XDACL])
t('as 93, with the xdacl after it', isinstance(v, dict) and
  sorted(v) == [93, XDACL], True)
sysctl('vfs.nfsv4.acl_choice_attr', 94)
numbers(CHOICE, XDACL)
v = get(root, fh_of(path('d')), CHOICE)
t('on another file system as well', v is not None, True)

print('=== C2: the errors of 5.3, only with ACL_Choice')
def many(n):
    return [ace(b'%d' % (5000 + i)) for i in range(n)]
for on in (0, 1):
    sysctl('vfs.nfsv4.acl_choice', on)
    F = mkfile(base + [b'c2-%d' % on])
    t('choice=%d: 255 ACEs' % on, setacl(root, F, many(255)),
      NFS4ERR_ACLST_TOOBIG if on else NFS4ERR_ATTRNOTSUPP)
    t('choice=%d: 200 ACEs (past the 124 of 12.4)' % on,
      setacl(root, F, many(200)), NFS4ERR_ACLST_NOFIT if on else NFS4ERR_NOSPC)
    # 124 shown, and an OWNER_RIGHTS@ kept: 125, which chmod could not split.
    setx(F, [ace(b'OWNER_RIGHTS@', ACE4_READ_ACL)] + OPEN_EVERY)
    t('choice=%d: 124 ACEs and a kept OWNER_RIGHTS@' % on,
      setacl(root, F, many(124)), NFS4ERR_ACLST_POORFIT if on else NFS4ERR_NOSPC)
    t('choice=%d: 124 ACEs through the xdacl' % on,
      put(root, F, {XDACL: nfsacl41(0, many(124))}), NFS4_OK)
    t('choice=%d: 255 in a sacl' % on, put(root, F, {FATTR4_SACL:
      nfsacl41(0, [ace(b'EVERYONE@', RD, 0, AUDIT)] * 255)}),
      NFS4ERR_ACLST_TOOBIG if on else NFS4ERR_ATTRNOTSUPP)
sysctl('vfs.nfsv4.acl_choice', 0)

print('=== R1: an ACL of no ACEs takes the ACL away (5.2)')
for attr in (FATTR4_ACL, FATTR4_DACL, XDACL):
    F = mkfile(base + [b'r1-%d' % attr], 0o640)
    setx(F, [ace(b'OWNER_RIGHTS@', ACE4_READ_ACL), ace(b'2001', RW)] +
         OPEN_EVERY)
    chmod(F, 0o640)
    val = [] if attr == FATTR4_ACL else nfsacl41(0, [])
    t('set %d as nothing' % attr, put(root, F, {attr: val}), NFS4_OK)
    a = truth(F)
    t('%d: the mode stays' % attr, mode(F), 0o640)
    t('%d: no named user is left' % attr,
      [e.who for e in a if e.who == b'2001'], [])
    t('%d: OWNER_RIGHTS@ stays where the acl and the dacl do not show it'
      % attr, [e.who for e in a if e.who == b'OWNER_RIGHTS@'],
      [] if attr == XDACL else [b'OWNER_RIGHTS@'])
    t('%d: m1 cannot read it now' % attr,
      m1.compound([op.putfh(F), op.read(ZERO, 0, 10)]).status,
      NFS4ERR_ACCESS)

print('=== R2: the sacl (5.11, 6.2.3)')
F = mkfile(base + [b'r2'], 0o644)
t('in supported_attrs', hasbit(supported(F), FATTR4_SACL), 1)
v = getattrs(root, F, [FATTR4_SACL])
t('GETATTR: empty', isinstance(v, dict) and
  (v[FATTR4_SACL].na41_flag, v[FATTR4_SACL].na41_aces), (0, []))
t('SETATTR of an empty one', put(root, F, {FATTR4_SACL: nfsacl41(0, [])}),
  NFS4_OK)
t('SETATTR of an AUDIT ACE', put(root, F, {FATTR4_SACL:
  nfsacl41(0, [ace(b'EVERYONE@', RD, 0, AUDIT)])}), NFS4ERR_ATTRNOTSUPP)
t('with the acl (10.6)', put(root, F, {FATTR4_ACL: OPEN_EVERY,
  FATTR4_SACL: nfsacl41(0, [])}), NFS4ERR_ATTRNOTSUPP)
t('with the dacl', put(root, F, {FATTR4_DACL: nfsacl41(0, OPEN_EVERY),
  FATTR4_SACL: nfsacl41(0, [])}), NFS4_OK)
setx(F, [ace(b'2001', ACE4_SACL_ACCESS, 0, DENY), ace(b'2002',
     ACE4_SACL_ACCESS)] + [ace(b'EVERYONE@', RD)])
t('m1 denied SACL_ACCESS reads it', get(m1, F, FATTR4_SACL), NFS4ERR_ACCESS)
t('m1 reads the rest', isinstance(getattrs(m1, F, [FATTR4_MODE]), dict),
  True)
t('m2 allowed SACL_ACCESS sets it without WRITE_ACL',
  put(m2, F, {FATTR4_SACL: nfsacl41(0, [])}), NFS4_OK)
setx(F, [ace(b'EVERYONE@', RD)])
t('nobody named: m2 reads it', get(m2, F, FATTR4_SACL), [])
t('nobody named: m2 without WRITE_ACL sets it',
  put(m2, F, {FATTR4_SACL: nfsacl41(0, [])}), NFS4ERR_ACCESS)

print('=== R4: the ACEs a mode makes (6.3)')
F = mkfile(path('d', 'r4-%s' % stamp.decode()), 0o644)
chmod(F, 0o644)
a = get(root, F, FATTR4_ACL)
t('READ_EXT_ATTRS with read', sorted(e.who for e in a if e.type == ALLOW and
  e.access_mask & ACE4_READ_DATA and e.access_mask & ACE4_READ_EXT_ATTRS),
  [b'EVERYONE@', b'GROUP@', b'OWNER@'])
t('READ_ATTRIBUTES and READ_ACL in all of them', [e.who for e in a
  if e.type == ALLOW and (e.access_mask & (ACE4_READ_ATTRIBUTES |
  ACE4_READ_ACL)) != ACE4_READ_ATTRIBUTES | ACE4_READ_ACL], [])
t('no DELETE (see acl_common.c)', [e.who for e in a
  if e.access_mask & ACE4_DELETE], [])
sysctl('vfs.zfs.acl_trivial_old', 1)
chmod(F, 0o640)
chmod(F, 0o644)
a = get(root, F, FATTR4_ACL)
t('vfs.zfs.acl_trivial_old=1: none', [e.who for e in a
  if e.access_mask & ACE4_READ_EXT_ATTRS], [])
sysctl('vfs.zfs.acl_trivial_old', 0)

print('=== R5: deletion is the directory AND DELETE (8.3.20)')
def r5(old):
    sysctl('vfs.zfs.acl_delete_old', old)
    D = mkdir(base + [b'r5-%d' % old], 0o777)
    setx(D, OPEN_EVERY)
    f = base + [b'r5-%d' % old, b'f']
    F = mkfile(f, 0o666)
    setx(F, [ace(b'2001', ACE4_DELETE, 0, DENY)] + OPEN_EVERY)
    t('old=%d: DELETE denied, directory writable' % old, remove(m1, f),
      NFS4_OK if old else NFS4ERR_ACCESS)
    t('old=%d: root still may' % old, remove(root, f) if not old else
      NFS4_OK, NFS4_OK)
    D2 = mkdir(base + [b'r5n-%d' % old], 0o755)
    setx(D2, [ace(b'OWNER@', ALL), ace(b'EVERYONE@', RD | ACE4_EXECUTE)])
    g = base + [b'r5n-%d' % old, b'g']
    G = mkfile(g, 0o666)
    setx(G, [ace(b'2001', ACE4_DELETE)] + OPEN_EVERY)
    t('old=%d: DELETE allowed, directory not writable' % old,
      remove(m1, g), NFS4_OK if old else NFS4ERR_ACCESS)
    h = base + [b'r5-%d' % old, b'h']
    mkfile(h, 0o666)
    t('old=%d: nothing named, directory writable' % old, remove(m1, h),
      NFS4_OK)
r5(0)
r5(1)
sysctl('vfs.zfs.acl_delete_old', 0)

print('=== R6: the new mask bits (8.3.1)')
F = mkfile(base + [b'r6'], 0o644)
x = ace(b'2001', ACE4_READ_EXT_ATTRS | ACE4_WRITE_EXT_ATTRS |
        ACE4_SACL_ACCESS | ACE4_READ_DATA)
t('set READ_EXT_ATTRS, WRITE_EXT_ATTRS, SACL_ACCESS',
  setacl(root, F, [x] + OPEN_EVERY), NFS4_OK)
t('read back', [e.access_mask for e in get(root, F, FATTR4_ACL)
  if e.who == b'2001'], [x.access_mask])
t('WRITE_RETENTION is not stored', setacl(root, F,
  [ace(b'2001', ACE4_WRITE_RETENTION)] + OPEN_EVERY), NFS4ERR_ATTRNOTSUPP)
# Extended attributes on the server, as a local user d6u (2005); not
# nobody, whose uid the ZFS SPL takes for "no such user" (UID_NOBODY).
srv('useradd -u 2005 -g 100 d6u 2>/dev/null; true')
fp = '/' + b'/'.join(base[0:] + [b'r6']).decode()
srv('setextattr user d6 v %s' % fp)
def asnobody(cmd):
    rc, out = srv("su -m d6u -c '%s'" % cmd)
    if out:
        print('       d6u: %s' % out)
    return rc
setx(F, [ace(b'EVERYONE@', RD)])
chmod(F, 0o644)
setx(F, [ace(b'EVERYONE@', RD)])
t('d6u, nothing named: reads as the mode lets it',
  asnobody('getextattr -q user d6 %s' % fp), 0)
t('d6u, nothing named: no write as the mode',
  asnobody('setextattr user d6 w %s' % fp) != 0, True)
setx(F, [ace(b'2005', ACE4_READ_EXT_ATTRS, 0, DENY),
         ace(b'2005', ACE4_WRITE_EXT_ATTRS), ace(b'EVERYONE@', RD)])
t('d6u denied READ_EXT_ATTRS', asnobody('getextattr -q user d6 %s' % fp)
  != 0, True)
t('d6u allowed WRITE_EXT_ATTRS', asnobody('setextattr user d6 w %s'
  % fp), 0)
t('d6u still reads the data', asnobody('cat %s >/dev/null' % fp), 0)

print('=== R8: APPEND_DATA alone, judged at each WRITE (8.3.6, 12.3)')
F = mkfile(base + [b'r8'], 0o600, data=b'0123456789')
setx(F, [ace(b'2001', ACE4_READ_DATA | ACE4_APPEND_DATA |
         ACE4_READ_ATTRIBUTES), ace(b'OWNER@', ALL)])
r = m1.compound(use_obj(base + [b'r8'])[:-1] + [op.open(0,
    OPEN4_SHARE_ACCESS_WRITE | WANT_NO_DELEG, OPEN4_SHARE_DENY_NONE,
    open_owner4(0, b'd6m1' + stamp), openflag4(OPEN4_NOCREATE),
    open_claim4(CLAIM_NULL, b'r8'))])
t('OPEN for write by one who may append', r.status, NFS4_OK)
sid = r.resarray[-1].stateid if r.status == NFS4_OK else ZERO
def wr(off, data=b'abc'):
    return m1.compound([op.putfh(F), op.write(sid, off, FILE_SYNC4,
                                              data)]).status
t('WRITE below the end', wr(0), NFS4ERR_ACCESS)
t('WRITE at the end', wr(10), NFS4_OK)
t('WRITE at the new end', wr(13), NFS4_OK)
t('WRITE past the end (A4PT_ATEND)', wr(100), NFS4ERR_ACCESS)
t('the size', getattrs(root, F, [FATTR4_SIZE])[FATTR4_SIZE], 16)
setx(F, [ace(b'2001', ACE4_READ_DATA | ACE4_READ_ATTRIBUTES),
         ace(b'OWNER@', ALL)])
t('WRITE at the end without APPEND_DATA', wr(16), NFS4ERR_ACCESS)

print('=== R10: a user with ACE4_IDENTIFIER_GROUP (8.4.1)')
srv("sysctl -w vfs.nfsv4.domain=example.org; sysctl -w 'vfs.nfsv4.idmap=u 1234 alice'")
F = mkfile(base + [b'r10'], 0o644)
t('alice@example.org as a group', setacl(root, F,
  [ace(b'alice@example.org', RD, ACE4_IDENTIFIER_GROUP)] + OPEN_EVERY),
  NFS4_OK)
t('kept as the user', [(e.who, e.flag) for e in get(root, F, FATTR4_ACL)
  if e.who.startswith(b'alice')], [(b'alice@example.org', 0)])
t('a name that is neither', setacl(root, F,
  [ace(b'bob@example.org', RD, ACE4_IDENTIFIER_GROUP)]), NFS4ERR_BADOWNER)
srv('sysctl -w vfs.nfsv4.domain=; sysctl -w vfs.nfsv4.idmap=clear')

print('=== R11: ACE4_INHERITED_ACE in the acl is dropped (8.4.1)')
F = mkfile(base + [b'r11'], 0o644)
t('taken', setacl(root, F, [ace(b'2001', RD, ACE4_INHERITED_ACE)] +
  OPEN_EVERY), NFS4_OK)
t('not kept', [e.flag for e in get(root, F, FATTR4_DACL)
  if e.who == b'2001'], [0])

print('=== R14: the who of authentication (8.4.3)')
for w in (b'INTERACTIVE@', b'NETWORK@', b'DIALUP@', b'BATCH@',
          b'ANONYMOUS@', b'AUTHENTICATED@', b'SERVICE@'):
    t(w.decode(), setacl(root, F, [ace(w)] + OPEN_EVERY), NFS4ERR_BADOWNER)

print('=== R15: CREATOR_OWNER@ and CREATOR_GROUP@ (8.4.3)')
D = mkdir(base + [b'r15'], 0o777)
t('not inherit-only', put(root, D, {XDACL: nfsacl41(0,
  [ace(b'CREATOR_OWNER@', RW, FD)] + OPEN_EVERY)}), NFS4ERR_INVAL)
t('on a file', put(root, F, {XDACL: nfsacl41(0,
  [ace(b'CREATOR_OWNER@', RW, FD | IO)] + OPEN_EVERY)}),
  NFS4ERR_ATTRNOTSUPP)
t('the acl does not show them', setacl(root, D,
  [ace(b'CREATOR_OWNER@', RW, FD | IO)] + OPEN_EVERY), NFS4ERR_BADOWNER)
setx(D, [ace(b'CREATOR_OWNER@', RW | ACE4_WRITE_ACL, FD | IO),
         ace(b'CREATOR_GROUP@', RD, FD | IO)] + [ace(b'EVERYONE@', ALL, FD)])
t('kept as given', [(e.who, e.flag) for e in truth(D)][:2],
  [(b'CREATOR_OWNER@', FD | IO), (b'CREATOR_GROUP@', FD | IO)])
def r15(s, kind, attrs):
    p = base + [b'r15', b'%s-%s' % (kind, b'n' if attrs is None else
                                    b'%o' % attrs)]
    if kind == b'f':
        o = mkfile(p, attrs, s)
    else:
        o = mkdir(p, attrs, s)
    if not isinstance(o, bytes):
        t('make %s' % p[-1].decode(), o, NFS4_OK)
        return
    a = truth(o)
    g = getattrs(root, o, [FATTR4_OWNER_GROUP])[FATTR4_OWNER_GROUP]
    print('       %s: %s, group %s' % (p[-1].decode(), show(a), g.decode()))
    mine = [e for e in a if e.who in (b'2001', g) and
            e.flag & ACE4_INHERITED_ACE and not e.flag & IO]
    t('%s: the creator and its group' % p[-1].decode(),
      sorted((e.who, e.flag & ~ACE4_IDENTIFIER_GROUP) for e in mine),
      sorted([(b'2001', ACE4_INHERITED_ACE), (g, ACE4_INHERITED_ACE)]))
    orig = [e.who for e in a if e.who.startswith(b'CREATOR_')]
    t('%s: the originals' % p[-1].decode(), orig,
      [b'CREATOR_OWNER@', b'CREATOR_GROUP@'] if kind == b'd' else [])
r15(m1, b'f', 0o644)		# by ZFS
r15(m1, b'd', 0o755)
r15(m1, b'd', None)		# by the server, s6.4.3 case 4
r15(m1, b'f', None)

print('=== R17: the mode from an ACL (10.5)')
for old in (0, 1):
    sysctl('vfs.zfs.acl_mode_old', old)
    F = mkfile(base + [b'r17-%d' % old], 0o600)
    setacl(root, F, [ace(b'GROUP@', ACE4_READ_DATA | ACE4_WRITE_DATA |
           ACE4_EXECUTE), ace(b'OWNER@', ACE4_WRITE_ACL)])
    t('old=%d: GROUP@ rwx alone' % old, oct(mode(F)),
      oct(0o070 if old else 0o770))
    setacl(root, F, [ace(b'OWNER@', ACE4_WRITE_DATA, 0, DENY),
           ace(b'EVERYONE@', ACE4_READ_DATA | ACE4_WRITE_DATA)])
    t('old=%d: OWNER@ denied w, EVERYONE@ rw' % old, oct(mode(F)),
      oct(0o466 if old else 0o444))
sysctl('vfs.zfs.acl_mode_old', 0)

print('=== R18: aclmode=full (10.7.1)')
aclmode('full')
D = mkdir(path('d', 'r18-%s' % stamp.decode()), 0o777)
given = [ace(b'2001', RW), ace(b'2002', RW, FD), ace(b'2003', RD, FD | IO),
         ace(b'CREATOR_OWNER@', RD, FD | IO),
         ace(b'OWNER_RIGHTS@', ACE4_READ_DATA | ACE4_EXECUTE),
         ace(b'GROUP@', RW), ace(b'OWNER@', ALL)]
setx(D, given)
t('chmod', chmod(D, 0o750), NFS4_OK)
a = truth(D)
print('       after: %s' % show(a))
w = dict((e.who, e) for e in a if e.who not in (b'OWNER@', b'GROUP@',
         b'EVERYONE@'))
t('a named ACE that is not inheritable goes', b'2001' in w, False)
t('an inheritable one is kept for inheritance only',
  b'2002' in w and w[b'2002'].flag & IO, IO)
t('an inherit-only one stays', b'2003' in w and w[b'2003'].flag, FD | IO)
t('CREATOR_OWNER@ stays', b'CREATOR_OWNER@' in w and
  w[b'CREATOR_OWNER@'].flag, FD | IO)
t('OWNER_RIGHTS@ stays as it was', b'OWNER_RIGHTS@' in w and
  w[b'OWNER_RIGHTS@'].access_mask, ACE4_READ_DATA | ACE4_EXECUTE)
t('the mode', oct(mode(D)), oct(0o750))
t('the old GROUP@ RW is gone', [e for e in a if e.who == b'GROUP@' and
  e.type == ALLOW and not e.flag & IO and e.access_mask & ACE4_WRITE_DATA],
  [])
aclmode('discard')

print('=== R20: OWNER_RIGHTS@ through a chmod (10.7.1, L9091)')
for old in (0, 1):
    sysctl('vfs.zfs.acl_mode_old', old)
    F = mkfile(base + [b'r20-%d' % old], 0o644)
    m = ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_READ_ACL
    setx(F, [ace(b'OWNER_RIGHTS@', m)] + OPEN_EVERY)
    chmod(F, 0o600)
    t('old=%d: its mask' % old, [e.access_mask for e in truth(F)
      if e.who == b'OWNER_RIGHTS@'], [ACE4_READ_ACL] if old else [m])
sysctl('vfs.zfs.acl_mode_old', 0)

srv('sysctl -w vfs.nfsv4.xdacl=0; sysctl -w vfs.generic.acl_nfs4_extwho=1')
print('failures: %d' % fails)
sys.exit(fails)
