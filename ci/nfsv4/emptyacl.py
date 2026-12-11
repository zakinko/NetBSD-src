#!/usr/bin/env python3
"""The mode after an ACL of no ACEs, for each of the 512 rwx modes.

draft-ietf-nfsv4-acls-update-06 5.2: an array of no ACEs is no ACL, and
setting one takes the ACL away "while retaining the access specified by
the mode attribute".  So the mode reads back as it was set, through the
dacl and through the acl alike.  Reverse-slope modes (0604: the others
may read, the group may not) are where it went wrong (2026-12-11).

From pynfs's nfs4.1 directory, the server on 127.0.0.1:2049:
    emptyacl.py BASE
BASE is a directory on ZFS as a path from the server's root.  Prints a
line for each mode that does not read back, and "changed: N" at the end.
"""
import os, sys
import nfs_ops, nfs4client, nfs4lib
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from rpc.security import AuthSys
from server41tests.environment import create_file, close_file
op = nfs_ops.NFS4ops()

base = sys.argv[1].strip('/').encode().split(b'/')
stamp = b'%d' % os.getpid()
ZERO = stateid4(0, b'\0' * 12)

c = nfs4client.NFS4Client(b'127.0.0.1', 2049, 1)
c.set_cred(AuthSys().init_cred(uid=0, gid=0, name=b'x', gids=[]))
s = c.new_client_session(b'emptyacl-' + stamp)

p = base + [b'emptyacl-' + stamp]
r = create_file(s, p[-1], path=p, attrs={FATTR4_MODE: 0o644}, mode=GUARDED4)
if r.status != NFS4_OK:
    print('FAILED create: %s' % r.status); sys.exit(1)
fh = r.resarray[-1].object
close_file(s, fh, r.resarray[-2].stateid)

def setattr(a):
    return s.compound([op.putfh(fh), op.setattr(ZERO, a)]).status
def mode():
    r = s.compound([op.putfh(fh),
        op.getattr(nfs4lib.list2bitmap([FATTR4_MODE]))])
    return r.resarray[-1].obj_attributes[FATTR4_MODE] & 0o7777

changed = {}
for name, empty in (('dacl', {FATTR4_DACL: nfsacl41(0, [])}),
                    ('acl', {FATTR4_ACL: []})):
    changed[name] = 0
    for m in range(0o1000):
        st = setattr({FATTR4_MODE: m})
        if st != NFS4_OK:
            print('FAILED mode %o: %s' % (m, st)); sys.exit(1)
        st = setattr(empty)
        got = mode()
        if st != NFS4_OK or got != m:
            changed[name] += 1
            print('%s: mode %04o, then an empty ACL (%s): %04o' %
                  (name, m, st, got))
    print('%s changed: %d of 512' % (name, changed[name]))
s.compound([op.putfh(fh), op.setattr(ZERO, {FATTR4_MODE: 0o644})])
print('changed: %d' % sum(changed.values()))
