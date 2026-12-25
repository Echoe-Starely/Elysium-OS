"""Internal receiver misuse checks. Receipt-only entry; no live admission."""
import hashlib,json,os,socket,subprocess,sys,tempfile
if sys.platform!='linux' or os.geteuid()!=0 or len(sys.argv)!=2:
    raise SystemExit('usage: Linux root python3 Test-PackageDispatchEntry.py PRODUCT_ELF')
binary=os.path.realpath(sys.argv[1]);expected=hashlib.sha256(open(binary,'rb').read()).hexdigest();checks=[]
def reject(name,args,fds=(),entry='--package-dispatch-receiver'):
    p=subprocess.run([binary,entry,*args],pass_fds=fds,capture_output=True,timeout=8)
    assert p.returncode==2 and not p.stdout and b'dispatch receiver refused:' in p.stderr,(name,p.returncode,p.stdout,p.stderr)
    checks.append(name)
reject('missing',[])
reject('invalid-code',['bad','3'])
reject('extra',[expected,'3','4'])
for fd in ['0','1','2','-1','+3','03','3 ','2147483647']:
    reject('descriptor-'+fd,[expected,fd])
with tempfile.TemporaryFile() as f:
    f.write(b'unchanged');f.flush()
    reject('ordinary-file',[expected,str(f.fileno())],(f.fileno(),))
    f.seek(0);assert f.read()==b'unchanged'
for kind in [socket.SOCK_STREAM,socket.SOCK_DGRAM,socket.SOCK_SEQPACKET]:
    parent,child=socket.socketpair(socket.AF_UNIX,kind)
    try:
        reject('channel-'+str(kind),[expected,str(child.fileno())],(child.fileno(),))
        parent.setblocking(False)
        try:packet=parent.recv(2048)
        except BlockingIOError:packet=b''
        assert not packet,'unsealed direct executable became ready'
    finally:parent.close();child.close()
entry='--package-reviewed-dispatch-receiver'
reject('reviewed-missing',[],entry=entry)
reject('reviewed-old-shape',[expected,'3'],entry=entry)
reject('reviewed-extra',[expected,'3','/nonexistent','a'*64,'extra'],entry=entry)
for fd in ['0','1','2','-1','+3','03','3 ','2147483647']:
    reject('reviewed-descriptor-'+fd,[expected,fd,'/nonexistent','a'*64],entry=entry)
with tempfile.TemporaryFile() as f:
    f.write(b'unchanged');f.flush()
    reject('reviewed-ordinary-file',[expected,str(f.fileno()),'/nonexistent','a'*64],(f.fileno(),),entry)
    f.seek(0);assert f.read()==b'unchanged'
for kind in [socket.SOCK_STREAM,socket.SOCK_DGRAM,socket.SOCK_SEQPACKET]:
    parent,child=socket.socketpair(socket.AF_UNIX,kind)
    try:
        reject('reviewed-channel-'+str(kind),[expected,str(child.fileno()),'/nonexistent','a'*64],(child.fileno(),),entry)
        parent.setblocking(False)
        try:packet=parent.recv(2048)
        except BlockingIOError:packet=b''
        assert not packet,'unsealed executable became ready for preparation'
    finally:parent.close();child.close()
entry='--package-isolated-dispatch-receiver'
tail=['/nonexistent','a'*64,'/nonexistent-cache','b'*64,'/nonexistent-stages','c'*64]
reject('isolated-missing',[],entry=entry)
reject('isolated-old-shape',[expected,'3'],entry=entry)
reject('isolated-extra',[expected,'3',*tail,'extra'],entry=entry)
for fd in ['0','1','2','-1','+3','03','3 ','2147483647']:
    reject('isolated-descriptor-'+fd,[expected,fd,*tail],entry=entry)
with tempfile.TemporaryFile() as f:
    f.write(b'unchanged');f.flush()
    reject('isolated-ordinary-file',[expected,str(f.fileno()),*tail],(f.fileno(),),entry)
    f.seek(0);assert f.read()==b'unchanged'
for kind in [socket.SOCK_STREAM,socket.SOCK_DGRAM,socket.SOCK_SEQPACKET]:
    parent,child=socket.socketpair(socket.AF_UNIX,kind)
    try:
        reject('isolated-channel-'+str(kind),[expected,str(child.fileno()),*tail],(child.fileno(),),entry)
        parent.setblocking(False)
        try:packet=parent.recv(2048)
        except BlockingIOError:packet=b''
        assert not packet,'unsealed executable became ready for isolated work'
    finally:parent.close();child.close()
print(json.dumps({'status':'PASS','scope':'dispatchEntryRefusalsOnly','checks':checks,'count':len(checks),'productSha256':expected,'packageMutation':False,'canExecute':False}))
