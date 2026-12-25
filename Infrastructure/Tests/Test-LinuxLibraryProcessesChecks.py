"""Check the staged runner's real refusal and timeout behavior with owned fixtures."""
from pathlib import Path
import hashlib,json,os,subprocess,sys,time
r=next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file() and (p/'Cargo.lock').is_file())
tool=Path(sys.argv[1]).resolve() if sys.argv[1:] else Path(__file__).with_name('Test-LinuxLibraryProcesses.py')
out=r/'.tmp'/('linux-process-runner-qa-'+time.strftime('%Y%m%d-%H%M%S'));out.mkdir()
rows=[]
def case(name,listing,ignored,body,check,timeout=3):
 root=out/name;root.mkdir();binary=root/'fixture'
 source='#!/usr/bin/env python3\nimport os,sys,subprocess,time\nfrom pathlib import Path\nroot=Path(__file__).parent\n'
 source+='if "--list" in sys.argv:\n print('+repr(ignored)+' if "--ignored" in sys.argv else '+repr(listing)+');sys.exit(0)\n'
 source+='name=sys.argv[sys.argv.index("--exact")+1]\n(root/("invocation-"+name)).write_text(name)\n'
 source+=body+'\n'
 binary.write_text(source);binary.chmod(0o700)
 args=[sys.executable,'-B',str(tool),str(binary),'--jobs','2','--timeout',str(timeout)]
 done=subprocess.run(args,capture_output=True,text=True,timeout=20)
 (root/'runner-stdout.log').write_text(done.stdout);(root/'runner-stderr.log').write_text(done.stderr)
 result=json.loads(done.stdout.strip());check(result,done,root)
 rows.append({'case':name,'status':'PASS','runnerCode':done.returncode,'runnerEvidence':result['evidence']})
def success(result,done,root):
 assert done.returncode==0 and result['status']=='PASS'
 assert result['passed']==2 and result['failed']==0 and result['ignored']==1
 assert sorted(p.name.removeprefix('invocation-') for p in root.glob('invocation-*'))==['alpha','beta']
 assert result['binaryShaBefore']==result['binaryShaAfter']
def mixed(result,done,root):
 assert done.returncode==1 and result['status']=='FAIL'
 assert result['passed']==1 and result['failed']==1 and result['ignored']==1
 assert result['failedCases'][0]['name']=='beta' and result['failedCases'][0]['code']==7
 assert sorted(p.name.removeprefix('invocation-') for p in root.glob('invocation-*'))==['alpha','beta']
def invalid(expected):
 def check(result,done,root):
  assert done.returncode==1 and result['status']=='FAIL' and expected in result['error']
  assert not list(root.glob('invocation-*'))
 return check
def timeout_check(result,done,root):
 assert done.returncode==1 and result['failed']==1 and result['failedCases'][0]['error']=='timeout'
 assert result['failedCases'][0]['code']==-9
 assert (root/'descendant-pid').exists(), 'descendant must start before the timeout'
 time.sleep(3.3)
 assert not (root/'descendant-ran').exists()
 if (root/'descendant-pid').exists():
  pid=int((root/'descendant-pid').read_text());stat=Path('/proc')/str(pid)/'stat'
  if stat.exists():assert stat.read_text().split(') ',1)[1][0]=='Z'
def changed(result,done,root):
 assert done.returncode==1 and result['status']=='FAIL' and 'changed during the run' in result['error']
 assert result['binaryShaBefore']!=result['binaryShaAfter']
ok='print("test result: ok. 1 passed; 0 failed; 0 ignored;")'
case('defaults-and-ignored','alpha: test\nbeta: test\nignored: test','ignored: test',ok,success)
case('nonzero-retained','alpha: test\nbeta: test\nignored: test','ignored: test',
     'name=sys.argv[sys.argv.index("--exact")+1]\nif name=="beta":print("intentional failure");sys.exit(7)\n'+ok,mixed)
case('duplicate-refused','alpha: test\nalpha: test','',ok,invalid('duplicate test names'))
case('foreign-ignored-refused','alpha: test','foreign: test',ok,invalid('inconsistent test inventories'))
case('empty-refused','','',ok,invalid('empty or inconsistent'))
child='from pathlib import Path;import time;time.sleep(3);Path('+repr(str(out/'timeout'/'descendant-ran'))+').write_text("escaped")'
body='child=subprocess.Popen([sys.executable,"-c",'+repr(child)+'])\n(root/"descendant-pid").write_text(str(child.pid))\ntime.sleep(5)'
case('timeout','slow: test','',body,timeout_check,timeout=1)
case('changed-executable-refused','alpha: test','',
     'with Path(__file__).open("a") as f:f.write("\\n# owned test mutation\\n")\n'+ok,changed)
result={'status':'PASS','checks':rows,'checkCount':len(rows),'tool':str(tool),'toolSha256':hashlib.sha256(tool.read_bytes()).hexdigest()}
(out/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result))
