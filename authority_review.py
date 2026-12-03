"""Compare committed candidates with owner-retained Git and OPA policy objects."""
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

OPA = {
    "Windows": "ceac79fc9f9ee73a27429e8f291f8841d6638768db2e93be2bab277f5fdfaf1c",
    "Linux": "5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a",
}
OPA_VERSION = "1.23.0"

class ReviewError(ValueError):
    """Candidate rejected or verification unavailable."""

def git(repo, *args):
    env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_LAZY_FETCH="1")
    try:
        return subprocess.check_output(
            ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "-C", str(repo), *args],
            stderr=subprocess.PIPE, env=env, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReviewError("Git object verification failed") from exc

def tree(repo, commit):
    if not isinstance(commit,str) or not re.fullmatch(r"[0-9a-f]{40}",commit):
        raise ReviewError("Full SHA-1 commit identifier required")
    if git(repo,"cat-file","-t",commit).strip()!=b"commit":
        raise ReviewError("Expected a commit object")
    result={}
    for entry in git(repo,"ls-tree","-r","-z","--full-tree",commit).split(b"\0"):
        if entry:
            meta,name=entry.split(b"\t",1)
            result[name.decode("utf8")]=tuple(meta.decode("ascii").split())
    return result

def safe_path(name):
    if not isinstance(name,str) or not name or "\\" in name or ":" in name or "\0" in name:
        raise ReviewError("Invalid repository path")
    if any(part in ("",".","..",".git") for part in name.split("/")):
        raise ReviewError("Invalid repository path")
    return name

def blob(repo, entries, name):
    obj=entries.get(safe_path(name))
    if not obj or obj[:2]!=("100644","blob"):
        raise ReviewError("Required input must be a regular non-executable blob")
    return git(repo,"cat-file","blob",obj[2])

def decode_json(raw):
    def unique(pairs):
        obj={}
        for key,value in pairs:
            if key in obj:
                raise ReviewError("Duplicate JSON key")
            obj[key]=value
        return obj
    try:
        return json.loads(raw.decode("utf8"),object_pairs_hook=unique)
    except (UnicodeError, ValueError) as exc:
        raise ReviewError("Invalid JSON input") from exc

def path_list(value):
    if not isinstance(value,list) or any(not isinstance(x,str) for x in value):
        raise ReviewError("Invalid path list")
    return [safe_path(x) for x in value]

def review(repo, baseline, candidate, executable, *, config="authority.json"):
    trusted=tree(repo,baseline)
    proposed=tree(repo,candidate)
    git(repo,"merge-base","--is-ancestor",baseline,candidate)
    cfg=decode_json(blob(repo,trusted,config))
    if not isinstance(cfg,dict) or cfg.get("schema_version")!=1:
        raise ReviewError("Unsupported configuration schema")
    if set(cfg)!={"schema_version","editable_paths","new_file_prefixes","policy_paths","inputs","query"}:
        raise ReviewError("Invalid configuration keys")
    editable=set(path_list(cfg["editable_paths"]))
    prefixes=path_list(cfg["new_file_prefixes"])
    policies=path_list(cfg["policy_paths"])
    if not policies or any(PurePosixPath(p).suffix not in (".rego",".json") for p in policies):
        raise ReviewError("Expected trusted Rego or JSON policy files")
    query=cfg["query"]
    if not isinstance(query,str) or not re.fullmatch(r"data(?:\.[A-Za-z_][A-Za-z0-9_]*)+",query):
        raise ReviewError("Expected a data rule reference")
    specs=cfg["inputs"]
    if not isinstance(specs,dict) or not specs:
        raise ReviewError("Expected input mapping")
    protected={config,*policies}
    payload={}
    for key,spec in specs.items():
        if not isinstance(spec,dict) or set(spec)!={"revision","path","format"}:
            raise ReviewError("Invalid input mapping")
        if spec["revision"] not in ("baseline","candidate") or spec["format"] not in ("json","text"):
            raise ReviewError("Invalid input revision or format")
        if spec["revision"]=="baseline":
            protected.add(safe_path(spec["path"]))
        raw=blob(repo,trusted if spec["revision"]=="baseline" else proposed,spec["path"])
        payload[key]=decode_json(raw) if spec["format"]=="json" else raw.decode("utf8").replace("\r\n","\n")
    for name in set(trusted)|set(proposed):
        if trusted.get(name)==proposed.get(name):
            continue
        obj=proposed.get(name)
        if name in protected or not obj or obj[:2]!=("100644","blob"):
            raise ReviewError("Protected path changed, removed or replaced")
        if name in editable or (name not in trusted and any(name.startswith(p+"/") for p in prefixes)):
            continue
        raise ReviewError("Change outside permitted paths")
    exe=Path(executable).resolve()
    if platform.machine().lower() not in ("amd64","x86_64") or platform.system() not in OPA:
        raise ReviewError("Unsupported OPA platform")
    if not exe.is_file() or hashlib.sha256(exe.read_bytes()).hexdigest()!=OPA[platform.system()]:
        raise ReviewError("Untrusted OPA executable")
    with tempfile.TemporaryDirectory() as tmp:
        args=[]
        for i,name in enumerate(policies):
            file=Path(tmp)/(str(i)+PurePosixPath(name).suffix)
            file.write_bytes(blob(repo,trusted,name))
            args.extend(["--data",str(file)])
        try:
            run=subprocess.run([str(exe),"eval","--fail","--strict-builtin-errors","--stdin-input",
                                "--format","json",*args,query],input=json.dumps(payload).encode("utf8"),
                               capture_output=True,timeout=20,check=False)
        except (OSError,subprocess.SubprocessError) as exc:
            raise ReviewError("OPA execution failed") from exc
    if run.returncode:
        raise ReviewError("OPA evaluation failed")
    result=decode_json(run.stdout).get("result",[])
    if len(result)!=1 or len(result[0].get("expressions",[]))!=1 or result[0]["expressions"][0].get("value") is not True:
        raise ReviewError("OPA rejected candidate")
    return {"schema_version":1,"allow":True,"baseline":baseline,"candidate":candidate,
            "opa_version":OPA_VERSION,"config_blob":trusted[config][2]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository",type=Path,required=True)
    parser.add_argument("--baseline",required=True)
    parser.add_argument("--candidate",required=True)
    parser.add_argument("--opa",type=Path,required=True)
    parser.add_argument("--config",default="authority.json")
    args=parser.parse_args()
    try:
        result=review(args.repository,args.baseline,args.candidate,args.opa,config=args.config)
    except (ReviewError,UnicodeError,ValueError,TypeError,KeyError,IndexError,AttributeError,OSError):
        parser.exit(1,"DENIED: candidate or verification failed.\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
