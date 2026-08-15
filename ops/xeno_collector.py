#!/usr/bin/env python3
"""Minimal dependency-free XENO collector transport client.

Scanner adapters produce the documented JSON submission; this client handles
TLS verification, one-time enrollment, authenticated heartbeat and upload.
"""
import argparse
import json
import os
import ssl
import sys
import tempfile
import urllib.error
import urllib.request


def post(url, path, payload, *, token=None, ca=None):
    headers={"Content-Type":"application/json","User-Agent":"xeno-collector/1.0"}
    if token:headers["Authorization"]="Bearer "+token
    request=urllib.request.Request(url.rstrip("/")+path,data=json.dumps(payload).encode(),headers=headers,method="POST")
    context=ssl.create_default_context(cafile=ca)
    try:
        with urllib.request.urlopen(request,context=context,timeout=60) as response:return json.load(response)
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"XENO returned HTTP {exc.code}: {exc.read().decode(errors='replace')[:1000]}")


def save_config(path, value):
    directory=os.path.dirname(os.path.abspath(path));os.makedirs(directory,mode=0o700,exist_ok=True)
    fd,temp=tempfile.mkstemp(prefix=".xeno-collector-",dir=directory,text=True)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as stream:json.dump(value,stream,ensure_ascii=False,indent=2)
        os.replace(temp,path);os.chmod(path,0o600)
    finally:
        if os.path.exists(temp):os.unlink(temp)


def load_config(path):
    with open(path,encoding="utf-8") as stream:return json.load(stream)


def main():
    parser=argparse.ArgumentParser(description="XENO remote collector transport")
    parser.add_argument("--config",default="/etc/xeno/collector.json");parser.add_argument("--ca",help="CA certificate for XENO TLS")
    commands=parser.add_subparsers(dest="command",required=True)
    enroll=commands.add_parser("enroll");enroll.add_argument("--url",required=True);enroll.add_argument("--token",required=True);enroll.add_argument("--version",default="1.0");enroll.add_argument("--capability",action="append",default=[])
    commands.add_parser("heartbeat")
    submit=commands.add_parser("submit");submit.add_argument("file",help="Validated collector JSON submission")
    args=parser.parse_args()
    if args.command=="enroll":
        response=post(args.url,"/api/collector/enroll",{"enrollment_token":args.token,"version":args.version,"capabilities":args.capability},ca=args.ca)
        save_config(args.config,{"url":args.url,"collector_id":response["collector_id"],"token":response["collector_token"],"ca":args.ca})
        print(json.dumps({"collector_id":response["collector_id"],"saved":args.config}));return
    config=load_config(args.config);ca=args.ca or config.get("ca")
    if args.command=="heartbeat":payload={};path="/api/collector/heartbeat"
    else:
        with open(args.file,encoding="utf-8") as stream:payload=json.load(stream)
        path="/api/collector/submit"
    print(json.dumps(post(config["url"],path,payload,token=config["token"],ca=ca),ensure_ascii=False))


if __name__=="__main__":main()
