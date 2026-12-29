"""CLI. Exit: 0 clean, 1 findings, 2 usage/auth, 3 incomplete."""
from __future__ import annotations
import argparse,json,sys
from datetime import datetime,timezone
from pathlib import Path
from .core import SEVERITIES,AuditError,ImmichClient,audit
DEMO={"sharedLinks":[{"id":"demo1","key":"CANARY-KEY","password":None,"expiresAt":None,"allowDownload":True,"allowUpload":True,"showMetadata":True,"createdAt":"2025-01-01T00:00:00Z","slug":"wedding"}],"albums":[{"id":"a1","albumUsers":[{"role":"editor"}]}],"partners":[{"id":"p1","direction":"outgoing"}]}
def main(argv=None)->int:
    try: sys.stdout.reconfigure(encoding="utf-8",errors="replace")
    except Exception: pass
    p=argparse.ArgumentParser(prog="albumgate",description="Find the Immich links you forgot you shared.")
    sub=p.add_subparsers(dest="cmd",required=True)
    for name in ("demo","audit"):
        s=sub.add_parser(name); s.add_argument("--json",action="store_true"); s.add_argument("--fail-on",choices=SEVERITIES,default="medium")
        if name=="audit":
            s.add_argument("--url"); s.add_argument("--from-file"); s.add_argument("--allow-http",action="store_true"); s.add_argument("--as-of")
    args=p.parse_args(argv)
    try:
        if args.cmd=="demo":
            report=audit(DEMO,as_of=datetime(2026,1,1,tzinfo=timezone.utc),coverage="demo data (not a real server)")
        elif args.from_file:
            data=json.loads(Path(args.from_file).read_text(encoding="utf-8"))
            as_of=datetime.fromisoformat(args.as_of.replace("Z","+00:00")) if args.as_of else None
            report=audit(data,as_of=as_of,coverage="offline export; other users not covered")
        elif args.url:
            client=ImmichClient(args.url,allow_http=args.allow_http)
            report=audit(client.fetch(),coverage=f"links owned by the API-key user on {args.url}; other users not covered")
        else:
            p.error("audit needs --url or --from-file"); return 2
    except AuditError as exc:
        print(f"error: {exc}",file=sys.stderr); return 3
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}",file=sys.stderr); return 2
    print(json.dumps(report.to_dict(),indent=2) if args.json else report.render_text())
    if not report.complete:
        print("error: audit incomplete — some sharing state could not be determined",file=sys.stderr)
        return 3
    threshold=SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity)>=threshold for f in report.findings) else 0
if __name__=="__main__": raise SystemExit(main())
