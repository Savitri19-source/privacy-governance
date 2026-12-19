"""Deliberately simple seed app (standard library only). Run: python3 app.py  ->  http://localhost:8000
It has NO consent checks and NO erasure logic. That is your job."""
import sqlite3, json, os, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
HERE=os.path.dirname(os.path.abspath(__file__)); DB=os.path.join(HERE,"shop.db")
if HERE not in sys.path: sys.path.insert(0, HERE)
try:
    import privacy; privacy.init()
except Exception as _e:
    print("Privacy governance init failed:", _e, file=sys.stderr); sys.exit(1)
def q(sql,a=()):
    c=sqlite3.connect(DB); c.execute("PRAGMA foreign_keys=ON"); c.row_factory=sqlite3.Row; r=[dict(x) for x in c.execute(sql,a)]; c.close(); return r
def log(f,line): open(os.path.join(HERE,"logs",f),"a").write(time.strftime("%Y-%m-%d %H:%M:%S ")+line+"\n")
class H(BaseHTTPRequestHandler):
    def out(self,code,obj): b=json.dumps(obj,indent=1).encode(); self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if privacy.hooks.dispatch(self, 'GET'): return
        p=self.path.split("?")[0].strip("/").split("/")
        if p[:2]==["api","users"] and len(p)==3:
            r=q("SELECT * FROM users WHERE id=?",(p[2],)); log("access.log","admin=%s GET /api/users/%s rows=%d"%(getattr(self,"_pg_actor","anonymous"),p[2],len(r))); return self.out(200,r[0] if r else {})
        if p[:2]==["api","orders"] and len(p)==3: return self.out(200,q("SELECT * FROM orders WHERE user_id=?",(p[2],)))
        if p==["api","admin","export"]:
            t=(self.path.split("table=")+["users"])[1].split("&")[0]
            if t not in("users","orders","tickets"): return self.out(400,{"error":"table"})
            r=q("SELECT * FROM %s"%t); log("access.log","admin=%s GET /api/admin/export?table=%s rows=%d"%(getattr(self,"_pg_actor","anonymous"),t,len(r))); return self.out(200,r)
        self.out(404,{"error":"not found"})
    def do_POST(self):
        if privacy.hooks.dispatch(self, 'POST'): return
        p=self.path.strip("/").split("/")
        if p[:3]==["api","marketing","send"] and len(p)==4:   # the action consent must be able to block
            r=q("SELECT * FROM users WHERE id=?",(p[3],))
            if not r: return self.out(404,{})
            log("app.log","INFO marketing_sms_sent user=%s name=%s phone=%s"%(p[3],r[0]["name"],r[0]["phone"])); return self.out(200,{"sent_to":r[0]["phone"],"message":"Festive offer for you!"})
        self.out(404,{"error":"not found"})
    def log_message(self,*a): pass
if __name__=="__main__": host=os.environ.get("PG_HOST","127.0.0.1"); print(f"Seed app on http://{host}:8000"); ThreadingHTTPServer((host,8000),H).serve_forever()
