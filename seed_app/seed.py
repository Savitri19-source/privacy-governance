"""Builds the CodeBharat PS6 seed data. Synthetic only. Run: python3 seed.py"""
import sqlite3, json, random, os, datetime as dt
random.seed(402)
HERE=os.path.dirname(os.path.abspath(__file__))
FIRST=["Aarav","Vivaan","Aditya","Ananya","Diya","Isha","Kavya","Meera","Rohan","Sneha","Pooja","Rahul","Nikhil","Priya","Sanjay","Divya","Manjunath","Lakshmi","Basavaraj","Shweta","Imran","Farhan","Zoya","Gurpreet","Harpreet","Arjun","Ritu","Suresh","Anita","Venkatesh"]
LAST=["Kulkarni","Patil","Hegde","Naik","Shetty","Rao","Sharma","Verma","Khan","Singh","Joshi","Desai","Reddy","Nair","Iyer","Gowda","Mehta","Bhat","Pawar","Kamat"]
CITY=[("Hubballi","580020"),("Dharwad","580001"),("Belagavi","590001"),("Bengaluru","560001"),("Mysuru","570001"),("Pune","411001"),("Delhi","110001")]
ITEMS=[("Cotton kurta",899),("Notebook set",249),("Wireless mouse",599),("Study lamp",1149),("Water bottle",349),("Backpack",1299),("Headphones",1899),("Tiffin box",449),("Desk organiser",399),("Yoga mat",799)]
TICKET=["My order has not arrived. Please call me on {p}.","Wrong size delivered. My address is {a}, please re-send.","Refund not received for order. My email is {e}.","Please deliver early, my son is unwell.","Change my delivery address to {a}.","App crashed while paying. My phone is {p}.","I want to know why I get so many offer messages."]
def phone(n): return "99999%05d"%n
def fmt(p,k):
    return [p,"+91 %s %s"%(p[:5],p[5:]),"0%s-%s"%(p[:5],p[5:]),"+91-%s"%p][k]
def user(i):
    r=random.Random(i)
    f,l=r.choice(FIRST),r.choice(LAST); c,pin=r.choice(CITY)
    age=r.choice([r.randint(13,17)]*1+[r.randint(19,60)]*9)
    dob=dt.date(2026-age,r.randint(1,12),r.randint(1,28))
    return dict(id="user_%03d"%i,name="%s %s"%(f,l),email="%s.%s%d@example.com"%(f.lower(),l.lower(),i),phone=phone(10000+i),dob=dob.isoformat(),city=c,pincode=pin,
                address="%d, %s Cross, %s"%(r.randint(1,99),r.choice(["1st","2nd","3rd","4th","5th"]),c),created_at="2025-%02d-%02dT%02d:%02d:00"%(r.randint(1,12),r.randint(1,28),r.randint(8,22),r.randint(0,59)))
users=[user(i) for i in range(1,501)]
u402=users[401]; u402.update(name="Ananya Kulkarni",email="ananya.kulkarni402@example.com",phone=phone(12402),dob="1998-06-14",city="Hubballi",pincode="580020",address="12, 4th Cross, Hubballi")
db=os.path.join(HERE,"shop.db")
if os.path.exists(db): os.remove(db)
c=sqlite3.connect(db); c.execute("PRAGMA foreign_keys=ON")
c.executescript("""
CREATE TABLE users(id TEXT PRIMARY KEY,name TEXT,email TEXT,phone TEXT,dob TEXT,city TEXT,pincode TEXT,address TEXT,created_at TEXT);
CREATE TABLE orders(id INTEGER PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),item TEXT,amount INTEGER,status TEXT,ship_address TEXT,ship_phone TEXT,created_at TEXT);
CREATE TABLE tickets(id INTEGER PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),subject TEXT,message TEXT,created_at TEXT);
CREATE TABLE marketing_list(email TEXT,name TEXT,phone TEXT,segment TEXT);
""")
oid=tid=1; orders=[]; tickets=[]
for u in users:
    r=random.Random(u["id"])
    c.execute("INSERT INTO users VALUES(?,?,?,?,?,?,?,?,?)",tuple(u[k] for k in ["id","name","email","phone","dob","city","pincode","address","created_at"]))
    for _ in range(5 if u["id"]=="user_402" else r.randint(0,4)):
        it,am=r.choice(ITEMS); st=r.choice(["delivered","delivered","shipped","cancelled"])
        o=(oid,u["id"],it,am,st,u["address"],fmt(u["phone"],r.randint(0,3)),"2026-%02d-%02dT10:00:00"%(r.randint(1,11),r.randint(1,28)))
        c.execute("INSERT INTO orders VALUES(?,?,?,?,?,?,?,?)",o); orders.append(o); oid+=1
    for _ in range(2 if u["id"]=="user_402" else (1 if r.random()<.4 else 0)):
        m=r.choice(TICKET).format(p=u["phone"],a=u["address"],e=u["email"])
        t=(tid,u["id"],"Support request",m,"2026-%02d-%02dT12:30:00"%(r.randint(1,11),r.randint(1,28)))
        c.execute("INSERT INTO tickets VALUES(?,?,?,?,?)",t); tickets.append(t); tid+=1
    if r.random()<.7 or u["id"]=="user_402":
        c.execute("INSERT INTO marketing_list VALUES(?,?,?,?)",(u["email"],u["name"],fmt(u["phone"],1),r.choice(["offers","new_arrivals","festive"])))
c.commit()
# --- flat log (PII in free text, mixed phone formats)
with open(os.path.join(HERE,"logs","app.log"),"w") as f:
    for o in orders:
        u=next(x for x in users if x["id"]==o[1])
        f.write("%s INFO order_created order=%d user=%s name=%s phone=%s total=%d address=%s\n"%(o[7].replace("T"," "),o[0],o[1],u["name"],fmt(u["phone"],1),o[3],o[5]))
    for t in tickets:
        u=next(x for x in users if x["id"]==t[1])
        f.write("%s INFO ticket_opened ticket=%d user=%s email=%s msg=\"%s\"\n"%(t[4].replace("T"," "),t[0],t[1],u["email"],t[3]))
    for u in random.sample(users,60)+[u402]:
        f.write("2026-%02d-%02d 09:%02d:11 WARN login_failed user=%s ip=10.%d.%d.%d phone=%s\n"%(random.randint(1,11),random.randint(1,28),random.randint(0,59),u["id"],random.randint(0,255),random.randint(0,255),random.randint(1,254),fmt(u["phone"],2)))
with open(os.path.join(HERE,"logs","access.log"),"w") as f:
    for i in range(300):
        f.write("2026-11-%02d %02d:%02d:00 admin=staff_%d GET /api/users/user_%03d rows=1\n"%(random.randint(1,28),random.randint(9,18),random.randint(0,59),random.randint(1,4),random.randint(1,500)))
# --- json layers
for m in range(1,12):
    ev=[{"event":random.choice(["page_view","add_to_cart","checkout","offer_click"]),"user":u["id"],"device":random.choice(["android","ios","web"]),"phone_hash_hint":fmt(u["phone"],2),"city":u["city"],"ts":"2026-%02d-%02dT11:00:00"%(m,random.randint(1,28))} for u in random.sample(users,40)]
    json.dump(ev,open(os.path.join(HERE,"data","analytics","events_2026-%02d.json"%m),"w"),indent=1)
json.dump([dict(zip(["order_id","user_id","item","amount","status","ship_address","ship_phone","created_at"],o)) for o in orders],open(os.path.join(HERE,"data","exports","orders_export_2026-11.json"),"w"),indent=1)
json.dump({u["id"]:{"name":u["name"],"email":u["email"],"cart":[random.choice(ITEMS)[0]]} for u in random.sample(users,80)+[u402]},open(os.path.join(HERE,"data","cache","session_cache.json"),"w"),indent=1)
json.dump(users,open(os.path.join(HERE,"data","backups","users_backup_2026-10-31.json"),"w"),indent=1)
print("users",len(users),"orders",len(orders),"tickets",len(tickets))
