import os, hmac, hashlib, base64, json, secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, Integer, Float, Boolean, DateTime, ForeignKey, Text, func, or_
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session, relationship

DATABASE_URL=os.getenv("DATABASE_URL","sqlite:///./buxdu.db")
if DATABASE_URL.startswith("postgres://"): DATABASE_URL=DATABASE_URL.replace("postgres://","postgresql://",1)
engine=create_engine(DATABASE_URL,pool_pre_ping=True,connect_args={"check_same_thread":False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal=sessionmaker(bind=engine,autoflush=False,autocommit=False)
class Base(DeclarativeBase): pass
class User(Base):
 __tablename__="users"
 id:Mapped[int]=mapped_column(primary_key=True)
 full_name:Mapped[str]=mapped_column(String(160))
 email:Mapped[str]=mapped_column(String(190),unique=True,index=True)
 password_hash:Mapped[str]=mapped_column(String(256))
 role:Mapped[str]=mapped_column(String(20),default="student",index=True)
 created_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
class Student(Base):
 __tablename__="students"
 id:Mapped[int]=mapped_column(primary_key=True)
 code:Mapped[str]=mapped_column(String(20),unique=True,index=True)
 full_name:Mapped[str]=mapped_column(String(160),index=True)
 faculty:Mapped[str]=mapped_column(String(120),index=True)
 major:Mapped[str]=mapped_column(String(140))
 group_name:Mapped[str]=mapped_column(String(30),index=True)
 course:Mapped[int]=mapped_column(Integer)
 gpa:Mapped[float]=mapped_column(Float,default=0)
 active:Mapped[bool]=mapped_column(Boolean,default=True)
class Contract(Base):
 __tablename__="contracts"
 id:Mapped[int]=mapped_column(primary_key=True)
 student_id:Mapped[int]=mapped_column(ForeignKey("students.id"),unique=True,index=True)
 amount:Mapped[float]=mapped_column(Float)
 paid:Mapped[float]=mapped_column(Float,default=0)
 updated_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow,onupdate=datetime.utcnow)
class Grade(Base):
 __tablename__="grades"
 id:Mapped[int]=mapped_column(primary_key=True)
 student_id:Mapped[int]=mapped_column(ForeignKey("students.id"),index=True)
 subject:Mapped[str]=mapped_column(String(120))
 score:Mapped[float]=mapped_column(Float)
 semester:Mapped[int]=mapped_column(Integer,default=1)
 created_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
class Attendance(Base):
 __tablename__="attendance"
 id:Mapped[int]=mapped_column(primary_key=True)
 student_id:Mapped[int]=mapped_column(ForeignKey("students.id"),index=True)
 lesson_date:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
 present:Mapped[bool]=mapped_column(Boolean,default=True)
 note:Mapped[Optional[str]]=mapped_column(Text,nullable=True)
Base.metadata.create_all(engine)
app=FastAPI(title="BUXDU Student System API",version="1.0.0")
app.add_middleware(CORSMiddleware,allow_origins=os.getenv("ALLOWED_ORIGINS","*").split(","),allow_credentials=True,allow_methods=["*"],allow_headers=["*"])
security=HTTPBearer(auto_error=False)
SECRET=os.getenv("SECRET_KEY") or "DEV-ONLY-"+secrets.token_urlsafe(32)
def get_db():
 db=SessionLocal()
 try: yield db
 finally: db.close()
def hash_password(p):
 salt=secrets.token_bytes(16); digest=hashlib.pbkdf2_hmac("sha256",p.encode(),salt,240000)
 return base64.b64encode(salt).decode()+"$"+base64.b64encode(digest).decode()
def verify_password(p,stored):
 try:
  a,b=stored.split("$",1); actual=hashlib.pbkdf2_hmac("sha256",p.encode(),base64.b64decode(a),240000)
  return hmac.compare_digest(actual,base64.b64decode(b))
 except Exception: return False
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def make_token(u):
 h=b64(json.dumps({"alg":"HS256","typ":"JWT"}).encode()); p=b64(json.dumps({"sub":u.id,"role":u.role,"exp":int((datetime.now(timezone.utc)+timedelta(hours=12)).timestamp())}).encode())
 return h+"."+p+"."+b64(hmac.new(SECRET.encode(),(h+"."+p).encode(),hashlib.sha256).digest())
def current_user(c:Optional[HTTPAuthorizationCredentials]=Depends(security),db:Session=Depends(get_db)):
 if not c: raise HTTPException(401,"Tizimga kiring")
 try:
  h,p,s=c.credentials.split("."); expected=b64(hmac.new(SECRET.encode(),(h+"."+p).encode(),hashlib.sha256).digest())
  if not hmac.compare_digest(s,expected): raise ValueError()
  payload=json.loads(base64.urlsafe_b64decode(p+"="*((4-len(p)%4)%4)))
  if payload["exp"]<int(datetime.now(timezone.utc).timestamp()): raise ValueError()
  u=db.get(User,int(payload["sub"]))
  if not u: raise ValueError()
  return u
 except Exception: raise HTTPException(401,"Token noto‘g‘ri yoki muddati tugagan")
def admin(u=Depends(current_user)):
 if u.role!="admin": raise HTTPException(403,"Faqat administrator uchun")
 return u
class RegisterIn(BaseModel):
 full_name:str=Field(min_length=3,max_length=160)
 email:str
 password:str=Field(min_length=10,max_length=128)
class LoginIn(BaseModel): email:str; password:str
class StudentIn(BaseModel):
 code:str; full_name:str; faculty:str; major:str; group_name:str
 course:int=Field(ge=1,le=6); gpa:float=Field(default=0,ge=0,le=4)
class ContractIn(BaseModel): amount:float=Field(gt=0); paid:float=Field(ge=0)
class GradeIn(BaseModel):
 student_id:int; subject:str; score:float=Field(ge=0,le=100); semester:int=Field(ge=1,le=2)
class AttendanceIn(BaseModel): student_id:int; present:bool; note:Optional[str]=None
def sd(s): return {"id":s.id,"code":s.code,"full_name":s.full_name,"faculty":s.faculty,"major":s.major,"group_name":s.group_name,"course":s.course,"gpa":s.gpa,"active":s.active}
@app.get("/")
def root(): return {"service":"BUXDU Student System API","docs":"/docs","status":"ok"}
@app.get("/health")
def health(): return {"status":"healthy"}
@app.post("/auth/register")
def register(d:RegisterIn,db:Session=Depends(get_db)):
 email=d.email.strip().lower()
 if db.query(User).filter_by(email=email).first(): raise HTTPException(409,"Email band")
 u=User(full_name=d.full_name,email=email,password_hash=hash_password(d.password),role="student")
 db.add(u); db.commit(); db.refresh(u)
 return {"id":u.id,"full_name":u.full_name,"email":u.email,"role":u.role}
@app.post("/auth/login")
def login(d:LoginIn,db:Session=Depends(get_db)):
 u=db.query(User).filter_by(email=d.email.strip().lower()).first()
 if not u or not verify_password(d.password,u.password_hash): raise HTTPException(401,"Email yoki parol xato")
 return {"access_token":make_token(u),"token_type":"bearer","user":{"id":u.id,"full_name":u.full_name,"email":u.email,"role":u.role}}
@app.get("/auth/me")
def me(u=Depends(current_user)): return {"id":u.id,"full_name":u.full_name,"email":u.email,"role":u.role}
@app.get("/students")
def students(q:str="",faculty:str="",course:Optional[int]=None,skip:int=0,limit:int=100,db:Session=Depends(get_db),u=Depends(current_user)):
 x=db.query(Student)
 if q: x=x.filter(or_(Student.full_name.ilike("%"+q+"%"),Student.code.ilike("%"+q+"%"),Student.group_name.ilike("%"+q+"%")))
 if faculty: x=x.filter(Student.faculty==faculty)
 if course: x=x.filter(Student.course==course)
 return {"total":x.count(),"items":[sd(s) for s in x.order_by(Student.id).offset(max(0,skip)).limit(max(1,min(limit,500))).all()]}
@app.post("/students")
def add_student(d:StudentIn,db:Session=Depends(get_db),u=Depends(admin)):
 if db.query(Student).filter_by(code=d.code).first(): raise HTTPException(409,"Talaba kodi mavjud")
 s=Student(**d.model_dump()); db.add(s); db.commit(); db.refresh(s); return sd(s)
@app.get("/students/{sid}")
def get_student(sid:int,db:Session=Depends(get_db),u=Depends(current_user)):
 s=db.get(Student,sid)
 if not s: raise HTTPException(404,"Talaba topilmadi")
 return sd(s)
@app.put("/students/{sid}")
def edit_student(sid:int,d:StudentIn,db:Session=Depends(get_db),u=Depends(admin)):
 s=db.get(Student,sid)
 if not s: raise HTTPException(404,"Talaba topilmadi")
 for k,v in d.model_dump().items(): setattr(s,k,v)
 db.commit(); db.refresh(s); return sd(s)
@app.delete("/students/{sid}")
def archive_student(sid:int,db:Session=Depends(get_db),u=Depends(admin)):
 s=db.get(Student,sid)
 if not s: raise HTTPException(404,"Talaba topilmadi")
 s.active=False; db.commit(); return {"message":"Talaba arxivlandi"}
@app.get("/contracts")
def contracts(q:str="",db:Session=Depends(get_db),u=Depends(current_user)):
 out=[]
 for c,s in db.query(Contract,Student).join(Student).all():
  if not q or q.lower() in s.full_name.lower() or q.lower() in s.code.lower():
   out.append({"student":sd(s),"amount":c.amount,"paid":c.paid,"balance":c.amount-c.paid,"status":"paid" if c.paid>=c.amount else "unpaid" if c.paid==0 else "partial"})
 return out
@app.put("/contracts/{sid}")
def set_contract(sid:int,d:ContractIn,db:Session=Depends(get_db),u=Depends(admin)):
 if d.paid>d.amount: raise HTTPException(400,"To‘lov kontrakt summasidan oshmasin")
 if not db.get(Student,sid): raise HTTPException(404,"Talaba topilmadi")
 c=db.query(Contract).filter_by(student_id=sid).first()
 if not c: c=Contract(student_id=sid,amount=d.amount,paid=d.paid); db.add(c)
 else: c.amount=d.amount; c.paid=d.paid
 db.commit(); return {"student_id":sid,"amount":c.amount,"paid":c.paid,"balance":c.amount-c.paid}
@app.get("/grades")
def grades(student_id:Optional[int]=None,db:Session=Depends(get_db),u=Depends(current_user)):
 q=db.query(Grade)
 if student_id: q=q.filter(Grade.student_id==student_id)
 return [{"id":g.id,"student_id":g.student_id,"subject":g.subject,"score":g.score,"semester":g.semester} for g in q.order_by(Grade.id.desc()).limit(1000).all()]
@app.post("/grades")
def add_grade(d:GradeIn,db:Session=Depends(get_db),u=Depends(admin)):
 if not db.get(Student,d.student_id): raise HTTPException(404,"Talaba topilmadi")
 g=Grade(**d.model_dump()); db.add(g); db.commit(); db.refresh(g); return {"id":g.id,"student_id":g.student_id,"subject":g.subject,"score":g.score,"semester":g.semester}
@app.get("/attendance")
def attendance(student_id:Optional[int]=None,db:Session=Depends(get_db),u=Depends(current_user)):
 q=db.query(Attendance)
 if student_id: q=q.filter(Attendance.student_id==student_id)
 return [{"id":a.id,"student_id":a.student_id,"date":a.lesson_date.isoformat(),"present":a.present,"note":a.note} for a in q.order_by(Attendance.id.desc()).limit(1000).all()]
@app.post("/attendance")
def add_attendance(d:AttendanceIn,db:Session=Depends(get_db),u=Depends(admin)):
 if not db.get(Student,d.student_id): raise HTTPException(404,"Talaba topilmadi")
 a=Attendance(student_id=d.student_id,present=d.present,note=d.note); db.add(a); db.commit(); db.refresh(a); return {"id":a.id,"student_id":a.student_id,"present":a.present}
@app.get("/dashboard")
def dashboard(db:Session=Depends(get_db),u=Depends(current_user)):
 count=db.query(func.count(Student.id)).scalar() or 0
 total=db.query(func.coalesce(func.sum(Contract.amount),0)).scalar() or 0
 paid=db.query(func.coalesce(func.sum(Contract.paid),0)).scalar() or 0
 avg=db.query(func.avg(Student.gpa)).scalar() or 0
 return {"students":count,"contract_total":total,"paid_total":paid,"balance":total-paid,"average_gpa":round(avg,2)}
@app.post("/demo/seed")
def seed(db:Session=Depends(get_db)):
 if db.query(Student).count(): return {"message":"Bazaga oldin ma’lumot kiritilgan","count":db.query(Student).count()}
 fn=["Azizbek","Madina","Jasur","Shahnoza","Sardor","Mohira","Bekzod","Dilnoza","Islom","Gulnoza"]
 ln=["Karimov","Aliyeva","Toshpo‘latov","Rahimova","Ismoilov","Qodirova","Ergashev","Nazarova"]
 fac=["Filologiya fakulteti","Fizika-matematika fakulteti","Tarix va yuridik fakulteti","Iqtisodiyot va turizm fakulteti","Tabiiy fanlar fakulteti","Pedagogika fakulteti"]
 maj=["Filologiya","Amaliy matematika","Tarix","Iqtisodiyot","Biologiya","Pedagogika"]
 for i in range(1000):
  c=i%4+1; f=i%6; amount=12000000+(i%4)*1500000; paid=[amount,amount*.75,amount*.4,0][i%4]
  s=Student(code=f"BU{i+1:04d}",full_name=f"{fn[i%10]} {ln[(i*7)%8]} {fn[(i*3+2)%10]} o‘g‘li",faculty=fac[f],major=maj[f],group_name=f"{101+i%8}-{c}",course=c,gpa=round(2.2+(i%19)*.1,2))
  db.add(s); db.flush(); db.add(Contract(student_id=s.id,amount=amount,paid=paid))
 db.commit(); return {"message":"1000 ta sun’iy demo talaba yaratildi","count":1000}

class AdminBootstrapIn(BaseModel):
 full_name:str=Field(min_length=3,max_length=160)
 email:str
 password:str=Field(min_length=12,max_length=128)
 setup_key:str
@app.post("/auth/bootstrap-admin")
def bootstrap_admin(d:AdminBootstrapIn,db:Session=Depends(get_db)):
 setup=os.getenv("ADMIN_SETUP_KEY")
 if not setup or not hmac.compare_digest(d.setup_key,setup):
  raise HTTPException(403,"Admin yaratish kaliti noto‘g‘ri yoki sozlanmagan")
 if db.query(User).filter_by(role="admin").first():
  raise HTTPException(409,"Administrator allaqachon mavjud")
 email=d.email.strip().lower()
 if db.query(User).filter_by(email=email).first():
  raise HTTPException(409,"Email band")
 u=User(full_name=d.full_name,email=email,password_hash=hash_password(d.password),role="admin")
 db.add(u); db.commit(); db.refresh(u)
 return {"id":u.id,"full_name":u.full_name,"email":u.email,"role":u.role}
