const express=require("express"),Database=require("better-sqlite3"),bcrypt=require("bcryptjs"),jwt=require("jsonwebtoken"),helmet=require("helmet"),rate=require("express-rate-limit"),path=require("path");
const {JWT_SECRET,ADMIN_EMAIL,ADMIN_PASSWORD}=process.env;
if(!JWT_SECRET||JWT_SECRET.length<16){console.error("JWT_SECRET manquant (16 caractères minimum)");process.exit(1)}
const COM=+process.env.COMMISSION||0.1,db=new Database(process.env.DB_PATH||"./data.db");
db.pragma("journal_mode=WAL");
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,hash TEXT NOT NULL,role TEXT NOT NULL,nom TEXT NOT NULL,created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS candidats(id INTEGER PRIMARY KEY,user_id INTEGER,nom TEXT,metier TEXT,ville TEXT,exp INTEGER,dispo TEXT,salaire INTEGER);
CREATE TABLE IF NOT EXISTS offres(id INTEGER PRIMARY KEY,user_id INTEGER,entreprise TEXT,secteur TEXT,poste TEXT,ville TEXT,salaire INTEGER);
CREATE TABLE IF NOT EXISTS commandes(id INTEGER PRIMARY KEY,user_id INTEGER,service TEXT,ville TEXT,date TEXT,montant INTEGER,statut INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS missions(id INTEGER PRIMARY KEY,candidat_id INTEGER,type TEXT,debut TEXT,jours INTEGER DEFAULT 0);`);
try{db.exec("ALTER TABLE users ADD COLUMN valide INTEGER DEFAULT 0")}catch(e){if(!/duplicate column/.test(e.message))throw e}
try{db.exec("ALTER TABLE candidats ADD COLUMN tel TEXT")}catch(e){if(!/duplicate column/.test(e.message))throw e}
const AE=String(ADMIN_EMAIL||"").trim().toLowerCase(),AP=String(ADMIN_PASSWORD||"").trim();
if(AE&&AP){const h=bcrypt.hashSync(AP,10),u=db.prepare("SELECT id FROM users WHERE email=?").get(AE);
 if(u)db.prepare("UPDATE users SET hash=?,role='admin' WHERE id=?").run(h,u.id);
 else db.prepare("INSERT INTO users(email,hash,role,nom) VALUES(?,?,?,?)").run(AE,h,"admin","Administrateur");
 console.log("Compte administrateur prêt :",AE)}else console.log("ADMIN_EMAIL ou ADMIN_PASSWORD manquant");
const app=express();app.set("trust proxy",1);
app.use(helmet({contentSecurityPolicy:false}));app.use(express.json({limit:"50kb"}));
app.use("/api/login",rate({windowMs:15*60*1000,max:20}));app.use("/api/register",rate({windowMs:60*60*1000,max:20}));
const S=(v,n=120)=>String(v||"").trim().slice(0,n),N=v=>Math.max(0,parseInt(v)||0);
const auth=(...roles)=>(q,r,nx)=>{try{q.u=jwt.verify((q.headers.authorization||"").replace("Bearer ",""),JWT_SECRET)}catch(e){return r.status(401).json({error:"Connexion requise"})}
 if(roles.length&&!roles.includes(q.u.role)&&q.u.role!=="admin")return r.status(403).json({error:"Accès refusé"});nx()};
const tok=u=>jwt.sign({id:u.id,role:u.role,nom:u.nom},JWT_SECRET,{expiresIn:"7d"});
app.post("/api/register",(q,r)=>{const e=S(q.body.email).toLowerCase(),p=String(q.body.password||""),nom=S(q.body.nom),role=q.body.role;
 if(!/^\S+@\S+\.\S+$/.test(e)||p.length<8||!nom||!["candidat","entreprise","particulier"].includes(role))return r.status(400).json({error:"Données invalides (mot de passe : 8 caractères minimum)"});
 try{const i=db.prepare("INSERT INTO users(email,hash,role,nom) VALUES(?,?,?,?)").run(e,bcrypt.hashSync(p,10),role,nom);r.json({token:tok({id:i.lastInsertRowid,role,nom}),role,nom})}
 catch(x){r.status(409).json({error:"Email déjà utilisé"})}});
app.post("/api/login",(q,r)=>{const u=db.prepare("SELECT * FROM users WHERE email=?").get(S(q.body.email).toLowerCase());
 if(!u||!bcrypt.compareSync(String(q.body.password||""),u.hash))return r.status(401).json({error:"Email ou mot de passe incorrect"});r.json({token:tok(u),role:u.role,nom:u.nom})});
app.get("/api/me",auth(),(q,r)=>r.json(q.u));
app.get("/api/candidats",auth("entreprise"),(q,r)=>{
 if(q.u.role!=="admin"&&!db.prepare("SELECT id FROM users WHERE id=? AND valide=1").get(q.u.id))return r.status(403).json({error:"Votre entreprise doit être validée par l’agence pour voir les candidats."});const f=[],a=[];for(const k of["metier","ville","dispo"])if(q.query[k]){f.push(k+"=?");a.push(S(q.query[k]))}
 if(q.query.q){f.push("nom LIKE ?");a.push("%"+S(q.query.q)+"%")}
 const L=db.prepare("SELECT * FROM candidats"+(f.length?" WHERE "+f.join(" AND "):"")+" ORDER BY id DESC LIMIT 500").all(...a);
 if(q.u.role!=="admin")L.forEach(c=>delete c.tel);r.json(L)});
app.post("/api/candidats",auth("candidat"),(q,r)=>{const b=q.body;
 const i=db.prepare("INSERT INTO candidats(user_id,nom,metier,ville,exp,dispo,salaire,tel) VALUES(?,?,?,?,?,?,?,?)").run(q.u.id,S(b.nom)||q.u.nom,S(b.metier),S(b.ville),N(b.exp),S(b.dispo),N(b.salaire),S(b.tel,30));r.json({id:i.lastInsertRowid})});
app.delete("/api/candidats/:id",auth("admin"),(q,r)=>{db.prepare("DELETE FROM candidats WHERE id=?").run(N(q.params.id));r.json({ok:1})});
app.get("/api/entreprises",auth("admin"),(q,r)=>r.json(db.prepare("SELECT id,nom,email,valide FROM users WHERE role='entreprise' ORDER BY id DESC").all()));
app.patch("/api/entreprises/:id",auth("admin"),(q,r)=>{db.prepare("UPDATE users SET valide=? WHERE id=? AND role='entreprise'").run(q.body.valide?1:0,N(q.params.id));r.json({ok:1})});
app.get("/api/offres",auth(),(q,r)=>r.json(db.prepare("SELECT * FROM offres ORDER BY id DESC LIMIT 500").all()));
app.post("/api/offres",auth("entreprise"),(q,r)=>{const b=q.body;
 const i=db.prepare("INSERT INTO offres(user_id,entreprise,secteur,poste,ville,salaire) VALUES(?,?,?,?,?,?)").run(q.u.id,S(b.entreprise)||q.u.nom,S(b.secteur),S(b.poste),S(b.ville),N(b.salaire));r.json({id:i.lastInsertRowid})});
app.get("/api/commandes",auth("particulier"),(q,r)=>r.json(q.u.role==="admin"?db.prepare("SELECT * FROM commandes ORDER BY id DESC").all():db.prepare("SELECT * FROM commandes WHERE user_id=? ORDER BY id DESC").all(q.u.id)));
app.post("/api/commandes",auth("particulier"),(q,r)=>{const b=q.body;
 const i=db.prepare("INSERT INTO commandes(user_id,service,ville,date,montant) VALUES(?,?,?,?,?)").run(q.u.id,S(b.service),S(b.ville),S(b.date,20),N(b.montant));r.json({id:i.lastInsertRowid})});
app.patch("/api/commandes/:id",auth("admin"),(q,r)=>{db.prepare("UPDATE commandes SET statut=? WHERE id=?").run(Math.min(2,N(q.body.statut)),N(q.params.id));r.json({ok:1})});
app.get("/api/factures/:id",auth("particulier"),(q,r)=>{const c=db.prepare("SELECT * FROM commandes WHERE id=? AND statut=2").get(N(q.params.id));
 if(!c||(q.u.role!=="admin"&&c.user_id!==q.u.id))return r.status(404).json({error:"Facture introuvable"});
 r.json({numero:"FAC-"+String(c.id).padStart(4,"0"),service:c.service,ville:c.ville,date:c.date,montant:c.montant,commission:Math.round(c.montant*COM)})});
app.get("/api/missions",auth("admin"),(q,r)=>r.json(db.prepare("SELECT * FROM missions ORDER BY id DESC").all()));
app.post("/api/missions",auth("admin"),(q,r)=>{const b=q.body;const i=db.prepare("INSERT INTO missions(candidat_id,type,debut) VALUES(?,?,?)").run(N(b.candidat_id),S(b.type,30),S(b.debut,20));r.json({id:i.lastInsertRowid})});
app.post("/api/missions/:id/pointer",auth("admin"),(q,r)=>{db.prepare("UPDATE missions SET jours=jours+1 WHERE id=?").run(N(q.params.id));r.json({ok:1})});
app.get("/api/stats",auth("admin"),(q,r)=>{const c=t=>db.prepare("SELECT COUNT(*) n FROM "+t).get().n,p=db.prepare("SELECT COALESCE(SUM(montant),0) s FROM commandes WHERE statut=2").get().s;
 r.json({utilisateurs:c("users"),candidats:c("candidats"),offres:c("offres"),commandes:c("commandes"),missions:c("missions"),revenus:p,commissions:Math.round(p*COM)})});
const PAGES={"/":"index.html","/index.html":"index.html","/app.html":"app.html"};
app.get(Object.keys(PAGES),(q,r)=>r.sendFile(path.join(__dirname,PAGES[q.path])));
app.listen(process.env.PORT||3000,()=>console.log("En ligne sur le port "+(process.env.PORT||3000)));
