require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(process.env.DATA_DIR || "./data");
const BOTS_DIR = path.resolve(process.env.BOTS_DIR || "./bot-data");
const DOCKER = process.env.DOCKER_BIN || "docker";
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(BOTS_DIR, { recursive: true });

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be set to at least 32 characters.");
  process.exit(1);
}
if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD === "CHANGE_THIS_ADMIN_PASSWORD") {
  console.error("Set a strong ADMIN_PASSWORD in .env before starting.");
  process.exit(1);
}

const db = new Database(path.join(DATA_DIR, "wex-host.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, disabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS invites (
 id INTEGER PRIMARY KEY AUTOINCREMENT, code_hash TEXT UNIQUE NOT NULL,
 created_by INTEGER NOT NULL, used_by INTEGER, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS bots (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, name TEXT NOT NULL,
 runtime TEXT NOT NULL, entry TEXT NOT NULL, container_id TEXT,
 status TEXT NOT NULL DEFAULT 'stopped', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const adminExists = db.prepare("SELECT id FROM users WHERE role='admin' LIMIT 1").get();
if (!adminExists) {
  const username = process.env.ADMIN_USERNAME || "admin";
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?,'admin')").run(username, hash);
  console.log(`Created initial admin account: ${username}`);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA_DIR }),
  secret: process.env.SESSION_SECRET,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", maxAge: 8 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, "public")));

const upload = multer({
  dest: path.join(DATA_DIR, "uploads"),
  limits: { fileSize: 100 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => cb(null, path.extname(file.originalname).toLowerCase() === ".zip")
});
const getUser = req => req.session.user && db.prepare("SELECT id,username,role,disabled FROM users WHERE id=?").get(req.session.user.id);
function auth(req,res,next) {
  const user = getUser(req);
  if (!user || user.disabled) return res.status(401).json({ error: "سجّل الدخول أولاً" });
  req.user = user; next();
}
function admin(req,res,next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "غير مصرح" });
  next();
}
function safeName(s) { return String(s || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g,"-").replace(/-+/g,"-").slice(0,32); }
function docker(args, timeout=15000) {
  return new Promise((resolve,reject) => {
    const p = spawn(DOCKER, args, { stdio: ["ignore","pipe","pipe"] });
    let out="", err="", done=false;
    const timer=setTimeout(()=>{ if(!done){done=true;p.kill("SIGKILL");reject(new Error("Docker command timed out"));}}, timeout);
    p.stdout.on("data",d=>out+=d.toString()); p.stderr.on("data",d=>err+=d.toString());
    p.on("error",e=>{if(!done){done=true;clearTimeout(timer);reject(e);}});
    p.on("close",code=>{if(!done){done=true;clearTimeout(timer);code===0?resolve(out.trim()):reject(new Error(err.trim()||`Docker exited ${code}`));}});
  });
}
function botRow(id, user) {
  const row = db.prepare("SELECT * FROM bots WHERE id=?").get(id);
  if (!row || (user.role !== "admin" && row.user_id !== user.id)) return null;
  return row;
}
function containerName(bot) { return `wexbot-${bot.id}`; }
async function containerStatus(bot) {
  if (!bot.container_id) return "stopped";
  try {
    const out = await docker(["inspect","-f","{{.State.Status}}",containerName(bot)]);
    return out === "running" ? "running" : "stopped";
  } catch { return "stopped"; }
}
async function startBot(bot) {
  const dir = path.join(BOTS_DIR, String(bot.id));
  if (!fs.existsSync(path.join(dir, bot.entry))) throw new Error("ملف التشغيل غير موجود");
  try { await docker(["rm","-f",containerName(bot)]); } catch {}
  const image = bot.runtime === "node" ? "node:22-alpine" : "python:3.12-alpine";
  const command = bot.runtime === "node"
    ? ["node", bot.entry]
    : ["python", bot.entry];
  await docker([
    "run","-d","--name",containerName(bot),
    "--restart","unless-stopped","--memory","512m","--cpus","0.75","--pids-limit","128",
    "--cap-drop","ALL","--security-opt","no-new-privileges:true",
    "--read-only","--tmpfs","/tmp:rw,noexec,nosuid,size=64m",
    "-v",`${dir}:/app:ro`,"-w","/app",image,...command
  ],30000);
  const id = await docker(["inspect","-f","{{.Id}}",containerName(bot)]);
  db.prepare("UPDATE bots SET container_id=?,status='running' WHERE id=?").run(id,bot.id);
}
async function stopBot(bot) {
  try { await docker(["stop","-t","5",containerName(bot)],15000); } catch {}
  try { await docker(["rm",containerName(bot)]); } catch {}
  db.prepare("UPDATE bots SET container_id=NULL,status='stopped' WHERE id=?").run(bot.id);
}
function auditSafeError(e) { return e.message || "حدث خطأ"; }

app.post("/api/login", (req,res) => {
  const {username,password}=req.body || {};
  const user=db.prepare("SELECT * FROM users WHERE username=?").get(String(username||""));
  if(!user || user.disabled || !bcrypt.compareSync(String(password||""),user.password_hash)) return res.status(401).json({error:"بيانات الدخول غير صحيحة"});
  req.session.user={id:user.id};
  res.json({id:user.id,username:user.username,role:user.role});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",auth,(req,res)=>res.json({id:req.user.id,username:req.user.username,role:req.user.role}));
app.get("/api/bots",auth,(req,res)=>{
  const rows=req.user.role==="admin"
    ? db.prepare("SELECT b.*,u.username owner FROM bots b JOIN users u ON u.id=b.user_id ORDER BY b.id DESC").all()
    : db.prepare("SELECT * FROM bots WHERE user_id=? ORDER BY id DESC").all(req.user.id);
  res.json(rows);
});
app.post("/api/bots",auth,upload.single("file"),async(req,res)=>{
  if(!req.file) return res.status(400).json({error:"ارفع ملف ZIP"});
  const name=safeName(req.body.name);
  const runtime=req.body.runtime;
  const entry=String(req.body.entry||"").trim();
  if(!name || !["node","python"].includes(runtime) || !/^[a-zA-Z0-9_.-]{1,100}$/.test(entry)) {
    fs.unlinkSync(req.file.path); return res.status(400).json({error:"تحقق من الاسم ونوع البوت وملف التشغيل"});
  }
  const count=db.prepare("SELECT COUNT(*) n FROM bots WHERE user_id=?").get(req.user.id).n;
  if(count>=10){fs.unlinkSync(req.file.path);return res.status(400).json({error:"الحد الأقصى 10 بوتات لكل مستخدم في النسخة الحالية"});}
  const info=db.prepare("INSERT INTO bots(user_id,name,runtime,entry) VALUES(?,?,?,?)").run(req.user.id,name,runtime,entry);
  const botId=Number(info.lastInsertRowid), dest=path.join(BOTS_DIR,String(botId));
  fs.mkdirSync(dest,{recursive:true});
  try {
    // Validate archive paths before extracting. Run the panel directly on the Docker host
    // so the absolute bot directory is also visible to the Docker daemon.
    const listing=await new Promise((resolve,reject)=>{
      const p=spawn("unzip",["-Z1",req.file.path],{stdio:["ignore","pipe","pipe"]});
      let out="",err=""; p.stdout.on("data",d=>out+=d.toString()); p.stderr.on("data",d=>err+=d.toString());
      p.on("error",reject); p.on("close",c=>c===0?resolve(out.trim()):reject(new Error(err||"Invalid ZIP archive")));
    });
    const entries=listing.split("\n").filter(Boolean);
    if(entries.length>2000 || entries.some(x=>x.startsWith("/") || x.split("/").includes("..") || x.includes("\0") || /^[a-zA-Z]:/.test(x))) throw new Error("ملف ZIP يحتوي مسارات غير آمنة أو ملفات كثيرة");
    const extract=spawn("unzip",["-q",req.file.path,"-d",dest]);
    await new Promise((resolve,reject)=>{extract.on("error",reject);extract.on("close",c=>c===0?resolve():reject(new Error("تعذر فك ملف ZIP")));});
    if(!fs.existsSync(path.join(dest,entry))) throw new Error("ملف التشغيل المحدد غير موجود داخل ZIP");
    res.json({id:botId,name});
  } catch(e) {
    db.prepare("DELETE FROM bots WHERE id=?").run(botId);
    fs.rmSync(dest,{recursive:true,force:true});
    res.status(400).json({error:auditSafeError(e)});
  } finally { try{fs.unlinkSync(req.file.path)}catch{} }
});
app.post("/api/bots/:id/:action",auth,async(req,res)=>{
  const bot=botRow(Number(req.params.id),req.user);
  if(!bot)return res.status(404).json({error:"البوت غير موجود"});
  try {
    if(req.params.action==="start"||req.params.action==="restart") await startBot(bot);
    else if(req.params.action==="stop") await stopBot(bot);
    else return res.status(400).json({error:"إجراء غير معروف"});
    res.json({ok:true,status:await containerStatus(bot)});
  } catch(e){res.status(500).json({error:auditSafeError(e)});}
});
app.get("/api/bots/:id/logs",auth,async(req,res)=>{
  const bot=botRow(Number(req.params.id),req.user);
  if(!bot)return res.status(404).json({error:"البوت غير موجود"});
  try { const logs=await docker(["logs","--tail","200",containerName(bot)],10000); res.type("text/plain").send(logs||"لا توجد سجلات بعد"); }
  catch { res.type("text/plain").send("البوت متوقف أو لا توجد سجلات."); }
});
app.delete("/api/bots/:id",auth,async(req,res)=>{
  const bot=botRow(Number(req.params.id),req.user);
  if(!bot)return res.status(404).json({error:"البوت غير موجود"});
  await stopBot(bot);
  db.prepare("DELETE FROM bots WHERE id=?").run(bot.id);
  fs.rmSync(path.join(BOTS_DIR,String(bot.id)),{recursive:true,force:true});
  res.json({ok:true});
});
app.get("/api/admin/users",auth,admin,(req,res)=>{
  res.json(db.prepare("SELECT id,username,role,disabled,created_at FROM users ORDER BY id").all());
});
app.post("/api/admin/invites",auth,admin,(req,res)=>{
  const code=crypto.randomBytes(18).toString("hex");
  db.prepare("INSERT INTO invites(code_hash,created_by) VALUES(?,?)").run(crypto.createHash("sha256").update(code).digest("hex"),req.user.id);
  res.json({code});
});
app.post("/api/register",(req,res)=>{
  const {username,password,invite}=req.body||{};
  if(!/^[a-zA-Z0-9_-]{3,24}$/.test(String(username||"")) || String(password||"").length<10 || String(password||"").length>100 || typeof invite!=="string") return res.status(400).json({error:"اسم المستخدم 3-24 حرفاً وكلمة المرور 10 أحرف على الأقل"});
  const hash=crypto.createHash("sha256").update(invite).digest("hex");
  const row=db.prepare("SELECT * FROM invites WHERE code_hash=? AND used_by IS NULL").get(hash);
  if(!row)return res.status(400).json({error:"كود الدعوة غير صالح أو مستخدم"});
  try {
    const info=db.prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?,'user')").run(username,bcrypt.hashSync(password,12));
    db.prepare("UPDATE invites SET used_by=? WHERE id=?").run(Number(info.lastInsertRowid),row.id);
    res.json({ok:true});
  } catch {res.status(400).json({error:"اسم المستخدم مستخدم مسبقاً"});}
});
app.get("/api/health",(req,res)=>res.json({ok:true,service:"WEX HOST"}));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,"0.0.0.0",()=>console.log(`WEX HOST running on port ${PORT}`));
