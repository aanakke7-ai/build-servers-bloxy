require('dotenv').config();
const express=require('express'), helmet=require('helmet'), cors=require('cors');
const rateLimit=require('express-rate-limit'), bcrypt=require('bcryptjs'), jwt=require('jsonwebtoken');
const {Pool}=require('pg');
const path=require('path');
const app=express();
const PORT=Number(process.env.PORT||3000);
if(!process.env.JWT_SECRET || process.env.JWT_SECRET.length<40) throw new Error('JWT_SECRET wajib minimal 40 karakter');
if(!process.env.DATABASE_URL) throw new Error('DATABASE_URL belum diatur');
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.PGSSLMODE==='require'?{rejectUnauthorized:true}:undefined});
app.set('trust proxy',1);
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'256kb'}));
if(process.env.CORS_ORIGIN) app.use(cors({origin:process.env.CORS_ORIGIN.split(',').map(x=>x.trim()),credentials:false}));
const authLimiter=rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:true,legacyHeaders:false});
const apiLimiter=rateLimit({windowMs:60*1000,limit:180,standardHeaders:true,legacyHeaders:false});
app.use('/api',apiLimiter);
const q=(s,p=[])=>pool.query(s,p);
async function init(){
 await q(`
 CREATE TABLE IF NOT EXISTS users(
   id BIGSERIAL PRIMARY KEY,
   username VARCHAR(16) NOT NULL,
   username_lower VARCHAR(16) NOT NULL UNIQUE,
   password_hash TEXT NOT NULL,
   created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE TABLE IF NOT EXISTS profiles(
   user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
   avatar JSONB NOT NULL DEFAULT '{}'::jsonb,
   updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE TABLE IF NOT EXISTS friend_requests(
   id BIGSERIAL PRIMARY KEY,
   from_user BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
   to_user BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
   status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted')),
   created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
   UNIQUE(from_user,to_user),
   CHECK(from_user<>to_user)
 );
 CREATE TABLE IF NOT EXISTS cloud_saves(
   user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
   data JSONB NOT NULL DEFAULT '{}'::jsonb,
   updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE INDEX IF NOT EXISTS idx_users_search ON users(username_lower);
 CREATE INDEX IF NOT EXISTS idx_friend_to ON friend_requests(to_user,status);
 `);
}
function issue(user){return jwt.sign({sub:String(user.id),username:user.username},process.env.JWT_SECRET,{expiresIn:'30d',issuer:'bloxy-online'});}
function needAuth(req,res,next){
 const h=req.headers.authorization||'',m=h.match(/^Bearer (.+)$/);
 if(!m)return res.status(401).json({error:'Silakan login terlebih dahulu.'});
 try{const d=jwt.verify(m[1],process.env.JWT_SECRET,{issuer:'bloxy-online'});req.user={id:Number(d.sub),username:d.username};next()}
 catch(e){return res.status(401).json({error:'Sesi login tidak valid atau kedaluwarsa.'})}
}
const userShape=r=>({id:String(r.id),username:r.username});
app.get('/api/health',(req,res)=>res.json({ok:true,service:'Bloxy Online',database:'connected'}));
app.post('/api/auth/register',authLimiter,async(req,res)=>{
 try{
  const username=String(req.body.username||'').trim(),password=String(req.body.password||'');
  if(!/^[A-Za-z0-9_.-]{3,16}$/.test(username))return res.status(400).json({error:'Username harus 3–16 karakter (huruf, angka, _ . -).'});
  if(password.length<8||password.length>128)return res.status(400).json({error:'Kata sandi harus 8–128 karakter.'});
  const hash=await bcrypt.hash(password,12);
  const r=await q('INSERT INTO users(username,username_lower,password_hash) VALUES($1,$2,$3) RETURNING id,username',[username,username.toLowerCase(),hash]);
  await q('INSERT INTO profiles(user_id) VALUES($1)',[r.rows[0].id]);
  res.status(201).json({token:issue(r.rows[0]),user:userShape(r.rows[0])});
 }catch(e){if(e.code==='23505')return res.status(409).json({error:'Username sudah digunakan.'});console.error(e);res.status(500).json({error:'Gagal membuat akun.'})}
});
app.post('/api/auth/login',authLimiter,async(req,res)=>{
 try{
  const username=String(req.body.username||'').trim().toLowerCase(),password=String(req.body.password||'');
  const r=await q('SELECT id,username,password_hash FROM users WHERE username_lower=$1',[username]);
  if(!r.rowCount||!(await bcrypt.compare(password,r.rows[0].password_hash)))return res.status(401).json({error:'Username atau kata sandi salah.'});
  res.json({token:issue(r.rows[0]),user:userShape(r.rows[0])});
 }catch(e){console.error(e);res.status(500).json({error:'Gagal login.'})}
});
app.get('/api/auth/me',needAuth,async(req,res)=>res.json({user:{id:String(req.user.id),username:req.user.username}}));
app.get('/api/players/search',needAuth,async(req,res)=>{
 const term=String(req.query.q||'').trim().toLowerCase();
 if(term.length<2)return res.json({players:[]});
 if(term.length>16)return res.status(400).json({error:'Kata pencarian terlalu panjang.'});
 try{
  const r=await q(`SELECT u.id,u.username,
   CASE WHEN EXISTS(SELECT 1 FROM friend_requests f WHERE f.status='accepted' AND ((f.from_user=$1 AND f.to_user=u.id) OR (f.to_user=$1 AND f.from_user=u.id))) THEN 'friends'
   WHEN EXISTS(SELECT 1 FROM friend_requests f WHERE f.from_user=$1 AND f.to_user=u.id AND f.status='pending') THEN 'outgoing'
   WHEN EXISTS(SELECT 1 FROM friend_requests f WHERE f.from_user=u.id AND f.to_user=$1 AND f.status='pending') THEN 'incoming'
   ELSE 'none' END AS friend_status
   FROM users u WHERE u.username_lower LIKE $2 AND u.id<>$1 ORDER BY u.username_lower LIMIT 30`,[req.user.id,term+'%']);
  res.json({players:r.rows.map(x=>({id:String(x.id),username:x.username,friend_status:x.friend_status}))});
 }catch(e){console.error(e);res.status(500).json({error:'Pencarian gagal.'})}
});
app.get('/api/friends',needAuth,async(req,res)=>{
 try{
  const [friends,incoming,outgoing]=await Promise.all([
   q(`SELECT f.id AS friendship_id,u.id AS user_id,u.username FROM friend_requests f JOIN users u ON u.id=CASE WHEN f.from_user=$1 THEN f.to_user ELSE f.from_user END WHERE f.status='accepted' AND (f.from_user=$1 OR f.to_user=$1) ORDER BY u.username_lower`,[req.user.id]),
   q(`SELECT f.id,u.username FROM friend_requests f JOIN users u ON u.id=f.from_user WHERE f.to_user=$1 AND f.status='pending' ORDER BY f.created_at DESC`,[req.user.id]),
   q(`SELECT f.id,u.username FROM friend_requests f JOIN users u ON u.id=f.to_user WHERE f.from_user=$1 AND f.status='pending' ORDER BY f.created_at DESC`,[req.user.id])
  ]);
  res.json({friends:friends.rows.map(x=>({id:String(x.friendship_id),user_id:String(x.user_id),username:x.username})),incoming:incoming.rows.map(x=>({id:String(x.id),username:x.username})),outgoing:outgoing.rows.map(x=>({id:String(x.id),username:x.username}))});
 }catch(e){console.error(e);res.status(500).json({error:'Gagal memuat teman.'})}
});
app.post('/api/friends/request',needAuth,async(req,res)=>{
 const target=Number(req.body.user_id);
 if(!Number.isSafeInteger(target)||target<=0)return res.status(400).json({error:'Pemain tidak valid.'});
 if(target===req.user.id)return res.status(400).json({error:'Tidak bisa menambahkan diri sendiri.'});
 try{
  const t=await q('SELECT id FROM users WHERE id=$1',[target]);if(!t.rowCount)return res.status(404).json({error:'Pemain tidak ditemukan.'});
  const reverse=await q("SELECT id FROM friend_requests WHERE from_user=$1 AND to_user=$2 AND status='pending'",[target,req.user.id]);
  if(reverse.rowCount){await q("UPDATE friend_requests SET status='accepted' WHERE id=$1",[reverse.rows[0].id]);return res.json({ok:true,status:'accepted'})}
  const exists=await q('SELECT id,status FROM friend_requests WHERE from_user=$1 AND to_user=$2',[req.user.id,target]);
  if(exists.rowCount)return res.status(409).json({error:exists.rows[0].status==='accepted'?'Sudah berteman.':'Permintaan sudah dikirim.'});
  await q('INSERT INTO friend_requests(from_user,to_user) VALUES($1,$2)',[req.user.id,target]);
  res.status(201).json({ok:true,status:'pending'});
 }catch(e){console.error(e);res.status(500).json({error:'Gagal mengirim permintaan.'})}
});
app.post('/api/friends/:id/accept',needAuth,async(req,res)=>{
 try{const r=await q("UPDATE friend_requests SET status='accepted' WHERE id=$1 AND to_user=$2 AND status='pending' RETURNING id",[Number(req.params.id),req.user.id]);if(!r.rowCount)return res.status(404).json({error:'Permintaan tidak ditemukan.'});res.json({ok:true})}
 catch(e){console.error(e);res.status(500).json({error:'Gagal menerima permintaan.'})}
});
app.delete('/api/friends/:id',needAuth,async(req,res)=>{
 try{const r=await q("DELETE FROM friend_requests WHERE id=$1 AND status='accepted' AND (from_user=$2 OR to_user=$2) RETURNING id",[Number(req.params.id),req.user.id]);if(!r.rowCount)return res.status(404).json({error:'Pertemanan tidak ditemukan.'});res.json({ok:true})}
 catch(e){console.error(e);res.status(500).json({error:'Gagal menghapus teman.'})}
});
app.get('/api/profile',needAuth,async(req,res)=>{
 const r=await q('SELECT avatar,updated_at FROM profiles WHERE user_id=$1',[req.user.id]);res.json({avatar:r.rows[0]?.avatar||{}});
});
app.put('/api/profile',needAuth,async(req,res)=>{
 const avatar=req.body.avatar;if(!avatar||typeof avatar!=='object'||Array.isArray(avatar)||JSON.stringify(avatar).length>12000)return res.status(400).json({error:'Data avatar tidak valid.'});
 await q('INSERT INTO profiles(user_id,avatar,updated_at) VALUES($1,$2,NOW()) ON CONFLICT(user_id) DO UPDATE SET avatar=EXCLUDED.avatar,updated_at=NOW()',[req.user.id,JSON.stringify(avatar)]);
 res.json({ok:true});
});
app.get('/api/save',needAuth,async(req,res)=>{
 const r=await q('SELECT data,updated_at FROM cloud_saves WHERE user_id=$1',[req.user.id]);res.json({data:r.rows[0]?.data||{},updated_at:r.rows[0]?.updated_at||null});
});
app.put('/api/save',needAuth,async(req,res)=>{
 const data=req.body.data;if(!data||typeof data!=='object'||Array.isArray(data)||JSON.stringify(data).length>180000)return res.status(400).json({error:'Data simpanan tidak valid atau terlalu besar.'});
 await q('INSERT INTO cloud_saves(user_id,data,updated_at) VALUES($1,$2,NOW()) ON CONFLICT(user_id) DO UPDATE SET data=EXCLUDED.data,updated_at=NOW()',[req.user.id,JSON.stringify(data)]);
 res.json({ok:true});
});
app.use(express.static(path.join(__dirname,'public'),{extensions:['html']}));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:'Kesalahan server.'})});
init().then(()=>app.listen(PORT,'0.0.0.0',()=>console.log('Bloxy Online listening on '+PORT))).catch(e=>{console.error('Database initialization failed',e);process.exit(1)});
