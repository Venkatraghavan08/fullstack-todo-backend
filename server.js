import express from 'express';
import mongoose from 'mongoose';
import cors from 'cors';
import dotenv from 'dotenv';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

dotenv.config();
const app = express();
app.use(cors());
app.use(express.json());

const MONGODB_URI = process.env.MONGODB_URI;
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'supersecretjwtkey';

/* Models */
const userSchema = new mongoose.Schema({ username: {type:String,unique:true,required:true}, password: {type:String,required:true}, role: {type:String, enum:['admin','user'], default:'user'} },{timestamps:true});
const taskSchema = new mongoose.Schema({ description: {type:String,required:true}, status:{type:String,enum:['pending','in-progress','completed'],default:'pending'}, assignedTo:{type:mongoose.Schema.Types.ObjectId,ref:'User',required:true}, createdBy:{type:mongoose.Schema.Types.ObjectId,ref:'User'} },{timestamps:true});
const requestSchema = new mongoose.Schema({ type:{type:String,enum:['leave','compensation','other'],default:'other'}, message:{type:String,required:true}, status:{type:String,enum:['pending','approved','rejected'],default:'pending'}, createdBy:{type:mongoose.Schema.Types.ObjectId,ref:'User',required:true} },{timestamps:true});
const User = mongoose.model('User', userSchema);
const Task = mongoose.model('Task', taskSchema);
const Request = mongoose.model('Request', requestSchema);

/* Auth middleware */
function auth(req,res,next){
  const token = (req.headers.authorization||'').replace('Bearer ','');
  if(!token) return res.status(401).json({error:'No token'});
  try{ req.user = jwt.verify(token, JWT_SECRET); next(); } catch(e){ return res.status(401).json({error:'Invalid token'}); }
}
const requireRole = role => (req,res,next)=> req.user?.role===role ? next(): res.status(403).json({error:'Forbidden'});

/* Auth routes */
app.post('/api/auth/register', async (req,res)=>{
  try{ const {username,password,role} = req.body;
    if(!username||!password) return res.status(400).json({error:'username & password required'});
    if(role && !['admin','user'].includes(role)) return res.status(400).json({error:'Invalid role'});
    if(await User.findOne({username})) return res.status(409).json({error:'Username exists'});
    const hash = await bcrypt.hash(password,10);
    const u = await User.create({username,password:hash,role:role||'user'});
    res.status(201).json({id:u._id,username:u.username,role:u.role});
  }catch(e){ res.status(500).json({error:e.message}); }
});
app.post('/api/auth/login', async (req,res)=>{
  try{ const {username,password}=req.body; const u=await User.findOne({username});
    if(!u) return res.status(401).json({error:'Invalid credentials'});
    const ok = await bcrypt.compare(password,u.password); if(!ok) return res.status(401).json({error:'Invalid credentials'});
    const payload = {id:u._id.toString(), role:u.role, username:u.username};
    const token = jwt.sign(payload, JWT_SECRET, {expiresIn:'7d'});
    res.json({token, user: payload});
  }catch(e){ res.status(500).json({error:e.message}); }
});

/* Tasks */
app.post('/api/tasks', auth, requireRole('admin'), async (req,res)=>{
  try{ const {description,assignedTo}=req.body; if(!description||!assignedTo) return res.status(400).json({error:'description & assignedTo required'});
    const t = await Task.create({description,assignedTo,createdBy:req.user.id});
    res.status(201).json(await t.populate('assignedTo','username role'));
  }catch(e){ res.status(500).json({error:e.message}); }
});
app.get('/api/tasks/me', auth, async (req,res)=>{
  try{ const filter = req.user.role==='admin'? {}: {assignedTo:req.user.id};
    const list = await Task.find(filter).populate('assignedTo','username role').sort({createdAt:-1});
    res.json(list);
  }catch(e){ res.status(500).json({error:e.message}); }
});
app.put('/api/tasks/:id', auth, async (req,res)=>{
  try{ const {status}=req.body; if(!['pending','in-progress','completed'].includes(status)) return res.status(400).json({error:'Invalid status'});
    const t = await Task.findById(req.params.id); if(!t) return res.status(404).json({error:'Task not found'});
    if(req.user.role!=='admin' && String(t.assignedTo)!==req.user.id) return res.status(403).json({error:'Forbidden'});
    t.status=status; await t.save(); res.json(await t.populate('assignedTo','username role'));
  }catch(e){ res.status(500).json({error:e.message}); }
});

/* Requests */
app.post('/api/requests', auth, async (req,res)=>{
  try{ const {type='other', message}=req.body; if(!message) return res.status(400).json({error:'message required'});
    const r = await Request.create({type,message,createdBy:req.user.id}); res.status(201).json(r);
  }catch(e){ res.status(500).json({error:e.message}); }
});
app.get('/api/requests/me', auth, async (req,res)=>{
  try{ const list = await Request.find({createdBy:req.user.id}).sort({createdAt:-1}); res.json(list);
  }catch(e){ res.status(500).json({error:e.message}); }
});
app.get('/api/requests', auth, requireRole('admin'), async (req,res)=>{
  try{ const list = await Request.find().populate('createdBy','username').sort({createdAt:-1}); res.json(list);
  }catch(e){ res.status(500).json({error:e.message}); }
});
app.put('/api/requests/:id', auth, requireRole('admin'), async (req,res)=>{
  try{ const {status='approved'}=req.body; if(!['approved','rejected','pending'].includes(status)) return res.status(400).json({error:'Invalid status'});
    const r = await Request.findById(req.params.id); if(!r) return res.status(404).json({error:'Not found'});
    r.status=status; await r.save(); res.json(r);
  }catch(e){ res.status(500).json({error:e.message}); }
});

async function start(){ await mongoose.connect(MONGODB_URI); app.listen(PORT,()=>console.log(`API on :${PORT}`)); }
start().catch(e=>{ console.error('Start failed',e); process.exit(1); });
