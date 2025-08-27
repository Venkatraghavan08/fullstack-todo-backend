import mongoose from 'mongoose';
import dotenv from 'dotenv';
import bcrypt from 'bcryptjs';
dotenv.config();
console.log('MONGODB_URI:', process.env.MONGODB_URI);
const uri = process.env.MONGODB_URI;
const userSchema = new mongoose.Schema({username:{type:String,unique:true},password:String,role:String});
const User = mongoose.model('User', userSchema);
(async ()=>{
  await mongoose.connect(uri);
  const ensure = async (u,role)=>{
    let x = await User.findOne({username:u});
    if(!x){ x = await User.create({username:u,password:await bcrypt.hash('1234',10),role}); console.log('Created',u,'/1234'); }
    else console.log('Exists',u);
  };
  await ensure('admin','admin'); await ensure('user','user');
  await mongoose.disconnect();
})().catch(e=>{console.error(e); process.exit(1);});
