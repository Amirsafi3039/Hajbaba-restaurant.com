import 'dotenv/config';
import express from 'express';
import session from 'express-session';
import SQLiteStoreFactory from 'better-sqlite3-session-store';
import Database from 'better-sqlite3';
import bcrypt from 'bcryptjs';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const dbFile = process.env.DB_FILE || './data/hajibaba.sqlite';
fs.mkdirSync(path.dirname(path.resolve(dbFile)), { recursive: true });
const db = new Database(dbFile);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS menu_items (id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL, price INTEGER NOT NULL CHECK(price>=0), active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, customer_name TEXT NOT NULL, phone TEXT NOT NULL, address TEXT NOT NULL, payment_method TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'جدید', total INTEGER NOT NULL, payment_status TEXT NOT NULL DEFAULT 'unpaid', authority TEXT, ref_id TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS order_items (id INTEGER PRIMARY KEY, order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE, menu_item_id INTEGER, title TEXT NOT NULL, quantity INTEGER NOT NULL, unit_price INTEGER NOT NULL);
`);
const orderColumns = db.prepare("PRAGMA table_info(orders)").all().map(c => c.name);
if (!orderColumns.includes('payment_status')) db.exec("ALTER TABLE orders ADD COLUMN payment_status TEXT NOT NULL DEFAULT 'unpaid'");
if (!orderColumns.includes('authority')) db.exec("ALTER TABLE orders ADD COLUMN authority TEXT");
if (!orderColumns.includes('ref_id')) db.exec("ALTER TABLE orders ADD COLUMN ref_id TEXT");
db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_authority ON orders(authority) WHERE authority IS NOT NULL");

const seed = [
 ['چلو کباب گوسفندی','کباب گوسفندی همراه برنج ایرانی',488000],
 ['چلو کباب مرغی','مرغ زعفرانی و برنج',280000],
 ['چلو جوجه','جوجه کباب زعفرانی',439000],
 ['چلو میکس جوجه','ترکیب جوجه کباب و برنج',638000],
 ['چلو میکس کوبیده','کوبیده و جوجه کباب',384000],
 ['چلو مرغ','مرغ و برنج ایرانی',388000],
 ['چلو خورشت','قیمه، قورمه‌سبزی یا لوبیا سبز',229000],
 ['بادمجان','خوراک بادمجان ایرانی',189000],
 ['ماکارانی','ماکارانی مخصوص',149000],
 ['استامبولی پلو','استامبولی پلوی خانگی',149000]
];
if (db.prepare('SELECT COUNT(*) AS n FROM menu_items').get().n === 0) {
 const ins=db.prepare('INSERT INTO menu_items(title,description,price) VALUES(?,?,?)');
 seed.forEach(x=>ins.run(...x));
}
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
 console.error('SESSION_SECRET must be set to a random value of at least 32 characters.');
 process.exit(1);
}
if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD_HASH) {
 console.error('Set ADMIN_USERNAME and ADMIN_PASSWORD_HASH in .env before starting.');
 process.exit(1);
}
const Store = SQLiteStoreFactory(session);
app.set('trust proxy', 1);
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'30kb'}));
app.use(session({
 secret:process.env.SESSION_SECRET,
 resave:false,saveUninitialized:false,
 cookie:{httpOnly:true,sameSite:'lax',secure:process.env.NODE_ENV==='production',maxAge:1000*60*60*8},
 store:new Store({client:db,expired: {clear:true, intervalMs:900000}})
}));
app.use('/api/admin/login',rateLimit({windowMs:15*60*1000,limit:8,standardHeaders:true,legacyHeaders:false}));

const adminOnly=(req,res,next)=>req.session?.admin?next():res.status(401).json({error:'ابتدا وارد حساب مدیر شوید.'});
const ZARINPAL_API = process.env.ZARINPAL_SANDBOX === 'true'
 ? 'https://sandbox.zarinpal.com/pg/v4/payment'
 : 'https://payment.zarinpal.com/pg/v4/payment';
async function zarinpalPost(pathname, payload) {
 const response = await fetch(`${ZARINPAL_API}/${pathname}.json`, {
  method:'POST', headers:{'Content-Type':'application/json','Accept':'application/json'},
  body:JSON.stringify(payload), signal:AbortSignal.timeout(15000)
 });
 const data = await response.json().catch(()=>({}));
 if (!response.ok) throw new Error(`ZarinPal HTTP ${response.status}`);
 return data;
}
function paymentError(data) {
 const code=data?.errors?.code ?? data?.data?.code ?? 'unknown';
 return `پاسخ ناموفق زرین‌پال (کد ${code})`;
}
const menuPublic=()=>db.prepare('SELECT id,title,description,price FROM menu_items WHERE active=1 ORDER BY id').all();

app.get('/api/menu',(req,res)=>res.json({menu:menuPublic()}));
app.post('/api/orders',async (req,res)=>{
 const {name,phone,address,pay,items}=req.body||{};
 if(typeof name!=='string'||name.trim().length<2||name.length>100) return res.status(400).json({error:'نام معتبر وارد کنید.'});
 if(typeof phone!=='string'||phone.trim().length<6||phone.length>30) return res.status(400).json({error:'شماره تماس معتبر وارد کنید.'});
 if(typeof address!=='string'||address.trim().length<5||address.length>500) return res.status(400).json({error:'آدرس معتبر وارد کنید.'});
 if(!Array.isArray(items)||items.length<1||items.length>20) return res.status(400).json({error:'سبد خرید معتبر نیست.'});
 if(!['cash','online'].includes(pay)) return res.status(400).json({error:'روش پرداخت معتبر نیست.'});
 const get=db.prepare('SELECT id,title,price FROM menu_items WHERE id=? AND active=1');
 let total=0, lines=[];
 for(const item of items){
  const row=get.get(Number(item.menuId)),qty=Number(item.quantity);
  if(!row||!Number.isInteger(qty)||qty<1||qty>30) return res.status(400).json({error:'یکی از اقلام سفارش معتبر نیست.'});
  total+=row.price*qty;lines.push({...row,quantity:qty});
 }
 const id=crypto.randomUUID();
 const tx=db.transaction(()=>{
  db.prepare('INSERT INTO orders(id,customer_name,phone,address,payment_method,total,payment_status) VALUES(?,?,?,?,?,?,?)').run(id,name.trim(),phone.trim(),address.trim(),pay,total,pay==='online'?'pending':'unpaid');
  const ins=db.prepare('INSERT INTO order_items(order_id,menu_item_id,title,quantity,unit_price) VALUES(?,?,?,?,?)');
  lines.forEach(x=>ins.run(id,x.id,x.title,x.quantity,x.price));
 });
 tx();

 if(pay==='cash') return res.status(201).json({orderId:id,paymentStatus:'پرداخت هنگام تحویل'});
 if(!process.env.ZARINPAL_MERCHANT_ID || !process.env.PUBLIC_BASE_URL) {
  db.prepare("UPDATE orders SET payment_status='gateway_not_configured' WHERE id=?").run(id);
  return res.status(503).json({error:'درگاه هنوز توسط مدیر رستوران پیکربندی نشده است. سفارش ثبت شده؛ لطفاً با رستوران تماس بگیرید.'});
 }
 try {
  // Menu prices are stored in Toman. ZarinPal v4's default currency is Rial.
  const amountRial=total*10;
  if(!Number.isSafeInteger(amountRial)) throw new Error('مبلغ سفارش خارج از محدوده مجاز است.');
  const callbackUrl=new URL('/api/payments/zarinpal/callback',process.env.PUBLIC_BASE_URL).toString();
  const result=await zarinpalPost('request',{
   merchant_id:process.env.ZARINPAL_MERCHANT_ID,
   amount:amountRial,
   description:`پرداخت سفارش حاج بابا ${id.slice(0,8)}`,
   callback_url:callbackUrl,
   metadata:{mobile:phone.trim(),order_id:id}
  });
  if(result?.data?.code!==100 || !result?.data?.authority) throw new Error(paymentError(result));
  const authority=result.data.authority;
  db.prepare("UPDATE orders SET authority=?,payment_status='pending' WHERE id=?").run(authority,id);
  const gatewayBase=process.env.ZARINPAL_SANDBOX==='true'?'https://sandbox.zarinpal.com/pg/StartPay/':'https://payment.zarinpal.com/pg/StartPay/';
  return res.status(201).json({orderId:id,redirectUrl:gatewayBase+encodeURIComponent(authority),paymentStatus:'pending'});
 } catch(error) {
  db.prepare("UPDATE orders SET payment_status='gateway_error' WHERE id=?").run(id);
  console.error('ZarinPal request failed for order',id,error.message);
  return res.status(502).json({error:'ارتباط با درگاه پرداخت برقرار نشد. سفارش ذخیره شده اما پرداخت انجام نشده است.'});
 }
});

app.get('/api/payments/zarinpal/callback',async (req,res)=>{
 const authority=String(req.query.Authority||'');
 const status=String(req.query.Status||'');
 const order=db.prepare('SELECT * FROM orders WHERE authority=?').get(authority);
 const page=(heading,message)=>res.status(200).type('html').send(`<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${heading}</title><body style="font-family:sans-serif;background:#111;color:#eee;max-width:620px;margin:12vh auto;padding:24px;text-align:center"><h1 style="color:#d5ad55">${heading}</h1><p>${message}</p><a style="color:#d5ad55" href="/">بازگشت به سایت حاج بابا</a></body></html>`);
 if(!order) return page('سفارش پیدا نشد','برای پیگیری با رستوران تماس بگیرید.');
 if(order.payment_status==='paid') return page('پرداخت قبلاً تأیید شده',`کد پیگیری: ${order.ref_id||'ثبت شده'}`);
 if(status!=='OK') {
  db.prepare("UPDATE orders SET payment_status='cancelled' WHERE id=? AND payment_status='pending'").run(order.id);
  return page('پرداخت انجام نشد','پرداخت توسط درگاه تأیید نشد. سفارش شما پرداخت‌شده محسوب نمی‌شود.');
 }
 try {
  const result=await zarinpalPost('verify',{
   merchant_id:process.env.ZARINPAL_MERCHANT_ID,
   amount:order.total*10,
   authority
  });
  const code=result?.data?.code;
  if(code===100 || code===101) {
   const refId=String(result.data.ref_id||'');
   db.prepare("UPDATE orders SET payment_status='paid',ref_id=? WHERE id=? AND payment_status='pending'").run(refId,order.id);
   return page('پرداخت موفق',`پرداخت سفارش شما تأیید شد. کد پیگیری: ${refId||'ثبت شده'}`);
  }
  db.prepare("UPDATE orders SET payment_status='failed' WHERE id=? AND payment_status='pending'").run(order.id);
  console.error('ZarinPal verify rejected order',order.id,paymentError(result));
  return page('تأیید پرداخت ناموفق بود','درگاه پرداخت را تأیید نکرد. لطفاً با رستوران تماس بگیرید.');
 } catch(error) {
  console.error('ZarinPal verify error',order.id,error.message);
  return page('بررسی پرداخت در حال حاضر ممکن نیست','وضعیت پرداخت هنوز قطعی نیست. از پرداخت مجدد خودداری کنید و برای بررسی با رستوران تماس بگیرید.');
 }
});

app.post('/api/admin/login',(req,res)=>{
 const {username,password}=req.body||{};
 const ok=typeof username==='string'&&typeof password==='string'&&username===process.env.ADMIN_USERNAME&&bcrypt.compareSync(password,process.env.ADMIN_PASSWORD_HASH);
 if(!ok)return res.status(401).json({error:'نام کاربری یا رمز عبور اشتباه است.'});
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:'خطای ورود'});req.session.admin=true;res.json({ok:true});});
});
app.post('/api/admin/logout',adminOnly,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/admin/stats',adminOnly,(req,res)=>{
 const totalOrders=db.prepare('SELECT COUNT(*) n FROM orders').get().n;
 const newOrders=db.prepare("SELECT COUNT(*) n FROM orders WHERE status='جدید'").get().n;
 const salesTotal=db.prepare("SELECT COALESCE(SUM(total),0) n FROM orders WHERE status!='لغو شد'").get().n;
 res.json({totalOrders,newOrders,salesTotal});
});
app.get('/api/admin/orders',adminOnly,(req,res)=>{
 const orders=db.prepare('SELECT * FROM orders ORDER BY created_at DESC').all().map(o=>({...o,items:db.prepare('SELECT title,quantity,unit_price FROM order_items WHERE order_id=?').all(o.id)}));
 res.json({orders});
});
app.patch('/api/admin/orders/:id',adminOnly,(req,res)=>{
 const allowed=['جدید','در حال آماده‌سازی','آماده ارسال','تحویل شد','لغو شد'];
 if(!allowed.includes(req.body?.status))return res.status(400).json({error:'وضعیت نامعتبر است.'});
 const result=db.prepare('UPDATE orders SET status=? WHERE id=?').run(req.body.status,req.params.id);
 if(!result.changes)return res.status(404).json({error:'سفارش پیدا نشد.'});
 res.json({ok:true});
});
app.get('/api/admin/menu',adminOnly,(req,res)=>res.json({menu:db.prepare('SELECT id,title,description,price FROM menu_items ORDER BY id').all()}));
app.patch('/api/admin/menu/:id',adminOnly,(req,res)=>{
 const price=Number(req.body?.price);
 if(!Number.isSafeInteger(price)||price<0||price>1000000000)return res.status(400).json({error:'قیمت معتبر نیست.'});
 const result=db.prepare('UPDATE menu_items SET price=? WHERE id=?').run(price,Number(req.params.id));
 if(!result.changes)return res.status(404).json({error:'غذا پیدا نشد.'});
 res.json({ok:true});
});
app.use(express.static(path.join(__dirname,'public')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
const port=Number(process.env.PORT||3000);
app.listen(port,()=>console.log(`Hajibaba site listening on http://localhost:${port}`));
