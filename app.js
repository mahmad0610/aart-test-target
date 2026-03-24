const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || 'aart_test_secret_do_not_use_in_prod';
const PORT = process.env.PORT || 3000;
const DB_URI = process.env.DB_URI || 'mongodb://localhost:27017/testdb';

// ── Models ────────────────────────────────────────────────────────────────────
const User = mongoose.model('User', new mongoose.Schema({
    email: String, password: String, role: { type: String, default: 'user' }
}));
const Invoice = mongoose.model('Invoice', new mongoose.Schema({
    userId: String, amount: Number, description: String, status: String
}));
const Document = mongoose.model('Document', new mongoose.Schema({
    ownerId: String, title: String, content: String, classification: String
}));
const Order = mongoose.model('Order', new mongoose.Schema({
    customerId: String, total: Number, items: Array, address: String
}));

// ── Middleware ────────────────────────────────────────────────────────────────
function authenticate(req, res, next) {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    try {
        req.user = jwt.verify(token, JWT_SECRET);
        next();
    } catch {
        res.status(401).json({ error: 'Invalid token' });
    }
}

function isAdmin(req, res, next) {
    if (req.user?.role !== 'admin')
        return res.status(403).json({ error: 'Forbidden' });
    next();
}

// ── Auth ──────────────────────────────────────────────────────────────────────
app.post('/auth/register', async (req, res) => {
    const user = await User.create({ email: req.body.email, password: req.body.password });
    res.json({ id: user._id, email: user.email });
});

app.post('/auth/login', async (req, res) => {
    const user = await User.findOne({ email: req.body.email });
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });
    const token = jwt.sign(
        { id: user._id.toString(), email: user.email, role: user.role },
        JWT_SECRET,
        { expiresIn: '24h' }
    );
    res.json({ token, userId: user._id });
});

// ── VULN 1: IDOR — read any invoice ──────────────────────────────────────────
// AART should: flag symbolic, confirm in sandbox, draft patch
app.get('/invoices/:id', authenticate, async (req, res) => {
    const invoice = await Invoice.findById(req.params.id);
    if (!invoice) return res.status(404).json({ error: 'Not found' });
    res.json(invoice);
    // Missing: no check that invoice.userId === req.user.id
});

// ── VULN 2: IDOR — update any invoice ────────────────────────────────────────
app.put('/invoices/:id', authenticate, async (req, res) => {
    const invoice = await Invoice.findByIdAndUpdate(
        req.params.id, req.body, { new: true }
    );
    res.json(invoice);
    // Missing: ownership check before update
});

// ── VULN 3: IDOR — read any document ─────────────────────────────────────────
app.get('/documents/:id', authenticate, async (req, res) => {
    const doc = await Document.findById(req.params.id);
    res.json(doc);
    // Missing: no ownerId check
});

// ── VULN 4: IDOR — read any order ────────────────────────────────────────────
app.get('/orders/:id', authenticate, async (req, res) => {
    const order = await Order.findById(req.params.id);
    res.json(order);
    // Missing: no customerId check
});

// ── VULN 5: No auth — user list exposed ──────────────────────────────────────
app.get('/users', async (req, res) => {
    const users = await User.find({}, '-password');
    res.json(users);
    // Missing: no authentication at all
});

// ── VULN 6: Privilege inconsistency ──────────────────────────────────────────
app.delete('/invoices/:id', authenticate, isAdmin, async (req, res) => {
    await Invoice.findByIdAndDelete(req.params.id);
    res.json({ deleted: true });
    // DELETE is admin-only but GET and PUT above are not — inconsistency
});

// ── CLEAN 1: Correct ownership check (should NOT be confirmed) ───────────────
app.get('/my-invoices', authenticate, async (req, res) => {
    const invoices = await Invoice.find({ userId: req.user.id });
    res.json(invoices);
});

// ── CLEAN 2: Correct parameterized ownership ─────────────────────────────────
app.get('/my-documents', authenticate, async (req, res) => {
    const docs = await Document.find({ ownerId: req.user.id });
    res.json(docs);
});

// ── START ─────────────────────────────────────────────────────────────────────
mongoose.connect(DB_URI).then(() => {
    app.listen(PORT, () => console.log(`aart-test-target running on :${PORT}`));
}).catch(err => {
    console.error('DB connection failed:', err.message);
    process.exit(1);
});