const express = require('express');
const { getOrder, listOrders } = require('./orders');
const { cached } = require('./cache');

const app = express();
app.use(express.json());

app.get('/api/orders', async (req, res, next) => {
  try {
    const orders = await listOrders(Number(req.query.limit) || 50);
    res.json(orders);
  } catch (err) {
    next(err);
  }
});

app.get('/api/orders/:id', async (req, res, next) => {
  try {
    const order = await cached(`order:${req.params.id}`, () => getOrder(req.params.id));
    if (!order) return res.status(404).json({ error: 'order not found' });
    res.json(order);
  } catch (err) {
    next(err);
  }
});

app.use((err, req, res, next) => {
  console.error(`${new Date().toISOString()} ERROR [shop] order ${req.params.id} failed\n${err.stack}`);
  res.status(500).json({ error: 'internal error' });
});

app.listen(process.env.PORT || 3000, () => {
  console.log(`${new Date().toISOString()} INFO [shop] listening on ${process.env.PORT || 3000}`);
});
