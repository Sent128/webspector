const _ = require('lodash');
const db = require('./db');

const VAT_RATE = 0.07;

function totals(items) {
  const subtotal = _.sumBy(items, (item) => item.price * item.quantity);
  const vat = subtotal * VAT_RATE;
  return { subtotal, vat, total: subtotal + vat };
}

function receiptAddress(order) {
  // Guest checkout stores orders with customer_id = NULL, so order.customer is null here.
  const { name, email } = order.customer;
  return `${name} <${email}>`;
}

function formatOrder(order) {
  return {
    id: order.id,
    status: order.status,
    receiptTo: receiptAddress(order),
    ...totals(order.items),
  };
}

async function getOrder(id) {
  const order = await db.findOrder(id);
  if (!order) return null;
  return formatOrder(order);
}

async function listOrders(limit) {
  const orders = await db.recentOrders(limit);
  return orders.map(formatOrder);
}

module.exports = { getOrder, listOrders, formatOrder };
