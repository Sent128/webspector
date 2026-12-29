const { Pool } = require('pg');

const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 10 });

const ORDER_COLUMNS = `
  o.id, o.status, o.created_at,
  CASE WHEN c.id IS NULL THEN NULL
       ELSE json_build_object('name', c.name, 'email', c.email) END AS customer,
  (SELECT json_agg(i) FROM order_items i WHERE i.order_id = o.id) AS items`;

async function findOrder(id) {
  const { rows } = await pool.query(
    `SELECT ${ORDER_COLUMNS} FROM orders o LEFT JOIN customers c ON c.id = o.customer_id WHERE o.id = $1`,
    [id],
  );
  return rows[0];
}

async function recentOrders(limit) {
  const { rows } = await pool.query(
    `SELECT ${ORDER_COLUMNS} FROM orders o LEFT JOIN customers c ON c.id = o.customer_id
     ORDER BY o.created_at DESC LIMIT $1`,
    [limit],
  );
  return rows;
}

module.exports = { findOrder, recentOrders };
