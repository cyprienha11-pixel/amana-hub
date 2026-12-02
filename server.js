const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");

const app = express();

app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 3000;
const PI_API_BASE = "https://api.minepi.com/v2";
const PI_API_KEY = process.env.PI_API_KEY;

// NEON DATABASE CONNECTION
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: {
    rejectUnauthorized: false
  },
  max: 5
});

// HEALTH CHECK
app.get("/", (req, res) => {
  res.json({
    app: "AMANA HUB",
    status: "Backend is running",
    message: "Connect • Trade • Earn"
  });
});

// DATABASE STATUS
app.get("/api/db/status", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT NOW() AS database_time"
    );

    res.json({
      app: "AMANA HUB",
      database: "Connected",
      time: result.rows[0].database_time
    });

  } catch (error) {
    console.error("Database connection error:", error.message);

    res.status(500).json({
      database: "Connection failed"
    });
  }
});

// VERIFY PI USER
app.get("/api/auth/verify", async (req, res) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        error: "Authorization token is required"
      });
    }

    const response = await fetch(`${PI_API_BASE}/me`, {
      headers: {
        Authorization: authHeader
      }
    });

    const data = await response.json();

    res.status(response.status).json(data);

  } catch (error) {
    res.status(500).json({
      error: error.message
    });
  }
});

// VERIFY AMANA HUB ADMIN
async function verifyAdmin(req, res) {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      res.status(401).json({
        error: "Pi authentication required"
      });
      return false;
    }

    const piResponse = await fetch(`${PI_API_BASE}/me`, {
      headers: {
        Authorization: authHeader
      }
    });

    if (!piResponse.ok) {
      res.status(401).json({
        error: "Invalid Pi authentication"
      });
      return false;
    }

    const piUser = await piResponse.json();

    if (
      !process.env.ADMIN_PI_UID ||
      piUser.uid !== process.env.ADMIN_PI_UID
    ) {
      res.status(403).json({
        error: "Admin access denied"
      });
      return false;
    }

    return true;

  } catch (error) {
    console.error("Admin verification error:", error.message);

    res.status(500).json({
      error: "Admin verification failed"
    });

    return false;
  }
}

// GET AGENT APPLICATIONS - ADMIN ONLY
app.get("/api/admin/agents/applications", async (req, res) => {
  try {
    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const result = await pool.query(
      `SELECT
        id,
        pi_username,
        name,
        phone,
        location,
        product,
        experience,
        status,
        application_date,
        created_at
      FROM agent_applications
      ORDER BY created_at DESC`
    );

    res.json({
      success: true,
      applications: result.rows
    });

  } catch (error) {
    console.error("Admin applications error:", error.message);

    res.status(500).json({
      error: "Failed to retrieve applications"
    });
  }
});

// SUBMIT AGENT APPLICATION - DUPLICATE PROTECTION
app.post("/api/agents/applications", async (req, res) => {
  try {

    // 1. Verify Pi authentication
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        success: false,
        error: "Pi authentication required"
      });
    }

    const piResponse = await fetch(`${PI_API_BASE}/me`, {
      headers: {
        Authorization: authHeader
      }
    });

    if (!piResponse.ok) {
      return res.status(401).json({
        success: false,
        error: "Invalid Pi authentication"
      });
    }

    const piUser = await piResponse.json();

    if (!piUser.uid || !piUser.username) {
      return res.status(401).json({
        success: false,
        error: "Pi user verification failed"
      });
    }

    // 2. Validate application information
    const {
      name,
      phone,
      location,
      product,
      experience
    } = req.body;

    if (
      typeof name !== "string" ||
      typeof phone !== "string" ||
      typeof location !== "string" ||
      !name.trim() ||
      !phone.trim() ||
      !location.trim()
    ) {
      return res.status(400).json({
        success: false,
        error: "Name, phone and location are required"
      });
    }

    // 3. Check existing active application
    const existing = await pool.query(
      `SELECT id, status, created_at
       FROM agent_applications
       WHERE pi_user_id = $1
       AND status <> 'REJECTED'
       ORDER BY created_at DESC
       LIMIT 1`,
      [piUser.uid]
    );

    if (existing.rowCount > 0) {

      return res.status(409).json({
        success: false,
        duplicate: true,
        message: "You already have an active Agent Application.",
        application: existing.rows[0]
      });

    }

    // 4. Generate unique application ID
    const applicationId =
      "APP-" + Date.now() + "-" +
      Math.floor(Math.random() * 10000);

    // 5. Save new application
    const result = await pool.query(
      `INSERT INTO agent_applications
      (
        id,
        pi_user_id,
        pi_username,
        name,
        phone,
        location,
        product,
        experience,
        status,
        application_date
      )
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'PENDING',$9)
      RETURNING id, status, created_at`,
      [
        applicationId,
        piUser.uid,
        piUser.username,
        name.trim(),
        phone.trim(),
        location.trim(),
        product || "",
        experience || "",
        new Date().toISOString()
      ]
    );

    return res.status(201).json({
      success: true,
      duplicate: false,
      message: "Agent application submitted successfully",
      application: result.rows[0]
    });

  } catch (error) {

    // 6. Protect against simultaneous duplicate submissions
    if (error.code === "23505") {

      return res.status(409).json({
        success: false,
        duplicate: true,
        message: "You already have an active Agent Application."
      });

    }

    console.error(
      "Agent application error:",
      error.message
    );

    return res.status(500).json({
      success: false,
      error: "Failed to submit agent application"
    });

  }
});
// GET MY AGENT APPLICATION STATUS
app.get("/api/agents/application/me", async (req, res) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        success: false,
        error: "Pi authentication required"
      });
    }

    const piResponse = await fetch(`${PI_API_BASE}/me`, {
      headers: {
        Authorization: authHeader
      }
    });

    if (!piResponse.ok) {
      return res.status(401).json({
        success: false,
        error: "Invalid Pi authentication"
      });
    }

    const piUser = await piResponse.json();

    if (!piUser.uid) {
      return res.status(401).json({
        success: false,
        error: "Pi user verification failed"
      });
    }

    const result = await pool.query(
      `SELECT
        id,
        pi_username,
        name,
        status,
        application_date
       FROM agent_applications
       WHERE pi_user_id = $1
       AND status <> 'REJECTED'
       ORDER BY created_at DESC
       LIMIT 1`,
      [piUser.uid]
    );

    return res.json({
      success: true,
      application: result.rows[0] || null
    });

  } catch (error) {
    console.error(
      "My agent application error:",
      error.message
    );

    return res.status(500).json({
      success: false,
      error: "Failed to retrieve agent application"
    });
  }
});
// APPROVE OR REJECT AGENT APPLICATION
app.patch("/api/admin/agents/applications/:id/status", async (req, res) => {
  try {
    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const applicationId = req.params.id;
    const { status } = req.body;

    if (!["APPROVED", "REJECTED"].includes(status)) {
      return res.status(400).json({
        error: "Status must be APPROVED or REJECTED"
      });
    }

    const result = await pool.query(
      `UPDATE agent_applications
       SET status = $1,
           updated_at = NOW()
       WHERE id = $2
       RETURNING id, status, updated_at`,
      [status, applicationId]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({
        error: "Agent application not found"
      });
    }

    res.json({
      success: true,
      message: "Agent application status updated successfully",
      application: result.rows[0]
    });

  } catch (error) {
    console.error("Agent status update error:", error.message);

    res.status(500).json({
      error: "Failed to update agent application status"
    });
  }
});

// APPROVE PI PAYMENT
app.post("/api/payments/approve", async (req, res) => {
  try {
    if (!PI_API_KEY) {
      return res.status(500).json({
        error: "PI_API_KEY is not configured on the server"
      });
    }

    const { paymentId } = req.body;

    if (!paymentId) {
      return res.status(400).json({
        error: "paymentId is required"
      });
    }

    const response = await fetch(
      `${PI_API_BASE}/payments/${paymentId}/approve`,
      {
        method: "POST",
        headers: {
          Authorization: `Key ${PI_API_KEY}`
        }
      }
    );

    const data = await response.json();

    res.status(response.status).json(data);

  } catch (error) {
    res.status(500).json({
      error: error.message
    });
  }
});

// COMPLETE PI PAYMENT
app.post("/api/payments/complete", async (req, res) => {
  try {
    if (!PI_API_KEY) {
      return res.status(500).json({
        error: "PI_API_KEY is not configured on the server"
      });
    }

    const { paymentId, txid } = req.body;

    if (!paymentId || !txid) {
      return res.status(400).json({
        error: "paymentId and txid are required"
      });
    }

    const response = await fetch(
      `${PI_API_BASE}/payments/${paymentId}/complete`,
      {
        method: "POST",
        headers: {
          Authorization: `Key ${PI_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          txid: txid
        })
      }
    );

    const data = await response.json();

    res.status(response.status).json(data);

  } catch (error) {
    res.status(500).json({
      error: error.message
    });
  }
});
// SUBMIT AGENT SALE - SAVE TO NEON
app.post("/api/agents/sales", async (req, res) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        error: "Pi authentication required"
      });
    }

    const piResponse = await fetch(`${PI_API_BASE}/me`, {
      headers: {
        Authorization: authHeader
      }
    });

    if (!piResponse.ok) {
      return res.status(401).json({
        error: "Invalid Pi authentication"
      });
    }

    const piUser = await piResponse.json();

    if (!piUser.uid || !piUser.username) {
      return res.status(401).json({
        error: "Pi user verification failed"
      });
    }

    const agent = await pool.query(
      `SELECT id
       FROM agent_applications
       WHERE pi_user_id = $1
       AND status = 'APPROVED'
       LIMIT 1`,
      [piUser.uid]
    );

    if (agent.rowCount === 0) {
      return res.status(403).json({
        error: "Only approved agents can submit sales"
      });
    }

    const { productId, quantity } = req.body;

    const products = {
      monti7: "MONTI 7-in-1",
      composite: "MONTI Composite Flour",
      super: "MONTI Super 5K"
    };

    const productName = products[productId];
    const kg = Number(quantity);

    if (!productName || !Number.isFinite(kg) || kg <= 0) {
      return res.status(400).json({
        error: "Invalid product or quantity"
      });
    }

    const commission = kg * 300;

    const saleId =
      "SALE-" + Date.now() + "-" +
      Math.floor(Math.random() * 100000);

    const result = await pool.query(
      `INSERT INTO agent_sales
      (
        id,
        pi_user_id,
        pi_username,
        product_id,
        product_name,
        quantity,
        sales_value,
        commission,
        status
      )
      VALUES ($1,$2,$3,$4,$5,$6,0,$7,'PENDING')
      RETURNING *`,
      [
        saleId,
        piUser.uid,
        piUser.username,
        productId,
        productName,
        kg,
        commission
      ]
    );

    res.status(201).json({
      success: true,
      message: "Agent sale submitted successfully",
      sale: result.rows[0]
    });

  } catch (error) {
    console.error("Agent sale submission error:", error.message);

    res.status(500).json({
      error: "Failed to submit agent sale"
    });
  }
});

// GET ALL AGENT SALES - ADMIN ONLY
app.get("/api/admin/agents/sales", async (req, res) => {
  try {
    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const result = await pool.query(
      `SELECT
        id,
        pi_user_id,
        pi_username,
        product_id,
        product_name,
        quantity,
        sales_value,
        commission,
        status,
        created_at
      FROM agent_sales
      ORDER BY created_at DESC`
    );

    res.json({
      success: true,
      sales: result.rows
    });

  } catch (error) {
    console.error("Admin sales error:", error.message);

    res.status(500).json({
      error: "Failed to retrieve agent sales"
    });
  }
});

// APPROVE OR REJECT AGENT SALE - ADMIN ONLY
app.patch("/api/admin/agents/sales/:id/status", async (req, res) => {
  try {
    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const saleId = req.params.id;
    const { status } = req.body;

    if (!["VERIFIED", "REJECTED"].includes(status)) {
      return res.status(400).json({
        error: "Status must be VERIFIED or REJECTED"
      });
    }

    const result = await pool.query(
      `UPDATE agent_sales
       SET status = $1,
           updated_at = NOW()
       WHERE id = $2
       AND status = 'PENDING'
       RETURNING id, status, updated_at`,
      [status, saleId]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({
        error: "Pending agent sale not found"
      });
    }

    res.json({
      success: true,
      message: "Agent sale status updated successfully",
      sale: result.rows[0]
    });

  } catch (error) {
    console.error("Agent sale status update error:", error.message);

    res.status(500).json({
      error: "Failed to update agent sale status"
    });
  }
});

// GET MY AGENT SALES
app.get("/api/agents/sales", async (req, res) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        error: "Pi authentication required"
      });
    }

    const piResponse = await fetch(`${PI_API_BASE}/me`, {
      headers: {
        Authorization: authHeader
      }
    });

    if (!piResponse.ok) {
      return res.status(401).json({
        error: "Invalid Pi authentication"
      });
    }

    const piUser = await piResponse.json();

    if (!piUser.uid) {
      return res.status(401).json({
        error: "Pi user verification failed"
      });
    }

    const result = await pool.query(
      `SELECT
        id,
        product_id,
        product_name,
        quantity,
        sales_value,
        commission,
        status,
        created_at
       FROM agent_sales
       WHERE pi_user_id = $1
       ORDER BY created_at DESC`,
      [piUser.uid]
    );

    res.json({
      success: true,
      sales: result.rows
    });

  } catch (error) {
    console.error("Agent sales error:", error.message);

    res.status(500).json({
      error: "Failed to retrieve agent sales"
    });
  }
});

// ======================================
// AMANA HUB - PRODUCT MANAGEMENT API
// ======================================

// GET ACTIVE PRODUCTS - PUBLIC
app.get("/api/products", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT *
       FROM products
       WHERE active = TRUE
       ORDER BY created_at DESC`
    );

    res.json({
      success: true,
      products: result.rows
    });

  } catch (error) {
    console.error("Products error:", error.message);

    res.status(500).json({
      error: "Failed to retrieve products"
    });
  }
});

// GET ALL PRODUCTS - ADMIN ONLY
app.get("/api/admin/products", async (req, res) => {
  try {
    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const result = await pool.query(
      `SELECT *
       FROM products
       ORDER BY created_at DESC`
    );

    res.json({
      success: true,
      products: result.rows
    });

  } catch (error) {
    console.error("Admin products error:", error.message);

    res.status(500).json({
      error: "Failed to retrieve products"
    });
  }
});

// ADD NEW PRODUCT - ADMIN ONLY
app.post("/api/admin/products", async (req, res) => {
  try {
    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const {
      name,
      description,
      price,
      image_url
    } = req.body;

    if (!name || price === undefined || price === null) {
      return res.status(400).json({
        error: "Product name and price are required"
      });
    }

    const productPrice = Number(price);

    if (!Number.isFinite(productPrice) || productPrice < 0) {
      return res.status(400).json({
        error: "Invalid product price"
      });
    }

    const productId =
      "PROD-" + Date.now() + "-" +
      Math.floor(Math.random() * 10000);

    const result = await pool.query(
      `INSERT INTO products
      (id, name, description, price, image_url, active)
      VALUES ($1,$2,$3,$4,$5,TRUE)
      RETURNING *`,
      [
        productId,
        name.trim(),
        description || "",
        productPrice,
        image_url || ""
      ]
    );

    res.status(201).json({
      success: true,
      message: "Product added successfully",
      product: result.rows[0]
    });

  } catch (error) {
    console.error("Add product error:", error.message);

    res.status(500).json({
      error: "Failed to add product"
    });
  }
});

// UPDATE PRODUCT - ADMIN ONLY
app.patch("/api/admin/products/:id", async (req, res) => {
  try {
    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const allowedFields = [
      "name",
      "description",
      "price",
      "image_url",
      "active"
    ];

    const updates = [];
    const values = [];

    for (const key of allowedFields) {
      if (Object.prototype.hasOwnProperty.call(req.body, key)) {
        let value = req.body[key];

        if (key === "price") {
          value = Number(value);

          if (!Number.isFinite(value) || value < 0) {
            return res.status(400).json({
              error: "Invalid product price"
            });
          }
        }

        if (key === "active" && typeof value !== "boolean") {
          return res.status(400).json({
            error: "Active must be true or false"
          });
        }

        if (key === "name") {
          if (typeof value !== "string" || !value.trim()) {
            return res.status(400).json({
              error: "Invalid product name"
            });
          }

          value = value.trim();
        }

        values.push(value);
        updates.push(`${key} = $${values.length}`);
      }
    }

    if (updates.length === 0) {
      return res.status(400).json({
        error: "No product information provided"
      });
    }

    values.push(req.params.id);

    const result = await pool.query(
      `UPDATE products
       SET ${updates.join(", ")},
           updated_at = NOW()
       WHERE id = $${values.length}
       RETURNING *`,
      values
    );

    if (result.rowCount === 0) {
      return res.status(404).json({
        error: "Product not found"
      });
    }

    res.json({
      success: true,
      message: "Product updated successfully",
      product: result.rows[0]
    });

  } catch (error) {
    console.error("Update product error:", error.message);

    res.status(500).json({
      error: "Failed to update product"
    });
  }
});
// ACTIVATE OR DEACTIVATE PRODUCT - ADMIN ONLY
app.patch("/api/admin/products/:id/status", async (req, res) => {
  try {
    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const { active } = req.body;

    if (typeof active !== "boolean") {
      return res.status(400).json({
        error: "Active must be true or false"
      });
    }

    const result = await pool.query(
      `UPDATE products
       SET active = $1,
           updated_at = NOW()
       WHERE id = $2
       RETURNING *`,
      [active, req.params.id]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({
        error: "Product not found"
      });
    }

    res.json({
      success: true,
      message: active
        ? "Product activated successfully"
        : "Product deactivated successfully",
      product: result.rows[0]
    });

  } catch (error) {
    console.error("Product status error:", error.message);

    res.status(500).json({
      error: "Failed to update product status"
    });
  }
});
// ======================================
// AMANA HUB - CUSTOMER ORDERS API
// ======================================

// SUBMIT CUSTOMER ORDER - SAVE TO NEON
app.post("/api/orders", async (req, res) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        error: "Pi authentication required"
      });
    }

    const piResponse = await fetch(`${PI_API_BASE}/me`, {
      headers: {
        Authorization: authHeader
      }
    });

    if (!piResponse.ok) {
      return res.status(401).json({
        error: "Invalid Pi authentication"
      });
    }

    const piUser = await piResponse.json();

    if (!piUser.uid || !piUser.username) {
      return res.status(401).json({
        error: "Pi user verification failed"
      });
    }

    const {
      id,
      customer,
      phone,
      location,
      notes,
      items,
      total
    } = req.body;

    const orderTotal = Number(total);

    if (
      !id ||
      !customer ||
      !phone ||
      !location ||
      !Array.isArray(items) ||
      items.length === 0 ||
      !Number.isFinite(orderTotal) ||
      orderTotal <= 0
    ) {
      return res.status(400).json({
        error: "Invalid order information"
      });
    }

    const result = await pool.query(
      `INSERT INTO customer_orders
      (
        id,
        pi_user_id,
        pi_username,
        customer,
        phone,
        location,
        notes,
        items,
        total,
        status
      )
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'TEST SUBMITTED')
      RETURNING *`,
      [
        id,
        piUser.uid,
        piUser.username,
        customer.trim(),
        phone.trim(),
        location.trim(),
        notes || "",
        JSON.stringify(items),
        orderTotal
      ]
    );

    res.status(201).json({
      success: true,
      message: "Customer order saved successfully",
      order: result.rows[0]
    });

  } catch (error) {
    console.error("Customer order error:", error.message);

    res.status(500).json({
      error: "Failed to save customer order"
    });
  }
});

// GET MY CUSTOMER ORDERS
app.get("/api/orders", async (req, res) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        error: "Pi authentication required"
      });
    }

    const piResponse = await fetch(`${PI_API_BASE}/me`, {
      headers: {
        Authorization: authHeader
      }
    });

    if (!piResponse.ok) {
      return res.status(401).json({
        error: "Invalid Pi authentication"
      });
    }

    const piUser = await piResponse.json();

    if (!piUser.uid) {
      return res.status(401).json({
        error: "Pi user verification failed"
      });
    }

    const result = await pool.query(
      `SELECT *
       FROM customer_orders
       WHERE pi_user_id = $1
       ORDER BY created_at DESC`,
      [piUser.uid]
    );

    res.json({
      success: true,
      orders: result.rows
    });

  } catch (error) {
    console.error("My orders error:", error.message);

    res.status(500).json({
      error: "Failed to retrieve orders"
    });
  }
});

// GET ALL CUSTOMER ORDERS - ADMIN ONLY
app.get("/api/admin/orders", async (req, res) => {
  try {
    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const result = await pool.query(
      `SELECT *
       FROM customer_orders
       ORDER BY created_at DESC`
    );

    res.json({
      success: true,
      orders: result.rows
    });

  } catch (error) {
    console.error("Admin orders error:", error.message);

    res.status(500).json({
      error: "Failed to retrieve customer orders"
    });
  }
});
// UPDATE CUSTOMER ORDER STATUS - ADMIN ONLY

app.patch("/api/admin/orders/:id/status", async (req, res) => {

  try {

    const isAdmin = await verifyAdmin(req, res);

    if (!isAdmin) return;

    const orderId = req.params.id;
    const { status } = req.body;

    const allowedStatuses = [
      "PENDING",
      "CONFIRMED",
      "PROCESSING",
      "COMPLETED",
      "REJECTED"
    ];

    if (!allowedStatuses.includes(status)) {

      return res.status(400).json({
        error: "Invalid order status"
      });

    }

    const result = await pool.query(
      `UPDATE customer_orders
       SET status = $1
       WHERE id = $2
       RETURNING *`,
      [status, orderId]
    );

    if (result.rows.length === 0) {

      return res.status(404).json({
        error: "Customer order not found"
      });

    }

    res.json({
      success: true,
      message: "Customer order status updated successfully",
      order: result.rows[0]
    });

  } catch (error) {

    console.error("Update customer order error:", error.message);

    res.status(500).json({
      error: "Failed to update customer order status"
    });

  }

});
// START SERVER
app.listen(PORT, () => {
  console.log(`AMANA HUB backend running on port ${PORT}`);
});
