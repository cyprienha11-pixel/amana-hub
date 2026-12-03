const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const multer = require("multer");
const { createClient } = require("@supabase/supabase-js");
const crypto = require("crypto");

const app = express();

app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 3000;
const PI_API_BASE = "https://api.minepi.com/v2";
const PI_API_KEY = process.env.PI_API_KEY;

// =====================================
// NEON DATABASE CONNECTION
// =====================================

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: {
    rejectUnauthorized: false
  },
  max: 5
});

// =====================================
// SUPABASE STORAGE CONNECTION
// =====================================

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SECRET_KEY
);

const STORAGE_BUCKET = "agent-documents";

// =====================================
// MULTER FILE UPLOAD CONFIGURATION
// =====================================

const storage = multer.memoryStorage();

const upload = multer({
  storage: storage,
  limits: {
    fileSize: 10 * 1024 * 1024,
    files: 6
  }
});

// =====================================
// HEALTH CHECK
// =====================================

app.get("/", (req, res) => {
  res.json({
    app: "AMANA HUB",
    status: "Backend is running",
    message: "Connect • Trade • Earn"
  });
});

// =====================================
// DATABASE STATUS
// =====================================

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

// =====================================
// VERIFY PI USER
// =====================================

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

    return res.status(response.status).json(data);

  } catch (error) {
    console.error("Pi auth verification error:", error.message);

    return res.status(500).json({
      error: "Pi authentication verification failed"
    });
  }
});

// =====================================
// VERIFY PI USER BEFORE PROTECTED ROUTES
// =====================================

async function verifyPiUser(req, res, next) {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        success: false,
        error: "Pi authentication required"
      });
    }

    const response = await fetch(`${PI_API_BASE}/me`, {
      headers: {
        Authorization: authHeader
      }
    });

    if (!response.ok) {
      return res.status(401).json({
        success: false,
        error: "Invalid Pi authentication"
      });
    }

    const piUser = await response.json();

    if (!piUser.uid || !piUser.username) {
      return res.status(401).json({
        success: false,
        error: "Pi user verification failed"
      });
    }

    req.piUser = piUser;

    next();

  } catch (error) {
    console.error("Pi verification error:", error.message);

    return res.status(500).json({
      success: false,
      error: "Pi authentication verification failed"
    });
  }
}

// =====================================
// VERIFY AMANA HUB ADMIN
// =====================================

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

// =====================================
// ADMIN AUTHENTICATION MIDDLEWARE
// =====================================

async function adminOnly(req, res, next) {
  const isAdmin = await verifyAdmin(req, res);

  if (!isAdmin) return;

  next();
}

// =====================================
// GET AGENT APPLICATIONS - ADMIN ONLY
// =====================================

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

    return res.json({
      success: true,
      applications: result.rows
    });

  } catch (error) {
    console.error("Admin applications error:", error.message);

    return res.status(500).json({
      error: "Failed to retrieve applications"
    });
  }
});

// =====================================
// GET MY AGENT APPLICATION
// =====================================

app.get(
  "/api/agents/application/me",
  verifyPiUser,
  async (req, res) => {
    try {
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
        WHERE pi_user_id = $1
        ORDER BY created_at DESC
        LIMIT 1`,
        [req.piUser.uid]
      );

      return res.json({
        success: true,
        application: result.rows[0] || null
      });

    } catch (error) {
      console.error("My agent application error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to retrieve agent application"
      });
    }
  }
);


// =====================================
// UPDATE AGENT APPLICATION STATUS
// ADMIN ONLY
// =====================================

app.patch(
  "/api/admin/agents/applications/:id/status",
  async (req, res) => {
    try {
      const isAdmin = await verifyAdmin(req, res);

      if (!isAdmin) return;

      const { status } = req.body;

      const allowedStatuses = [
        "APPROVED",
        "REJECTED"
      ];

      if (!allowedStatuses.includes(status)) {
        return res.status(400).json({
          success: false,
          error: "Invalid application status"
        });
      }

      const result = await pool.query(
        `UPDATE agent_applications
         SET status = $1
         WHERE id = $2
         RETURNING *`,
        [status, req.params.id]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({
          success: false,
          error: "Agent application not found"
        });
      }

      return res.json({
        success: true,
        message: "Application status updated",
        application: result.rows[0]
      });

    } catch (error) {
      console.error("Update application status error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to update application status"
      });
    }
  }
);


// =====================================
// VALIDATE UPLOADED DOCUMENT FILES
// CHECK REAL FILE SIGNATURES
// =====================================

function validateUploadedFile(file) {

  if (!file || !file.buffer) {
    return false;
  }

  const buffer = file.buffer;

  // JPEG
  const isJpeg =
    buffer.length >= 3 &&
    buffer[0] === 0xFF &&
    buffer[1] === 0xD8 &&
    buffer[2] === 0xFF;

  // PNG
  const isPng =
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4E &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0D &&
    buffer[5] === 0x0A &&
    buffer[6] === 0x1A &&
    buffer[7] === 0x0A;

  // PDF
  const isPdf =
    buffer.length >= 5 &&
    buffer.subarray(0, 5).toString() === "%PDF-";

  if (isJpeg && file.mimetype === "image/jpeg") {
    return "jpg";
  }

  if (isPng && file.mimetype === "image/png") {
    return "png";
  }

  if (isPdf && file.mimetype === "application/pdf") {
    return "pdf";
  }

  return false;
}


// =====================================
// SUBMIT AGENT APPLICATION WITH DOCUMENTS
// PI AUTHENTICATION REQUIRED
// =====================================

app.post(
  "/api/agents/applications/with-documents",
  verifyPiUser,
  upload.fields([
    { name: "idFront", maxCount: 1 },
    { name: "idBack", maxCount: 1 },
    { name: "profilePhoto", maxCount: 1 },
    { name: "experienceDocuments", maxCount: 3 }
  ]),
  async (req, res) => {

    const uploadedStoragePaths = [];
    let createdApplicationId = null;

    try {

      const {
        name,
        phone,
        location,
        product,
        experience,
        documentConsent
      } = req.body;

      // ---------------------------------
      // CHECK REQUIRED FORM INFORMATION
      // ---------------------------------

      if (
        !name ||
        !phone ||
        !location ||
        !product ||
        !experience
      ) {
        return res.status(400).json({
          success: false,
          error: "Please complete all required application fields"
        });
      }

      // ---------------------------------
      // CHECK DOCUMENT CONSENT
      // ---------------------------------

      if (documentConsent !== "true") {
        return res.status(400).json({
          success: false,
          error: "Document consent is required"
        });
      }

      const files = req.files || {};

      const idFront = files.idFront?.[0];
      const idBack = files.idBack?.[0];
      const profilePhoto = files.profilePhoto?.[0];

      const experienceDocuments =
        files.experienceDocuments || [];

      // ---------------------------------
      // CHECK REQUIRED DOCUMENTS
      // ---------------------------------

      if (!idFront || !idBack || !profilePhoto) {
        return res.status(400).json({
          success: false,
          error: "National ID front, National ID back and profile photo are required"
        });
      }

      // ---------------------------------
      // VALIDATE DOCUMENT FILES
      // ---------------------------------

      const allFiles = [
        idFront,
        idBack,
        profilePhoto,
        ...experienceDocuments
      ];

      for (const file of allFiles) {

        if (!validateUploadedFile(file)) {
          return res.status(400).json({
            success: false,
            error: "Invalid document file. Only genuine JPG, PNG and PDF files are accepted."
          });
        }
      }

      // ---------------------------------
      // CHECK EXISTING APPLICATION
      // ---------------------------------

      const existingApplication = await pool.query(
        `SELECT id, status
         FROM agent_applications
         WHERE pi_user_id = $1
           AND status IN ('PENDING', 'APPROVED')
         LIMIT 1`,
        [req.piUser.uid]
      );

      if (existingApplication.rows.length > 0) {
        return res.status(409).json({
          success: false,
          error: "You already have a pending or approved agent application"
        });
      }

      // ---------------------------------
      // CREATE APPLICATION ID
      // ---------------------------------

      const applicationId =
        "APP-" + Date.now() + "-" +
        crypto.randomBytes(3).toString("hex");

      createdApplicationId = applicationId;

      // ---------------------------------
      // SAVE APPLICATION IN NEON
      // ---------------------------------

      await pool.query(
        `INSERT INTO agent_applications (
          id,
          pi_user_id,
          pi_username,
          name,
          phone,
          location,
          product,
          experience,
          status,
          application_date,
          document_consent,
          document_consent_at
        )
        VALUES (
          $1, $2, $3, $4, $5, $6, $7, $8,
          'PENDING',
          NOW(),
          TRUE,
          NOW()
        )`,
        [
          applicationId,
          req.piUser.uid,
          req.piUser.username,
          name,
          phone,
          location,
          product,
          experience
        ]
      );

      // ---------------------------------
      // PREPARE DOCUMENTS FOR STORAGE
      // ---------------------------------

      const documents = [
        {
          type: "id_front",
          file: idFront
        },
        {
          type: "id_back",
          file: idBack
        },
        {
          type: "profile_photo",
          file: profilePhoto
        },
        ...experienceDocuments.map(file => ({
          type: "experience_document",
          file: file
        }))
      ];

      // ---------------------------------
      // UPLOAD DOCUMENTS TO PRIVATE STORAGE
      // ---------------------------------

      for (const document of documents) {

        const extension =
          validateUploadedFile(document.file);

        if (!extension) {
          throw new Error("Document validation failed");
        }

        const storagePath =
          applicationId + "/" +
          document.type + "/" +
          crypto.randomUUID() + "." +
          extension;

        const uploadResult = await supabase.storage
          .from(STORAGE_BUCKET)
          .upload(
            storagePath,
            document.file.buffer,
            {
              contentType: document.file.mimetype,
              upsert: false
            }
          );

        if (uploadResult.error) {
          throw new Error(
            "Supabase upload failed: " +
            uploadResult.error.message
          );
        }

        uploadedStoragePaths.push(storagePath);

        // ---------------------------------
        // SAVE DOCUMENT METADATA IN NEON
        // ---------------------------------

        await pool.query(
          `INSERT INTO agent_application_documents (
            application_id,
            document_type,
            storage_path,
            original_name,
            mime_type,
            file_size
          )
          VALUES ($1, $2, $3, $4, $5, $6)`,
          [
            applicationId,
            document.type,
            storagePath,
            document.file.originalname,
            document.file.mimetype,
            document.file.size
          ]
        );
      }

      // ---------------------------------
      // SUCCESS RESPONSE
      // ---------------------------------

      return res.status(201).json({
        success: true,
        message: "Agent application and documents submitted successfully",
        application: {
          id: applicationId,
          status: "PENDING"
        }
      });

    } catch (error) {

      console.error(
        "Agent application document upload error:",
        error.message
      );

      // ---------------------------------
      // CLEAN UP UPLOADED STORAGE FILES
      // ---------------------------------

      if (uploadedStoragePaths.length > 0) {

        try {
          await supabase.storage
            .from(STORAGE_BUCKET)
            .remove(uploadedStoragePaths);

        } catch (cleanupError) {
          console.error(
            "Storage cleanup error:",
            cleanupError.message
          );
        }
      }

      // ---------------------------------
      // REMOVE INCOMPLETE APPLICATION
      // ---------------------------------

      if (createdApplicationId) {

        try {
          await pool.query(
            `DELETE FROM agent_applications
             WHERE id = $1`,
            [createdApplicationId]
          );

        } catch (cleanupError) {
          console.error(
            "Application cleanup error:",
            cleanupError.message
          );
        }
      }

      return res.status(500).json({
        success: false,
        error: "Failed to submit agent application and documents"
      });
    }
  }
);

// =====================================
// ADMIN: VIEW AGENT APPLICATION DOCUMENTS
// PRIVATE SIGNED URLS
// =====================================

app.get(
  "/api/admin/agents/applications/:id/documents",
  adminOnly,
  async (req, res) => {
    try {
      const applicationId = req.params.id;

      const result = await pool.query(
        `SELECT
          id,
          document_type,
          storage_path,
          original_name,
          mime_type,
          file_size,
          created_at
        FROM agent_application_documents
        WHERE application_id = $1
        ORDER BY created_at ASC`,
        [applicationId]
      );

      const documents = [];

      for (const document of result.rows) {

        const signedResult = await supabase.storage
          .from(STORAGE_BUCKET)
          .createSignedUrl(
            document.storage_path,
            120
          );

        if (signedResult.error) {
          console.error(
            "Signed URL error:",
            signedResult.error.message
          );

          continue;
        }

        documents.push({
          id: document.id,
          documentType: document.document_type,
          originalName: document.original_name,
          mimeType: document.mime_type,
          fileSize: document.file_size,
          createdAt: document.created_at,
          signedUrl: signedResult.data.signedUrl,
          expiresInSeconds: 120
        });
      }

      return res.json({
        success: true,
        applicationId: applicationId,
        documents: documents
      });

    } catch (error) {
      console.error(
        "Admin document retrieval error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to retrieve application documents"
      });
    }
  }
);

// =====================================
// AGENT: UPLOAD DOCUMENTS TO EXISTING APPROVED APPLICATION
// =====================================

app.post(
  "/api/agents/application/me/documents",
  verifyPiUser,
  upload.fields([
    { name: "idFront", maxCount: 1 },
    { name: "idBack", maxCount: 1 },
    { name: "profilePhoto", maxCount: 1 },
    { name: "experienceDocuments", maxCount: 3 }
  ]),
  async (req, res) => {

    const uploadedPaths = [];
    const insertedPaths = [];

    try {

      if (req.body.documentConsent !== "true") {
        return res.status(400).json({
          success: false,
          error: "Document consent is required."
        });
      }

      // FIND EXISTING APPROVED APPLICATION
      const applicationResult = await pool.query(
        `SELECT id, status
         FROM agent_applications
         WHERE pi_user_id = $1
           AND status = 'APPROVED'
         ORDER BY created_at DESC
         LIMIT 1`,
        [req.piUser.uid]
      );

      if (applicationResult.rows.length === 0) {
        return res.status(404).json({
          success: false,
          error: "No approved Agent Application was found."
        });
      }

      const application = applicationResult.rows[0];
      const applicationId = application.id;

      const files = [
        {
          type: "id_front",
          file: req.files?.idFront?.[0]
        },
        {
          type: "id_back",
          file: req.files?.idBack?.[0]
        },
        {
          type: "profile_photo",
          file: req.files?.profilePhoto?.[0]
        },
        ...(req.files?.experienceDocuments || []).map(file => ({
          type: "experience_document",
          file
        }))
      ];

      if (
        !files[0].file ||
        !files[1].file ||
        !files[2].file
      ) {
        return res.status(400).json({
          success: false,
          error: "National ID front, back and profile photo are required."
        });
      }

      // VALIDATE FILES
      for (const item of files) {

        const extension = validateUploadedFile(item.file);

        if (!extension) {
          return res.status(400).json({
            success: false,
            error: "Invalid document file: " + item.file.originalname
          });
        }

        item.extension = extension;

      }

      // PREVENT DUPLICATE DOCUMENT TYPES
      const documentTypes = [
        ...new Set(files.map(item => item.type))
      ];

      const existingDocuments = await pool.query(
        `SELECT document_type
         FROM agent_application_documents
         WHERE application_id = $1
           AND document_type = ANY($2::text[])`,
        [applicationId, documentTypes]
      );

      if (existingDocuments.rows.length > 0) {
        return res.status(409).json({
          success: false,
          error: "Some document types have already been uploaded. Please contact AMANA HUB to replace them."
        });
      }

      // UPLOAD FILES TO PRIVATE SUPABASE STORAGE
      for (const item of files) {

        const file = item.file;

        const storagePath =
          applicationId + "/" +
          crypto.randomUUID() + "." +
          item.extension;

        const uploadResult = await supabase.storage
          .from(STORAGE_BUCKET)
          .upload(
            storagePath,
            file.buffer,
            {
              contentType: file.mimetype,
              upsert: false
            }
          );

        if (uploadResult.error) {
          throw new Error(uploadResult.error.message);
        }

        uploadedPaths.push(storagePath);

        // SAVE DOCUMENT METADATA IN NEON
        await pool.query(
          `INSERT INTO agent_application_documents
          (
            application_id,
            document_type,
            storage_path,
            original_name,
            mime_type,
            file_size
          )
          VALUES ($1, $2, $3, $4, $5, $6)`,
          [
            applicationId,
            item.type,
            storagePath,
            file.originalname,
            file.mimetype,
            file.size
          ]
        );

        insertedPaths.push(storagePath);

      }

      return res.json({
        success: true,
        message: "Documents uploaded successfully.",
        applicationId: applicationId,
        status: "APPROVED"
      });

    } catch (error) {

      console.error(
        "Existing agent document upload error:",
        error.message
      );

      // CLEAN UP PARTIAL DATABASE RECORDS
      if (insertedPaths.length > 0) {

        await pool.query(
          `DELETE FROM agent_application_documents
           WHERE storage_path = ANY($1::text[])`,
          [insertedPaths]
        ).catch(console.error);

      }

      // CLEAN UP PARTIAL STORAGE UPLOADS
      if (uploadedPaths.length > 0) {

        await supabase.storage
          .from(STORAGE_BUCKET)
          .remove(uploadedPaths)
          .catch(console.error);

      }

      return res.status(500).json({
        success: false,
        error: "Failed to upload agent documents."
      });

    }

  }
);
// =====================================
// PI PAYMENT APPROVAL
// =====================================

app.post("/api/payments/approve", async (req, res) => {
  try {
    const { paymentId } = req.body;

    if (!paymentId || !PI_API_KEY) {
      return res.status(400).json({
        error: "Payment ID and Pi API configuration are required"
      });
    }

    const response = await fetch(
      `${PI_API_BASE}/payments/${paymentId}/approve`,
      {
        method: "POST",
        headers: {
          Authorization: `Key ${PI_API_KEY}`,
          "Content-Type": "application/json"
        }
      }
    );

    const data = await response.json();

    return res.status(response.status).json(data);

  } catch (error) {
    console.error("Payment approval error:", error.message);

    return res.status(500).json({
      error: "Payment approval failed"
    });
  }
});


// =====================================
// PI PAYMENT COMPLETION
// =====================================

app.post("/api/payments/complete", async (req, res) => {
  try {
    const {
      paymentId,
      txid
    } = req.body;

    if (!paymentId || !txid || !PI_API_KEY) {
      return res.status(400).json({
        error: "Payment ID, transaction ID and Pi API configuration are required"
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

    return res.status(response.status).json(data);

  } catch (error) {
    console.error("Payment completion error:", error.message);

    return res.status(500).json({
      error: "Payment completion failed"
    });
  }
});


// =====================================
// SUBMIT AGENT SALE
// PI AUTHENTICATION REQUIRED
// =====================================

app.post(
  "/api/agents/sales",
  verifyPiUser,
  async (req, res) => {
    try {
      const {
        productId,
        quantity
      } = req.body;

      const parsedQuantity = Number(quantity);

      const allowedProducts = {
        monti7: {
          name: "MONTI 7 in 1"
        },
        composite: {
          name: "Composite Flour"
        },
        super: {
          name: "Super 5K"
        }
      };

      if (
        !allowedProducts[productId] ||
        !Number.isFinite(parsedQuantity) ||
        parsedQuantity <= 0
      ) {
        return res.status(400).json({
          success: false,
          error: "Invalid product or quantity"
        });
      }

      const agentResult = await pool.query(
        `SELECT id
         FROM agent_applications
         WHERE pi_user_id = $1
           AND status = 'APPROVED'
         LIMIT 1`,
        [req.piUser.uid]
      );

      if (agentResult.rows.length === 0) {
        return res.status(403).json({
          success: false,
          error: "Only approved agents can submit sales"
        });
      }

      const commission = parsedQuantity * 300;

      const result = await pool.query(
        `INSERT INTO agent_sales (
          pi_user_id,
          pi_username,
          product_id,
          product_name,
          quantity,
          sales_value,
          commission,
          status
        )
        VALUES ($1, $2, $3, $4, $5, 0, $6, 'PENDING')
        RETURNING *`,
        [
          req.piUser.uid,
          req.piUser.username,
          productId,
          allowedProducts[productId].name,
          parsedQuantity,
          commission
        ]
      );

      return res.status(201).json({
        success: true,
        message: "Sale submitted successfully",
        sale: result.rows[0]
      });

    } catch (error) {
      console.error("Agent sale submission error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to submit agent sale"
      });
    }
  }
);


// =====================================
// GET ALL AGENT SALES
// ADMIN ONLY
// =====================================

app.get(
  "/api/admin/agents/sales",
  adminOnly,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT *
         FROM agent_sales
         ORDER BY created_at DESC`
      );

      return res.json({
        success: true,
        sales: result.rows
      });

    } catch (error) {
      console.error("Admin sales retrieval error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to retrieve agent sales"
      });
    }
  }
);


// =====================================
// UPDATE AGENT SALE STATUS
// ADMIN ONLY
// =====================================

app.patch(
  "/api/admin/agents/sales/:id/status",
  async (req, res) => {
    try {
      const isAdmin = await verifyAdmin(req, res);

      if (!isAdmin) return;

      const { status } = req.body;

      const allowedStatuses = [
        "VERIFIED",
        "REJECTED"
      ];

      if (!allowedStatuses.includes(status)) {
        return res.status(400).json({
          success: false,
          error: "Invalid sale status"
        });
      }

      const result = await pool.query(
        `UPDATE agent_sales
         SET status = $1
         WHERE id = $2
         RETURNING *`,
        [status, req.params.id]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({
          success: false,
          error: "Agent sale not found"
        });
      }

      return res.json({
        success: true,
        message: "Agent sale status updated",
        sale: result.rows[0]
      });

    } catch (error) {
      console.error("Update agent sale status error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to update agent sale status"
      });
    }
  }
);


// =====================================
// GET MY AGENT SALES
// PI AUTHENTICATION REQUIRED
// =====================================

app.get(
  "/api/agents/sales/me",
  verifyPiUser,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT *
         FROM agent_sales
         WHERE pi_user_id = $1
         ORDER BY created_at DESC`,
        [req.piUser.uid]
      );

      return res.json({
        success: true,
        sales: result.rows
      });

    } catch (error) {
      console.error("My agent sales error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to retrieve agent sales"
      });
    }
  }
);

// =====================================
// GET MARKETPLACE PRODUCTS
// =====================================

app.get("/api/products", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT *
       FROM products
       ORDER BY created_at DESC`
    );

    return res.json({
      success: true,
      products: result.rows
    });

  } catch (error) {
    console.error("Products retrieval error:", error.message);

    return res.status(500).json({
      success: false,
      error: "Failed to retrieve products"
    });
  }
});


// =====================================
// ADMIN: GET ALL PRODUCTS
// =====================================

app.get(
  "/api/admin/products",
  adminOnly,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT *
         FROM products
         ORDER BY created_at DESC`
      );

      return res.json({
        success: true,
        products: result.rows
      });

    } catch (error) {
      console.error("Admin products error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to retrieve products"
      });
    }
  }
);


// =====================================
// ADMIN: CREATE PRODUCT
// =====================================

app.post(
  "/api/admin/products",
  adminOnly,
  async (req, res) => {
    try {
      const {
        name,
        description,
        price,
        image,
        status
      } = req.body;

      const parsedPrice = Number(price);

      if (
        !name ||
        !Number.isFinite(parsedPrice) ||
        parsedPrice < 0
      ) {
        return res.status(400).json({
          success: false,
          error: "Valid product name and price are required"
        });
      }

      const result = await pool.query(
        `INSERT INTO products (
          name,
          description,
          price,
          image,
          status
        )
        VALUES ($1, $2, $3, $4, $5)
        RETURNING *`,
        [
          name,
          description || "",
          parsedPrice,
          image || "",
          status || "ACTIVE"
        ]
      );

      return res.status(201).json({
        success: true,
        product: result.rows[0]
      });

    } catch (error) {
      console.error("Create product error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to create product"
      });
    }
  }
);


// =====================================
// ADMIN: UPDATE PRODUCT
// =====================================

app.patch(
  "/api/admin/products/:id",
  adminOnly,
  async (req, res) => {
    try {
      const {
        name,
        description,
        price,
        image,
        status
      } = req.body;

      const result = await pool.query(
        `UPDATE products
         SET
           name = COALESCE($1, name),
           description = COALESCE($2, description),
           price = COALESCE($3, price),
           image = COALESCE($4, image),
           status = COALESCE($5, status)
         WHERE id = $6
         RETURNING *`,
        [
          name ?? null,
          description ?? null,
          price === undefined ? null : Number(price),
          image ?? null,
          status ?? null,
          req.params.id
        ]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({
          success: false,
          error: "Product not found"
        });
      }

      return res.json({
        success: true,
        product: result.rows[0]
      });

    } catch (error) {
      console.error("Update product error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to update product"
      });
    }
  }
);


// =====================================
// CUSTOMER: SUBMIT ORDER
// PI AUTHENTICATION REQUIRED
// =====================================

app.post(
  "/api/orders",
  verifyPiUser,
  async (req, res) => {
    try {
      const {
        items,
        total,
        customerName,
        phone,
        location,
        notes
      } = req.body;

      if (
        !Array.isArray(items) ||
        items.length === 0 ||
        !customerName ||
        !phone ||
        !location
      ) {
        return res.status(400).json({
          success: false,
          error: "Order information is incomplete"
        });
      }

      const parsedTotal = Number(total);

      if (
        !Number.isFinite(parsedTotal) ||
        parsedTotal < 0
      ) {
        return res.status(400).json({
          success: false,
          error: "Invalid order total"
        });
      }

      const orderId =
        "ORD-" + Date.now() + "-" +
        crypto.randomBytes(3).toString("hex");

      const result = await pool.query(
        `INSERT INTO customer_orders (
          id,
          pi_user_id,
          pi_username,
          customer_name,
          phone,
          location,
          items,
          total,
          notes,
          status
        )
        VALUES (
          $1, $2, $3, $4, $5, $6, $7, $8, $9, 'PENDING'
        )
        RETURNING *`,
        [
          orderId,
          req.piUser.uid,
          req.piUser.username,
          customerName,
          phone,
          location,
          JSON.stringify(items),
          parsedTotal,
          notes || ""
        ]
      );

      return res.status(201).json({
        success: true,
        message: "Order submitted successfully",
        order: result.rows[0]
      });

    } catch (error) {
      console.error("Order submission error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to submit order"
      });
    }
  }
);


// =====================================
// CUSTOMER: GET MY ORDERS
// PI AUTHENTICATION REQUIRED
// =====================================

app.get(
  "/api/orders/me",
  verifyPiUser,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT *
         FROM customer_orders
         WHERE pi_user_id = $1
         ORDER BY created_at DESC`,
        [req.piUser.uid]
      );

      return res.json({
        success: true,
        orders: result.rows
      });

    } catch (error) {
      console.error("My orders error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to retrieve customer orders"
      });
    }
  }
);


// =====================================
// ADMIN: GET CUSTOMER ORDERS
// =====================================

app.get(
  "/api/admin/orders",
  adminOnly,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT *
         FROM customer_orders
         ORDER BY created_at DESC`
      );

      return res.json({
        success: true,
        orders: result.rows
      });

    } catch (error) {
      console.error("Admin orders error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to retrieve customer orders"
      });
    }
  }
);


// =====================================
// ADMIN: UPDATE CUSTOMER ORDER STATUS
// =====================================

app.patch(
  "/api/admin/orders/:id/status",
  adminOnly,
  async (req, res) => {
    try {
      const { status } = req.body;

      const allowedStatuses = [
        "CONFIRMED",
        "PROCESSING",
        "COMPLETED",
        "REJECTED"
      ];

      if (!allowedStatuses.includes(status)) {
        return res.status(400).json({
          success: false,
          error: "Invalid order status"
        });
      }

      const result = await pool.query(
        `UPDATE customer_orders
         SET status = $1
         WHERE id = $2
         RETURNING *`,
        [status, req.params.id]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({
          success: false,
          error: "Order not found"
        });
      }

      return res.json({
        success: true,
        message: "Order status updated",
        order: result.rows[0]
      });

    } catch (error) {
      console.error("Update order status error:", error.message);

      return res.status(500).json({
        success: false,
        error: "Failed to update order status"
      });
    }
  }
);


// =====================================
// MULTER AND GENERAL ERROR HANDLER
// =====================================

app.use((error, req, res, next) => {
  console.error("Server error:", error.message);

  if (error instanceof multer.MulterError) {
    return res.status(400).json({
      success: false,
      error: error.code === "LIMIT_FILE_SIZE"
        ? "Each document must be 10 MB or smaller"
        : "Document upload limit exceeded"
    });
  }

  return res.status(500).json({
    success: false,
    error: "An unexpected server error occurred"
  });
});


// =====================================
// START AMANA HUB SERVER
// =====================================

app.listen(PORT, () => {
  console.log(`AMANA HUB backend running on port ${PORT}`);
});
