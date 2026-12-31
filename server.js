const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const multer = require("multer");
const { createClient } = require("@supabase/supabase-js");
const crypto = require("crypto");
const path = require("path");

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
const PRODUCT_IMAGES_BUCKET = "product-images";
const ADVERTISEMENT_MEDIA_BUCKET = "advertisement-media";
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
// ADVERTISEMENT MEDIA UPLOAD CONFIG
// =====================================

const advertisementUpload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 25 * 1024 * 1024,
    files: 1
  }
});

// =====================================
// AMANA HUB FRONTEND
// SERVE INDEX.HTML
// =====================================

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

// =====================================
// PI NETWORK DOMAIN VALIDATION
// =====================================

app.get("/validation-key.txt", (req, res) => {
  res.type("text/plain");

  res.sendFile(
    path.join(__dirname, "validation-key.txt"),
    (error) => {
      if (error) {
        console.error(
          "Pi domain validation file error:",
          error.message
        );

        if (!res.headersSent) {
          res.status(404).send("Validation file not found.");
        }
      }
    }
  );
});

// =====================================
// BACKEND HEALTH CHECK
// =====================================

app.get("/api/health", (req, res) => {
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
// WITH TIMEOUT AND DIAGNOSTIC LOGS
// =====================================

async function verifyPiUser(req, res, next) {
  const startedAt = Date.now();

  try {
    console.log("PI AUTH START:", req.method, req.path);

    const authHeader = req.headers.authorization;

    if (!authHeader) {
      console.error("PI AUTH FAILED: Missing authorization");

      return res.status(401).json({
        success: false,
        error: "Pi authentication required"
      });
    }

    const controller = new AbortController();

    const timeout = setTimeout(() => {
      controller.abort();
    }, 10000);

    let response;

    try {
      response = await fetch(`${PI_API_BASE}/me`, {
        headers: {
          Authorization: authHeader
        },
        signal: controller.signal
      });
    } finally {
      clearTimeout(timeout);
    }

    console.log(
      "PI AUTH RESPONSE:",
      response.status,
      "TIME:",
      Date.now() - startedAt,
      "ms"
    );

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

    console.log(
      "PI AUTH SUCCESS:",
      piUser.username,
      "TIME:",
      Date.now() - startedAt,
      "ms"
    );

    return next();

  } catch (error) {
    console.error(
      "PI AUTH ERROR:",
      error.name,
      error.message,
      "TIME:",
      Date.now() - startedAt,
      "ms"
    );

    return res.status(
      error.name === "AbortError" ? 504 : 500
    ).json({
      success: false,
      error: error.name === "AbortError"
        ? "Pi authentication timed out."
        : "Pi authentication verification failed."
    });
  }
}

// =====================================
// VERIFY AMANA HUB ADMIN
// WITH 10-SECOND TIMEOUT
// =====================================

async function verifyAdmin(req, res) {
  const controller = new AbortController();

  const timeout = setTimeout(() => {
    controller.abort();
  }, 10000);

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
      },
      signal: controller.signal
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
    if (error.name === "AbortError") {
      console.error("Admin verification timed out.");
    } else {
      console.error("Admin verification error:", error.message);
    }

    if (!res.headersSent) {
      res.status(500).json({
        error: "Admin verification failed"
      });
    }

    return false;

  } finally {
    clearTimeout(timeout);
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

      if (!idFront || !idBack || !profilePhoto) {
        return res.status(400).json({
          success: false,
          error: "National ID front, National ID back and profile photo are required"
        });
      }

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

      const applicationId =
        "APP-" + Date.now() + "-" +
        crypto.randomBytes(3).toString("hex");

      createdApplicationId = applicationId;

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
// AGENT: UPLOAD / REPLACE DOCUMENTS
// EXISTING APPROVED APPLICATION
// SELECTED DOCUMENTS ONLY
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
    let client = null;
    let transactionStarted = false;

    try {

      // CHECK DOCUMENT CONSENT

      if (req.body.documentConsent !== "true") {
        return res.status(400).json({
          success: false,
          error: "Document consent is required."
        });
      }

      // FIND APPROVED APPLICATION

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

      const applicationId =
        applicationResult.rows[0].id;

      // GET SELECTED FILES

      const experienceFiles =
        req.files?.experienceDocuments || [];

      const files = [];

      if (req.files?.idFront?.[0]) {
        files.push({
          type: "id_front",
          file: req.files.idFront[0]
        });
      }

      if (req.files?.idBack?.[0]) {
        files.push({
          type: "id_back",
          file: req.files.idBack[0]
        });
      }

      if (req.files?.profilePhoto?.[0]) {
        files.push({
          type: "profile_photo",
          file: req.files.profilePhoto[0]
        });
      }

      experienceFiles.forEach(file => {
        files.push({
          type: "experience_document",
          file
        });
      });

      // REQUIRE AT LEAST ONE DOCUMENT

      if (files.length === 0) {
        return res.status(400).json({
          success: false,
          error: "Please select at least one document to upload."
        });
      }

      // MAXIMUM 3 EXPERIENCE DOCUMENTS IN TOTAL

      if (experienceFiles.length > 0) {

        const existingExperienceResult =
          await pool.query(
            `SELECT COUNT(*)::int AS total
             FROM agent_application_documents
             WHERE application_id = $1
               AND document_type = 'experience_document'`,
            [applicationId]
          );

        const existingExperienceCount =
          existingExperienceResult.rows[0].total;

        if (
          existingExperienceCount +
          experienceFiles.length > 3
        ) {
          return res.status(400).json({
            success: false,
            error:
              "A maximum of 3 experience documents is allowed in total. You already have " +
              existingExperienceCount +
              "."
          });
        }
      }

      // VALIDATE SELECTED FILES

      for (const item of files) {

        const extension =
          validateUploadedFile(item.file);

        if (!extension) {
          return res.status(400).json({
            success: false,
            error:
              "Invalid document file: " +
              item.file.originalname
          });
        }

        if (item.file.size > 10 * 1024 * 1024) {
          return res.status(400).json({
            success: false,
            error:
              item.file.originalname +
              " is larger than 10 MB."
          });
        }

        item.extension = extension;
      }

      // ONLY REPLACE SELECTED CORE DOCUMENT TYPES
      // EXPERIENCE DOCUMENTS ARE APPENDED

      const replacementTypes = [
        ...new Set(
          files
            .filter(item =>
              item.type !== "experience_document"
            )
            .map(item => item.type)
        )
      ];

      // GET OLD FILES ONLY FOR SELECTED CORE TYPES

      let oldPaths = [];

      if (replacementTypes.length > 0) {

        const existingResult = await pool.query(
          `SELECT storage_path
           FROM agent_application_documents
           WHERE application_id = $1
             AND document_type = ANY($2::text[])`,
          [
            applicationId,
            replacementTypes
          ]
        );

        oldPaths = existingResult.rows.map(
          row => row.storage_path
        );
      }

      // UPLOAD NEW FILES TO PRIVATE STORAGE

      for (const item of files) {

        const storagePath =
          applicationId +
          "/" +
          crypto.randomUUID() +
          "." +
          item.extension;

        const uploadResult = await supabase.storage
          .from(STORAGE_BUCKET)
          .upload(
            storagePath,
            item.file.buffer,
            {
              contentType: item.file.mimetype,
              upsert: false
            }
          );

        if (uploadResult.error) {
          throw new Error(uploadResult.error.message);
        }

        uploadedPaths.push(storagePath);

        item.storagePath = storagePath;
      }

      // SAVE NEW RECORDS AND REPLACE SELECTED DOCUMENTS

      client = await pool.connect();

      await client.query("BEGIN");
      transactionStarted = true;

      // INSERT NEW DOCUMENT RECORDS

      for (const item of files) {

        await client.query(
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
            item.storagePath,
            item.file.originalname,
            item.file.mimetype,
            item.file.size
          ]
        );
      }

      // DELETE OLD RECORDS ONLY FOR SELECTED CORE TYPES

      if (oldPaths.length > 0) {

        await client.query(
          `DELETE FROM agent_application_documents
           WHERE application_id = $1
             AND document_type = ANY($2::text[])
             AND storage_path = ANY($3::text[])`,
          [
            applicationId,
            replacementTypes,
            oldPaths
          ]
        );
      }

      // COMMIT DATABASE TRANSACTION

      await client.query("COMMIT");
      transactionStarted = false;

      // REMOVE OLD FILES AFTER SUCCESSFUL COMMIT

      if (oldPaths.length > 0) {

        const removeResult = await supabase.storage
          .from(STORAGE_BUCKET)
          .remove(oldPaths);

        if (removeResult.error) {
          console.error(
            "Old document storage cleanup error:",
            removeResult.error.message
          );
        }
      }

      return res.json({
        success: true,
        message:
          "Selected documents uploaded successfully.",
        applicationId: applicationId,
        status: "APPROVED"
      });

    } catch (error) {

      console.error(
        "Existing agent document upload error:",
        error
      );

      if (transactionStarted && client) {
        await client.query("ROLLBACK").catch(console.error);
      }

      // REMOVE NEW FILES IF OPERATION FAILED

      if (uploadedPaths.length > 0) {

        const cleanupResult = await supabase.storage
          .from(STORAGE_BUCKET)
          .remove(uploadedPaths);

        if (cleanupResult.error) {
          console.error(
            "New document cleanup error:",
            cleanupResult.error.message
          );
        }
      }

      return res.status(500).json({
        success: false,
        error: "Failed to upload agent documents."
      });

    } finally {

      if (client) {
        client.release();
      }

    }

  }
);

// =====================================
// LIVE PI PRICE IN RWANDAN FRANCS
// SOURCE: COINMARKETCAP API
// CURRENCY: RWF
// CACHE: 5 MINUTES
// =====================================

let piPriceCache = null;
let piPriceCacheTime = 0;

const PI_PRICE_CACHE_TTL = 5 * 60 * 1000;


// =====================================
// FETCH LIVE PI PRICE FROM COINMARKETCAP
// =====================================

async function getFreshPiPriceSnapshot() {
  const now = Date.now();

  // USE CACHE IF STILL VALID
  if (
    piPriceCache &&
    piPriceCacheTime &&
    now - piPriceCacheTime < PI_PRICE_CACHE_TTL
  ) {
    return {
      ...piPriceCache,
      cached: true
    };
  }

  // CHECK API KEY
  const apiKey = process.env.COINMARKETCAP_API_KEY;

  if (!apiKey) {
    throw new Error(
      "CoinMarketCap API key is missing."
    );
  }

  // PI NETWORK COINMARKETCAP ID = 35697
  const apiUrl =
    "https://pro-api.coinmarketcap.com/v3/cryptocurrency/quotes/latest?id=35697&convert=USD,RWF";

  // REQUEST COINMARKETCAP
  const response = await fetch(apiUrl, {
    method: "GET",
    headers: {
      "Accept": "application/json",
      "X-CMC_PRO_API_KEY": apiKey
    },
    signal: AbortSignal.timeout(15000)
  });

  const data = await response.json();

  // CHECK API RESPONSE
  if (!response.ok) {
    console.error(
      "CoinMarketCap API error:",
      response.status,
      data?.status?.error_message
    );

    throw new Error(
      data?.status?.error_message ||
      `CoinMarketCap HTTP ${response.status}`
    );
  }

  if (
    data?.status?.error_code !== 0 ||
    !data?.data?.["35697"]
  ) {
    throw new Error(
      data?.status?.error_message ||
      "Pi price data was not found."
    );
  }

  // GET PI PRICE IN USD
  const piData = data.data["35697"];

  const piPriceUSD = Number(
    piData.quote?.USD?.price
  );

  // GET PI PRICE DIRECTLY IN RWF
  const piPriceRWF = Number(
    piData.quote?.RWF?.price
  );

  if (
    !Number.isFinite(piPriceUSD) ||
    piPriceUSD <= 0 ||
    !Number.isFinite(piPriceRWF) ||
    piPriceRWF <= 0
  ) {
    throw new Error(
      "Invalid Pi price returned by CoinMarketCap."
    );
  }

  // CALCULATE IMPLIED USD TO RWF RATE
  const usdToRwf = piPriceRWF / piPriceUSD;

  // SAVE PRICE CACHE
  piPriceCache = {
    success: true,

    pi_price_usd: Number(
      piPriceUSD.toFixed(8)
    ),

    usd_to_rwf: Number(
      usdToRwf.toFixed(2)
    ),

    pi_price_rwf: Number(
      piPriceRWF.toFixed(2)
    ),

    currency: "RWF",

    source: "CoinMarketCap API",

    price_updated_at:
      piData.quote?.RWF?.last_updated ||
      piData.quote?.USD?.last_updated ||
      null
  };

  piPriceCacheTime = Date.now();

  return {
    ...piPriceCache,
    cached: false
  };
}


// =====================================
// PI PRICE API ROUTE
// =====================================

app.get("/api/pi/price", async (req, res) => {
  try {
    const price = await getFreshPiPriceSnapshot();

    return res.json(price);

  } catch (error) {
    console.error(
      "Pi price error:",
      error.message
    );

    return res.status(503).json({
      success: false,
      error: "Unable to retrieve current Pi price in RWF",
      details: error.message
    });
  }
});

// =====================================
// GET FRESH PI PRICE SNAPSHOT
// SOURCE: COINMARKETCAP + EXCHANGERATE-API
// CACHE: 5 MINUTES
// =====================================

async function getFreshPiPriceSnapshot() {
  const now = Date.now();

  if (
    piPriceCache &&
    piPriceCacheTime &&
    now - piPriceCacheTime < 5 * 60 * 1000
  ) {
    return {
      ...piPriceCache,
      cached: true
    };
  }

  const apiKey = process.env.COINMARKETCAP_API_KEY;

  if (!apiKey) {
    throw new Error("CoinMarketCap API key is missing.");
  }

  // STEP 1: GET PI PRICE IN USD

  const piResponse = await fetch(
    "https://pro-api.coinmarketcap.com/v3/cryptocurrency/quotes/latest?id=35697&convert=USD",
    {
      headers: {
        "Accept": "application/json",
        "X-CMC_PRO_API_KEY": apiKey
      },
      signal: AbortSignal.timeout(15000)
    }
  );

  const piData = await piResponse.json();

  if (!piResponse.ok) {
    throw new Error(
      piData?.status?.error_message ||
      `CoinMarketCap HTTP ${piResponse.status}`
    );
  }

  if (
    Number(piData?.status?.error_code) !== 0 ||
    !Array.isArray(piData?.data)
  ) {
    throw new Error(
      piData?.status?.error_message ||
      "Invalid CoinMarketCap response."
    );
  }

  const piCoin = piData.data.find(
    coin => Number(coin.id) === 35697
  );

  const usdQuote = piCoin?.quote?.find(
    quote => quote.symbol === "USD"
  );

  const piPriceUSD = Number(usdQuote?.price);

  if (
    !Number.isFinite(piPriceUSD) ||
    piPriceUSD <= 0
  ) {
    throw new Error("Invalid Pi USD price.");
  }

  // STEP 2: GET USD TO RWF RATE

  const rateResponse = await fetch(
    "https://open.er-api.com/v6/latest/USD",
    {
      headers: {
        "Accept": "application/json"
      },
      signal: AbortSignal.timeout(15000)
    }
  );

  const rateData = await rateResponse.json();

  if (
    !rateResponse.ok ||
    rateData.result !== "success"
  ) {
    throw new Error(
      "Unable to retrieve USD to RWF exchange rate."
    );
  }

  const usdToRwf = Number(rateData?.rates?.RWF);

  if (
    !Number.isFinite(usdToRwf) ||
    usdToRwf <= 0
  ) {
    throw new Error("Invalid USD to RWF rate.");
  }

  // STEP 3: CALCULATE PI PRICE IN RWF

  const piPriceRWF = piPriceUSD * usdToRwf;

  // STEP 4: SAVE CACHE

  piPriceCache = {
    success: true,

    pi_price_usd: Number(
      piPriceUSD.toFixed(8)
    ),

    usd_to_rwf: Number(
      usdToRwf.toFixed(2)
    ),

    pi_price_rwf: Number(
      piPriceRWF.toFixed(2)
    ),

    currency: "RWF",

    source: "CoinMarketCap + ExchangeRate-API",

    price_updated_at:
      usdQuote.last_updated || null,

    exchange_rate_updated_at:
      rateData.time_last_update_utc || null
  };

  piPriceCacheTime = Date.now();

  return {
    ...piPriceCache,
    cached: false
  };
}

// =====================================
// PI INCOMPLETE PAYMENT RECOVERY
// SECURE SERVER-SIDE COMPLETION
// AUTHENTICATED PI USER
// =====================================

app.post(
  "/api/payments/incomplete",
  verifyPiUser,
  async (req, res) => {

    let client;
    let transactionStarted = false;

    try {

      const { paymentId } = req.body || {};

      // =====================================
      // STEP 0: VALIDATE REQUEST
      // =====================================

      console.log("PI RECOVERY: Endpoint called");
      console.log("PI RECOVERY: Payment ID received:", Boolean(paymentId));
      console.log("PI RECOVERY: Pi API key configured:", Boolean(PI_API_KEY));

      if (
        !paymentId ||
        typeof paymentId !== "string" ||
        !PI_API_KEY
      ) {
        return res.status(400).json({
          success: false,
          error: "Valid payment ID and Pi API configuration are required."
        });
      }

      // =====================================
      // STEP 1: VERIFY PAYMENT WITH PI SERVER
      // =====================================

      const paymentResponse = await fetch(
        `${PI_API_BASE}/payments/${encodeURIComponent(paymentId)}`,
        {
          headers: {
            Authorization: `Key ${PI_API_KEY}`
          },
          signal: AbortSignal.timeout(15000)
        }
      );

      const piPayment = await paymentResponse.json().catch(() => ({}));

      if (!paymentResponse.ok) {
        return res.status(502).json({
          success: false,
          error: "Could not retrieve payment from Pi Server."
        });
      }

      // =====================================
      // STEP 2: VERIFY PAYMENT IDENTITY
      // AND AUTHENTICATED PI USER
      // =====================================

      if (
        piPayment.identifier !== paymentId ||
        !piPayment.user_uid ||
        piPayment.user_uid !== req.piUser.uid ||
        !piPayment.metadata?.orderId
      ) {
        return res.status(403).json({
          success: false,
          error: "Payment identity or authenticated user is invalid."
        });
      }

      if (
        piPayment.status?.cancelled ||
        piPayment.status?.user_cancelled
      ) {
        return res.status(409).json({
          success: false,
          error: "Cancelled payments cannot be completed."
        });
      }

      const orderId = String(piPayment.metadata.orderId);
      const paymentAmount = Number(piPayment.amount);

      if (
        !Number.isFinite(paymentAmount) ||
        paymentAmount <= 0
      ) {
        return res.status(400).json({
          success: false,
          error: "Invalid Pi payment amount."
        });
      }

      // =====================================
      // STEP 3: VERIFY LINKED CUSTOMER ORDER
      // =====================================

      const orderResult = await pool.query(
        `SELECT *
         FROM customer_orders
         WHERE id = $1
         AND pi_user_id = $2
         AND payment_id = $3`,
        [
          orderId,
          piPayment.user_uid,
          paymentId
        ]
      );

      if (orderResult.rows.length === 0) {
        return res.status(404).json({
          success: false,
          error: "Matching customer order was not found."
        });
      }

      const order = orderResult.rows[0];

      const expectedAmount = Number(order.pi_amount);

      if (
        !Number.isFinite(expectedAmount) ||
        Math.round(paymentAmount * 10000000) !==
        Math.round(expectedAmount * 10000000)
      ) {
        return res.status(403).json({
          success: false,
          error: "Pi payment amount does not match the order."
        });
      }

      // =====================================
      // STEP 4: PREVENT INVALID ORDER UPDATES
      // =====================================

      if (
        order.payment_status === "CANCELLED" ||
        order.status === "CANCELLED" ||
        order.status === "REJECTED"
      ) {
        return res.status(409).json({
          success: false,
          error: "This order is not eligible for payment recovery."
        });
      }

      if (order.status === "PAID") {

        if (
          order.payment_status === "COMPLETED" &&
          order.txid === piPayment.transaction?.txid
        ) {
          return res.json({
            success: true,
            message: "Payment is already completed.",
            orderId: orderId,
            payment_status: "COMPLETED"
          });
        }

        return res.status(409).json({
          success: false,
          error: "Order is already paid or has a conflicting transaction."
        });
      }

      if (
        order.status !== "PENDING" ||
        ![
          "APPROVED",
          "APPROVAL_PENDING"
        ].includes(order.payment_status)
      ) {
        return res.status(409).json({
          success: false,
          error: "Order is not eligible for payment recovery."
        });
      }

      // =====================================
      // STEP 5: VERIFY BLOCKCHAIN TRANSACTION
      // =====================================

      const txid = piPayment.transaction?.txid;

      if (
        !piPayment.status?.transaction_verified ||
        piPayment.transaction?.verified !== true ||
        typeof txid !== "string" ||
        !txid
      ) {
        return res.status(409).json({
          success: false,
          error: "Blockchain transaction is not verified yet."
        });
      }

      // =====================================
      // STEP 6: COMPLETE PAYMENT ON PI SERVER
      // =====================================

      let completionData = piPayment;

      if (!piPayment.status?.developer_completed) {

        const completionResponse = await fetch(
          `${PI_API_BASE}/payments/${encodeURIComponent(paymentId)}/complete`,
          {
            method: "POST",
            headers: {
              Authorization: `Key ${PI_API_KEY}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              txid: txid
            }),
            signal: AbortSignal.timeout(15000)
          }
        );

        completionData = await completionResponse.json().catch(() => ({}));

        if (!completionResponse.ok) {

          console.error("Incomplete payment recovery error:", {
            httpStatus: completionResponse.status,
            error: completionData.error || completionData.message || null
          });

          return res.status(502).json({
            success: false,
            error: "Pi Server could not complete the payment."
          });
        }
      }

      // =====================================
      // STEP 7: VERIFY FINAL PI CONFIRMATION
      // =====================================

      if (
        completionData.status?.developer_completed !== true ||
        completionData.status?.transaction_verified !== true ||
        completionData.transaction?.verified !== true ||
        completionData.transaction?.txid !== txid
      ) {
        return res.status(409).json({
          success: false,
          error: "Pi Server has not confirmed payment completion."
        });
      }

      // =====================================
      // STEP 8: UPDATE CUSTOMER ORDER SAFELY
      // =====================================

      client = await pool.connect();

      await client.query("BEGIN");
      transactionStarted = true;

      const lockedOrder = await client.query(
        `SELECT *
         FROM customer_orders
         WHERE id = $1
         AND pi_user_id = $2
         AND payment_id = $3
         FOR UPDATE`,
        [
          orderId,
          piPayment.user_uid,
          paymentId
        ]
      );

      if (lockedOrder.rows.length === 0) {

        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(404).json({
          success: false,
          error: "Customer order could not be verified."
        });
      }

      const currentOrder = lockedOrder.rows[0];

      if (
        currentOrder.status === "PAID" &&
        currentOrder.payment_status === "COMPLETED" &&
        currentOrder.txid === txid
      ) {

        await client.query("COMMIT");
        transactionStarted = false;

        return res.json({
          success: true,
          message: "Payment is already completed.",
          orderId: orderId,
          payment_status: "COMPLETED"
        });
      }

      if (
        currentOrder.status !== "PENDING" ||
        ![
          "APPROVED",
          "APPROVAL_PENDING"
        ].includes(currentOrder.payment_status)
      ) {

        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(409).json({
          success: false,
          error: "Order status changed and cannot be recovered."
        });
      }

      // =====================================
      // MARK PAID ONLY AFTER PI CONFIRMATION
      // =====================================

      const updateResult = await client.query(
        `UPDATE customer_orders
         SET status = 'PAID',
             payment_status = 'COMPLETED',
             txid = $1,
             payment_updated_at = NOW()
         WHERE id = $2
         AND pi_user_id = $3
         AND payment_id = $4
         RETURNING id`,
        [
          txid,
          orderId,
          piPayment.user_uid,
          paymentId
        ]
      );

      if (updateResult.rows.length === 0) {
        throw new Error("Customer order update failed.");
      }

      await client.query("COMMIT");
      transactionStarted = false;

      return res.json({
        success: true,
        message: "Incomplete Pi payment recovered successfully.",
        orderId: orderId,
        payment_status: "COMPLETED",
        order_status: "PAID"
      });

    } catch (error) {

      if (client && transactionStarted) {
        await client.query("ROLLBACK").catch(() => {});
      }

      console.error(
        "Incomplete payment recovery error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Incomplete payment recovery failed."
      });

    } finally {

      if (client) {
        client.release();
      }

    }

  }
);

// =====================================
// PI PAYMENT DIAGNOSTICS
// STRICT READ-ONLY VERIFICATION
// =====================================

app.post("/api/payments/diagnose", verifyPiUser, async (req, res) => {

  try {

    const { orderId } = req.body || {};

    if (!orderId || !PI_API_KEY) {
      return res.status(400).json({
        success: false,
        error: "Order ID and Pi API configuration are required."
      });
    }

    // FIND CUSTOMER ORDER
    const orderResult = await pool.query(
      `SELECT *
       FROM customer_orders
       WHERE id = $1
       AND pi_user_id = $2`,
      [orderId, req.piUser.uid]
    );

    if (orderResult.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: "Customer order not found."
      });
    }

    const order = orderResult.rows[0];

    if (!order.payment_id) {
      return res.status(400).json({
        success: false,
        error: "No Pi payment ID is linked to this order."
      });
    }

    // GET PAYMENT FROM PI SERVER
    const paymentResponse = await fetch(
      `${PI_API_BASE}/payments/${encodeURIComponent(order.payment_id)}`,
      {
        headers: {
          Authorization: `Key ${PI_API_KEY}`
        }
      }
    );

    const piPayment = await paymentResponse.json().catch(() => ({}));

    if (!paymentResponse.ok) {
      return res.status(502).json({
        success: false,
        error: "Pi Server payment lookup failed.",
        piHttpStatus: paymentResponse.status
      });
    }

    // VERIFY PAYMENT IDENTITY
    const identityValid =
      piPayment.identifier === order.payment_id &&
      piPayment.user_uid === req.piUser.uid &&
      String(piPayment.metadata?.orderId) === String(order.id);

    // VERIFY PAYMENT AMOUNT
    const amountValid =
      Number.isFinite(Number(piPayment.amount)) &&
      Math.round(Number(piPayment.amount) * 10000000) ===
      Math.round(Number(order.pi_amount) * 10000000);

    // VERIFY BLOCKCHAIN TRANSACTION
    const transactionVerified =
      piPayment.status?.transaction_verified === true &&
      piPayment.transaction?.verified === true &&
      Boolean(piPayment.transaction?.txid);

    return res.json({

      success: true,
      readOnly: true,

      orderId: order.id,
      paymentId: order.payment_id,

      identityVerified: identityValid,
      amountVerified: amountValid,

      transactionVerified: transactionVerified,

      piPaymentStatus: piPayment.status || null,

      txid: piPayment.transaction?.txid || null,

      database: {
        orderStatus: order.status,
        paymentStatus: order.payment_status,
        fulfillmentStatus: order.fulfillment_status
      },

      message:
        "READ-ONLY diagnostics completed. No database changes were made."

    });

  } catch (error) {

    console.error("PI PAYMENT DIAGNOSTICS ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "Payment diagnostics failed."
    });

  }

});

// =====================================
// PI PAYMENT APPROVAL
// SECURE CUSTOMER ORDER VALIDATION
// WITH CANCELLATION SYNCHRONIZATION
// =====================================

app.post("/api/payments/approve", verifyPiUser, async (req, res) => {
  let client;
  let transactionStarted = false;

  try {
    const { paymentId } = req.body || {};

    if (
      !paymentId ||
      typeof paymentId !== "string" ||
      !PI_API_KEY
    ) {
      return res.status(400).json({
        success: false,
        error: "Valid payment ID and Pi API configuration are required."
      });
    }

    // =====================================
    // 1. GET PAYMENT FROM PI SERVER
    // =====================================

    const paymentResponse = await fetch(
      `${PI_API_BASE}/payments/${encodeURIComponent(paymentId)}`,
      {
        headers: {
          Authorization: `Key ${PI_API_KEY}`
        },
        signal: AbortSignal.timeout(15000)
      }
    );

    const piPayment = await paymentResponse.json().catch(() => ({}));

    if (!paymentResponse.ok) {
      console.error("PI PAYMENT LOOKUP FAILED:", {
        httpStatus: paymentResponse.status,
        error: piPayment.error || piPayment.message || null
      });

      return res.status(502).json({
        success: false,
        error: "Could not verify payment with Pi Server."
      });
    }

    // =====================================
    // 2. VERIFY PAYMENT IDENTITY
    // =====================================

    if (
      piPayment.identifier !== paymentId ||
      piPayment.user_uid !== req.piUser.uid ||
      !piPayment.metadata ||
      !piPayment.metadata.orderId
    ) {
      return res.status(403).json({
        success: false,
        error: "Payment identity or order information is invalid."
      });
    }

    const orderId = String(piPayment.metadata.orderId);
    const paymentAmount = Number(piPayment.amount);

    if (
      !Number.isFinite(paymentAmount) ||
      paymentAmount <= 0
    ) {
      return res.status(400).json({
        success: false,
        error: "Invalid Pi payment amount."
      });
    }

    // =====================================
    // 3. LOCK AND VERIFY CUSTOMER ORDER
    // =====================================

    client = await pool.connect();

    await client.query("BEGIN");
    transactionStarted = true;

    const orderResult = await client.query(
      `SELECT *
       FROM customer_orders
       WHERE id = $1
       AND pi_user_id = $2
       FOR UPDATE`,
      [orderId, req.piUser.uid]
    );

    if (orderResult.rows.length === 0) {
      await client.query("ROLLBACK");
      transactionStarted = false;

      return res.status(404).json({
        success: false,
        error: "Customer order not found."
      });
    }

    const order = orderResult.rows[0];

    // =====================================
    // 4. VERIFY EXACT PI AMOUNT
    // =====================================

    const expectedAmount = Number(order.pi_amount);

    if (
      !Number.isFinite(expectedAmount) ||
      Math.round(paymentAmount * 10000000) !==
      Math.round(expectedAmount * 10000000)
    ) {
      await client.query("ROLLBACK");
      transactionStarted = false;

      return res.status(400).json({
        success: false,
        error: "Payment amount does not match the order."
      });
    }

    // =====================================
    // 5. NEVER CHANGE A PAID ORDER
    // =====================================

    if (order.status === "PAID") {
      await client.query("ROLLBACK");
      transactionStarted = false;

      return res.json({
        success: true,
        message: "Order is already paid."
      });
    }

    if (order.status !== "PENDING") {
      await client.query("ROLLBACK");
      transactionStarted = false;

      return res.status(409).json({
        success: false,
        error: "Order is not available for payment."
      });
    }

    if (
      ![
        "UNPAID",
        "APPROVAL_PENDING",
        "APPROVED",
        "CANCELLED"
      ].includes(order.payment_status)
    ) {
      await client.query("ROLLBACK");
      transactionStarted = false;

      return res.status(409).json({
        success: false,
        error: "Order payment status is not valid."
      });
    }

    // =====================================
    // 6. SYNCHRONIZE PI CANCELLATION
    // =====================================

    const piPaymentCancelled =
      piPayment.status?.cancelled === true ||
      piPayment.status?.user_cancelled === true;

    if (piPaymentCancelled) {

      // Do not overwrite another active payment.
      if (
        order.payment_id &&
        order.payment_id !== paymentId &&
        order.payment_status !== "CANCELLED"
      ) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(409).json({
          success: false,
          error: "Another payment is already linked to this order."
        });
      }

      await client.query(
        `UPDATE customer_orders
         SET payment_id = $1,
             payment_status = 'CANCELLED',
             payment_updated_at = NOW()
         WHERE id = $2
         AND pi_user_id = $3
         AND status = 'PENDING'`,
        [paymentId, orderId, req.piUser.uid]
      );

      await client.query("COMMIT");
      transactionStarted = false;

      console.log("PI CANCELLATION SYNCHRONIZED:", {
        orderId,
        paymentId
      });

      return res.status(400).json({
        success: false,
        cancelled: true,
        error: "This payment has been cancelled. Start a new Pi payment."
      });
    }

    // =====================================
    // 7. PREVENT PAYMENT REUSE
    // =====================================

    const previousPaymentCancelled =
      order.payment_status === "CANCELLED";

    if (
      previousPaymentCancelled &&
      order.payment_id === paymentId
    ) {
      await client.query("ROLLBACK");
      transactionStarted = false;

      return res.status(409).json({
        success: false,
        error: "A cancelled payment cannot be reused. Start a new Pi payment."
      });
    }

    if (
      order.payment_id &&
      order.payment_id !== paymentId &&
      !previousPaymentCancelled
    ) {
      await client.query("ROLLBACK");
      transactionStarted = false;

      return res.status(409).json({
        success: false,
        error: "Another payment is already linked to this order."
      });
    }

    // =====================================
    // 8. CHECK PI APPROVAL STATUS
    // =====================================

    const alreadyApproved =
      piPayment.status?.developer_approved === true;

    // =====================================
    // 9. SAVE PAYMENT BEFORE APPROVAL
    // =====================================

    await client.query(
      `UPDATE customer_orders
       SET payment_id = $1,
           payment_status = $2,
           payment_updated_at = NOW()
       WHERE id = $3
       AND pi_user_id = $4`,
      [
        paymentId,
        alreadyApproved ? "APPROVED" : "APPROVAL_PENDING",
        orderId,
        req.piUser.uid
      ]
    );

    await client.query("COMMIT");
    transactionStarted = false;

    // =====================================
    // 10. IDEMPOTENT APPROVAL
    // =====================================

    if (alreadyApproved) {
      return res.json({
        success: true,
        message: "Payment already approved."
      });
    }

    // =====================================
    // 11. APPROVE THROUGH PI SERVER
    // =====================================

    const approvalResponse = await fetch(
      `${PI_API_BASE}/payments/${encodeURIComponent(paymentId)}/approve`,
      {
        method: "POST",
        headers: {
          Authorization: `Key ${PI_API_KEY}`,
          "Content-Type": "application/json"
        },
        signal: AbortSignal.timeout(15000)
      }
    );

    const approvalData = await approvalResponse.json().catch(() => ({}));

    if (!approvalResponse.ok) {
      console.error("PI APPROVAL FAILED:", {
        httpStatus: approvalResponse.status,
        error: approvalData.error || approvalData.message || null
      });

      return res.status(502).json({
        success: false,
        error: "Pi Server could not approve the payment."
      });
    }

    // =====================================
    // 12. VERIFY APPROVAL RESPONSE
    // =====================================

    if (
      approvalData.status?.cancelled === true ||
      approvalData.status?.user_cancelled === true
    ) {
      await pool.query(
        `UPDATE customer_orders
         SET payment_status = 'CANCELLED',
             payment_updated_at = NOW()
         WHERE id = $1
         AND payment_id = $2
         AND status = 'PENDING'`,
        [orderId, paymentId]
      );

      return res.status(400).json({
        success: false,
        cancelled: true,
        error: "Pi Server reports that this payment was cancelled."
      });
    }

    if (approvalData.status?.developer_approved !== true) {
      console.error("PI APPROVAL NOT CONFIRMED:", {
        developerApproved:
          approvalData.status?.developer_approved ?? null
      });

      return res.status(409).json({
        success: false,
        error: "Pi Server has not confirmed payment approval yet."
      });
    }

    // =====================================
    // 13. SAVE APPROVED STATUS
    // ONLY AFTER PI CONFIRMATION
    // =====================================

    const updateResult = await pool.query(
      `UPDATE customer_orders
       SET payment_status = 'APPROVED',
           payment_updated_at = NOW()
       WHERE id = $1
       AND payment_id = $2
       AND status = 'PENDING'
       AND payment_status = 'APPROVAL_PENDING'`,
      [orderId, paymentId]
    );

    if (updateResult.rowCount === 0) {
      return res.status(409).json({
        success: false,
        error: "Payment approval was received, but the order status changed. Please run payment diagnostics."
      });
    }

    return res.json({
      success: true,
      message: "Payment approved successfully."
    });

  } catch (error) {

    if (client && transactionStarted) {
      await client.query("ROLLBACK").catch(() => {});
    }

    console.error(
      "PAYMENT APPROVAL ERROR:",
      error.message
    );

    return res.status(500).json({
      success: false,
      error: "Payment approval failed."
    });

  } finally {

    if (client) {
      client.release();
    }

  }
});

// =====================================
// PI PAYMENT CANCELLATION
// VERIFY BEFORE DATABASE UPDATE
// =====================================

app.post("/api/payments/cancel", verifyPiUser, async (req, res) => {
  let client;

  try {
    const { paymentId } = req.body || {};

    if (
      !paymentId ||
      typeof paymentId !== "string" ||
      !PI_API_KEY
    ) {
      return res.status(400).json({
        success: false,
        error: "Valid payment ID and Pi API configuration are required."
      });
    }

    // GET PAYMENT FROM PI SERVER
    const response = await fetch(
      `${PI_API_BASE}/payments/${encodeURIComponent(paymentId)}`,
      {
        headers: {
          Authorization: `Key ${PI_API_KEY}`
        }
      }
    );

    const payment = await response.json().catch(() => ({}));

    if (!response.ok) {
      return res.status(502).json({
        success: false,
        error: "Could not verify payment cancellation with Pi Server."
      });
    }

    // VERIFY PAYMENT IDENTITY
    if (
      payment.identifier !== paymentId ||
      payment.user_uid !== req.piUser.uid ||
      !payment.metadata?.orderId
    ) {
      return res.status(403).json({
        success: false,
        error: "Payment identity is invalid."
      });
    }

    // VERIFY ACTUAL CANCELLATION
    if (
      payment.status?.cancelled !== true &&
      payment.status?.user_cancelled !== true
    ) {
      return res.status(409).json({
        success: false,
        error: "Pi Server has not confirmed cancellation."
      });
    }

    // NEVER CANCEL A COMPLETED TRANSACTION
    if (
      payment.status?.developer_completed === true ||
      payment.status?.transaction_verified === true ||
      payment.transaction?.verified === true
    ) {
      return res.status(409).json({
        success: false,
        error: "A verified transaction cannot be cancelled."
      });
    }

    const orderId = String(payment.metadata.orderId);

    client = await pool.connect();

    await client.query("BEGIN");

    const orderResult = await client.query(
      `SELECT *
       FROM customer_orders
       WHERE id = $1
       AND pi_user_id = $2
       FOR UPDATE`,
      [orderId, req.piUser.uid]
    );

    if (orderResult.rows.length === 0) {
      await client.query("ROLLBACK");

      return res.status(404).json({
        success: false,
        error: "Customer order not found."
      });
    }

    const order = orderResult.rows[0];

    if (order.status === "PAID") {
      await client.query("ROLLBACK");

      return res.status(409).json({
        success: false,
        error: "A paid order cannot be cancelled."
      });
    }

    if (order.payment_id !== paymentId) {
      await client.query("ROLLBACK");

      return res.status(409).json({
        success: false,
        error: "Payment does not match the order."
      });
    }

    // RELEASE CANCELLED PAYMENT FOR SAFE RETRY
    await client.query(
      `UPDATE customer_orders
       SET payment_id = NULL,
           payment_status = 'CANCELLED',
           payment_updated_at = NOW()
       WHERE id = $1
       AND pi_user_id = $2
       AND payment_id = $3`,
      [orderId, req.piUser.uid, paymentId]
    );

    await client.query("COMMIT");

    console.log("PI PAYMENT CANCELLED:", {
      orderId,
      paymentId
    });

    return res.json({
      success: true,
      payment_status: "CANCELLED",
      message: "Payment cancellation verified."
    });

  } catch (error) {
    if (client) {
      await client.query("ROLLBACK").catch(() => {});
    }

    console.error("PI PAYMENT CANCELLATION ERROR:", error.message);

    return res.status(500).json({
      success: false,
      error: "Payment cancellation could not be processed."
    });

  } finally {
    if (client) {
      client.release();
    }
  }
});

// =====================================
// PI PAYMENT COMPLETION
// VERIFY BLOCKCHAIN TRANSACTION
// AUTHENTICATED CUSTOMER ONLY
// =====================================

app.post(
  "/api/payments/complete",
  verifyPiUser,
  async (req, res) => {
    let client;
    let transactionStarted = false;

    try {
      const { paymentId, txid } = req.body || {};

      // VALIDATE REQUEST
      if (
        !paymentId ||
        typeof paymentId !== "string" ||
        !txid ||
        typeof txid !== "string" ||
        !PI_API_KEY
      ) {
        return res.status(400).json({
          success: false,
          error: "Valid payment ID, transaction ID and Pi API configuration are required."
        });
      }

      // GET PAYMENT DETAILS FROM PI SERVER
      const paymentResponse = await fetch(
        `${PI_API_BASE}/payments/${encodeURIComponent(paymentId)}`,
        {
          headers: {
            Authorization: `Key ${PI_API_KEY}`
          },
          signal: AbortSignal.timeout(15000)
        }
      );

      const piPayment = await paymentResponse.json().catch(() => ({}));

      if (!paymentResponse.ok) {
        return res.status(502).json({
          success: false,
          error: "Could not verify payment with Pi Server."
        });
      }

      // VERIFY PAYMENT IDENTITY AND AUTHENTICATED USER
      if (
        piPayment.identifier !== paymentId ||
        !piPayment.user_uid ||
        piPayment.user_uid !== req.piUser.uid ||
        !piPayment.metadata?.orderId
      ) {
        return res.status(403).json({
          success: false,
          error: "Payment identity or authenticated user is invalid."
        });
      }

      // REJECT CANCELLED PAYMENTS
      if (
        piPayment.status?.cancelled ||
        piPayment.status?.user_cancelled
      ) {
        return res.status(400).json({
          success: false,
          error: "Payment was cancelled."
        });
      }

      const orderId = String(piPayment.metadata.orderId);
      const paymentAmount = Number(piPayment.amount);

      if (
        !Number.isFinite(paymentAmount) ||
        paymentAmount <= 0
      ) {
        return res.status(400).json({
          success: false,
          error: "Invalid Pi payment amount."
        });
      }

      // VERIFY BLOCKCHAIN TRANSACTION
      if (
        !piPayment.status?.developer_approved ||
        !piPayment.status?.transaction_verified ||
        !piPayment.transaction?.verified ||
        piPayment.transaction?.txid !== txid
      ) {
        return res.status(409).json({
          success: false,
          error: "Pi blockchain transaction is not verified yet."
        });
      }

      // LOCK CUSTOMER ORDER
      client = await pool.connect();

      await client.query("BEGIN");
      transactionStarted = true;

      const orderResult = await client.query(
        `SELECT *
         FROM customer_orders
         WHERE id = $1
         AND pi_user_id = $2
         FOR UPDATE`,
        [orderId, req.piUser.uid]
      );

      if (orderResult.rows.length === 0) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(404).json({
          success: false,
          error: "Customer order not found."
        });
      }

      const order = orderResult.rows[0];

      // VERIFY PAYMENT BELONGS TO THIS ORDER
      if (
        order.payment_id !== paymentId ||
        Math.round(paymentAmount * 10000000) !==
        Math.round(Number(order.pi_amount) * 10000000)
      ) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(403).json({
          success: false,
          error: "Payment does not match this customer order."
        });
      }

      // ALLOW SAFE RETRIES
      if (order.status === "PAID") {

        if (order.txid !== txid) {
          await client.query("ROLLBACK");
          transactionStarted = false;

          return res.status(409).json({
            success: false,
            error: "Order has already been paid with another transaction."
          });
        }

        await client.query("COMMIT");
        transactionStarted = false;

        return res.json({
          success: true,
          message: "Order is already paid.",
          orderId: orderId,
          payment_status: "COMPLETED"
        });
      }

      // VERIFY ORDER PAYMENT STATUS
      if (
        order.status !== "PENDING" ||
        !["APPROVED", "APPROVAL_PENDING"].includes(
          order.payment_status
        )
      ) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(409).json({
          success: false,
          error: "Order is not ready for payment completion."
        });
      }

      // COMPLETE PAYMENT THROUGH PI SERVER
      let completionData = piPayment;

      if (!piPayment.status?.developer_completed) {

        const completionResponse = await fetch(
          `${PI_API_BASE}/payments/${encodeURIComponent(paymentId)}/complete`,
          {
            method: "POST",
            headers: {
              Authorization: `Key ${PI_API_KEY}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              txid: txid
            }),
            signal: AbortSignal.timeout(15000)
          }
        );

        completionData = await completionResponse.json().catch(() => ({}));

        if (!completionResponse.ok) {
          console.error(
            "Pi completion error:",
            completionData
          );

          await client.query("ROLLBACK");
          transactionStarted = false;

          return res.status(502).json({
            success: false,
            error: "Pi Server could not complete the payment."
          });
        }
      }

      // CONFIRM PI SERVER COMPLETION
      if (
        !completionData.status?.developer_completed ||
        !completionData.status?.transaction_verified ||
        !completionData.transaction?.verified ||
        completionData.transaction?.txid !== txid
      ) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(409).json({
          success: false,
          error: "Pi Server has not confirmed payment completion."
        });
      }

      // MARK ORDER AS PAID ONLY AFTER PI CONFIRMATION
      const updateResult = await client.query(
        `UPDATE customer_orders
         SET status = 'PAID',
             payment_status = 'COMPLETED',
             txid = $1,
             payment_updated_at = NOW()
         WHERE id = $2
         AND pi_user_id = $3
         AND payment_id = $4
         RETURNING *`,
        [
          txid,
          orderId,
          req.piUser.uid,
          paymentId
        ]
      );

      if (updateResult.rows.length === 0) {
        throw new Error("Order payment update failed.");
      }

      await client.query("COMMIT");
      transactionStarted = false;

      return res.json({
        success: true,
        message: "Pi payment completed successfully.",
        orderId: orderId,
        payment_status: "COMPLETED",
        order_status: "PAID"
      });

    } catch (error) {

      if (client && transactionStarted) {
        await client.query("ROLLBACK").catch(() => {});
      }

      console.error(
        "Payment completion error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Payment completion failed."
      });

    } finally {

      if (client) {
        client.release();
      }

    }
  }
);

// =====================================
// AGENT SALES
// =====================================

// Submit agent sale
app.post("/api/agents/sales", verifyPiUser, async (req, res) => {
  try {
    const {
      productId,
      quantity
    } = req.body;

    const piUserId = req.piUser.uid;
    const piUsername = req.piUser.username;

    const qty = Number(quantity);

    if (!productId || !Number.isFinite(qty) || qty <= 0) {
      return res.status(400).json({
        error: "Valid product and quantity are required"
      });
    }

    const products = {
      monti7: {
        name: "MONTI 7 in 1",
        price: 4500
      },
      composite: {
        name: "Composite Flour",
        price: 4000
      },
      super: {
        name: "Super 5K",
        price: 15000
      }
    };

    const product = products[productId];

    if (!product) {
      return res.status(400).json({
        error: "Invalid product"
      });
    }

    const agentResult = await pool.query(
      `SELECT id
       FROM agent_applications
       WHERE pi_user_id = $1
       AND status = 'APPROVED'
       ORDER BY created_at DESC
       LIMIT 1`,
      [piUserId]
    );

    if (agentResult.rows.length === 0) {
      return res.status(403).json({
        error: "Only approved agents can submit sales"
      });
    }

    const commission = qty * 300;
    const salesValue = qty * product.price;

    // Generate unique sale ID
    const saleId = `SALE-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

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
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'PENDING')
       RETURNING *`,
      [
        saleId,
        piUserId,
        piUsername,
        productId,
        product.name,
        qty,
        salesValue,
        commission
      ]
    );

    return res.status(201).json({
      message: "Sale submitted successfully",
      sale: result.rows[0]
    });

  } catch (error) {
    console.error("Agent sale error:", error.message);

    return res.status(500).json({
      error: "Failed to submit agent sale"
    });
  }
});


// Admin: Get all agent sales
app.get(
  "/api/admin/agents/sales",
  verifyPiUser,
  adminOnly,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT *
         FROM agent_sales
         ORDER BY created_at DESC`
      );

      return res.json(result.rows);

    } catch (error) {
      console.error("Admin sales error:", error.message);

      return res.status(500).json({
        error: "Failed to load agent sales"
      });
    }
  }
);


// Admin: Update agent sale status
app.patch(
  "/api/admin/agents/sales/:id/status",
  verifyPiUser,
  adminOnly,
  async (req, res) => {
    try {
      const { status } = req.body;
      const { id } = req.params;

      const allowedStatuses = [
        "VERIFIED",
        "REJECTED"
      ];

      if (!allowedStatuses.includes(status)) {
        return res.status(400).json({
          error: "Invalid sale status"
        });
      }

      const result = await pool.query(
        `UPDATE agent_sales
         SET status = $1,
             updated_at = NOW()
         WHERE id = $2
         RETURNING *`,
        [status, id]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({
          error: "Sale not found"
        });
      }

      return res.json({
        message: "Sale status updated",
        sale: result.rows[0]
      });

    } catch (error) {
      console.error("Update sale status error:", error.message);

      return res.status(500).json({
        error: "Failed to update sale status"
      });
    }
  }
);

// =====================================
// MARKETPLACE PRODUCTS
// GET ACTIVE PRODUCTS FROM NEON
// =====================================

app.get("/api/products", async (req, res) => {

  try {

    const result = await pool.query(
      `SELECT *
       FROM products
       WHERE active = TRUE
       ORDER BY created_at DESC`
    );

    return res.json({
      success: true,
      products: result.rows
    });

  } catch (error) {

    console.error(
      "Products error:",
      error
    );

    return res.status(500).json({
      success: false,
      error: "Failed to load products"
    });

  }

});

// Agent: Get my sales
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

      return res.json(result.rows);

    } catch (error) {
      console.error("My sales error:", error.message);

      return res.status(500).json({
        error: "Failed to load your sales"
      });
    }
  }
);

// Admin: Get products
app.get(
  "/api/admin/products",
  verifyPiUser,
  adminOnly,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT *
         FROM products
         ORDER BY created_at DESC`
      );

      return res.json(result.rows);

    } catch (error) {
      console.error("Admin products error:", error.message);

      return res.status(500).json({
        error: "Failed to load products"
      });
    }
  }
);

// =====================================
// ADMIN: UPLOAD PRODUCT IMAGE
// =====================================

app.post(
  "/api/admin/products/upload-image",
  verifyPiUser,
  adminOnly,
  upload.single("image"),
  async (req, res) => {

    try {

      const file = req.file;

      if (!file) {
        return res.status(400).json({
          success: false,
          error: "Please select a product image."
        });
      }

      // Maximum file size: 5 MB
      if (file.size > 5 * 1024 * 1024) {
        return res.status(400).json({
          success: false,
          error: "Image must not exceed 5 MB."
        });
      }

      const buffer = file.buffer;

      // JPEG signature
      const isJpeg =
        buffer.length >= 3 &&
        buffer[0] === 0xFF &&
        buffer[1] === 0xD8 &&
        buffer[2] === 0xFF;

      // PNG signature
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

      // WEBP signature
      const isWebp =
        buffer.length >= 12 &&
        buffer.toString("ascii", 0, 4) === "RIFF" &&
        buffer.toString("ascii", 8, 12) === "WEBP";

      let extension;
      let contentType;

      if (isJpeg && file.mimetype === "image/jpeg") {
        extension = "jpg";
        contentType = "image/jpeg";
      } else if (isPng && file.mimetype === "image/png") {
        extension = "png";
        contentType = "image/png";
      } else if (isWebp && file.mimetype === "image/webp") {
        extension = "webp";
        contentType = "image/webp";
      } else {
        return res.status(400).json({
          success: false,
          error: "Only valid JPEG, PNG and WebP images are allowed."
        });
      }

      const storagePath =
        "products/" +
        crypto.randomUUID() +
        "." +
        extension;

      const uploadResult = await supabase.storage
        .from(PRODUCT_IMAGES_BUCKET)
        .upload(
          storagePath,
          buffer,
          {
            contentType: contentType,
            upsert: false
          }
        );

      if (uploadResult.error) {
        throw new Error(uploadResult.error.message);
      }

      const publicResult = supabase.storage
        .from(PRODUCT_IMAGES_BUCKET)
        .getPublicUrl(storagePath);

      return res.status(201).json({
        success: true,
        message: "Product image uploaded successfully.",
        imageUrl: publicResult.data.publicUrl,
        path: storagePath
      });

    } catch (error) {

      console.error(
        "Product image upload error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to upload product image."
      });

    }
  }
);

// =====================================
// ADMIN: ADD PRODUCT
// FIX REQUIRED PRODUCT ID
// =====================================

app.post(
  "/api/admin/products",
  verifyPiUser,
  adminOnly,
  async (req, res) => {

    try {

      const {
        name,
        description,
        price,
        image
      } = req.body || {};

      if (
        typeof name !== "string" ||
        !name.trim() ||
        !Number.isFinite(Number(price)) ||
        Number(price) <= 0
      ) {

        return res.status(400).json({
          success: false,
          error: "Product name and valid price are required."
        });

      }

      // GENERATE UNIQUE PRODUCT ID
      const productId =
        "product-" + crypto.randomUUID();

      const result = await pool.query(
        `INSERT INTO products
         (
           id,
           name,
           description,
           price,
           image_url,
           active
         )
         VALUES ($1, $2, $3, $4, $5, TRUE)
         RETURNING *`,
        [
          productId,
          name.trim(),
          description || "",
          Number(price),
          image || ""
        ]
      );

      return res.status(201).json({
        success: true,
        message: "Product added successfully.",
        product: result.rows[0]
      });

    } catch (error) {

      console.error(
        "Add product error:",
        error
      );

      return res.status(500).json({
        success: false,
        error: "Failed to add product: " + error.message
      });

    }

  }
);

// =====================================
// ADMIN: UPLOAD ADVERTISEMENT MEDIA
// IMAGE AND VIDEO
// =====================================

app.post(
  "/api/admin/advertisements/upload-media",
  verifyPiUser,
  adminOnly,
  advertisementUpload.single("media"),
  async (req, res) => {

    try {

      const file = req.file;

      if (!file) {
        return res.status(400).json({
          success: false,
          error: "Please select an image or video."
        });
      }

      const buffer = file.buffer;

      let extension;
      let contentType;
      let mediaType;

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

      // WEBP
      const isWebp =
        buffer.length >= 12 &&
        buffer.toString("ascii", 0, 4) === "RIFF" &&
        buffer.toString("ascii", 8, 12) === "WEBP";

      // MP4
      const isMp4 =
        buffer.length >= 12 &&
        buffer.toString("ascii", 4, 8) === "ftyp";

      // WEBM
      const isWebm =
        buffer.length >= 4 &&
        buffer[0] === 0x1A &&
        buffer[1] === 0x45 &&
        buffer[2] === 0xDF &&
        buffer[3] === 0xA3;

      if (isJpeg && file.mimetype === "image/jpeg") {

        extension = "jpg";
        contentType = "image/jpeg";
        mediaType = "IMAGE";

      } else if (isPng && file.mimetype === "image/png") {

        extension = "png";
        contentType = "image/png";
        mediaType = "IMAGE";

      } else if (isWebp && file.mimetype === "image/webp") {

        extension = "webp";
        contentType = "image/webp";
        mediaType = "IMAGE";

      } else if (isMp4 && file.mimetype === "video/mp4") {

        extension = "mp4";
        contentType = "video/mp4";
        mediaType = "VIDEO";

      } else if (isWebm && file.mimetype === "video/webm") {

        extension = "webm";
        contentType = "video/webm";
        mediaType = "VIDEO";

      } else {

        return res.status(400).json({
          success: false,
          error: "Only valid JPEG, PNG, WebP, MP4 and WebM files are allowed."
        });

      }

      const storagePath =
        "advertisements/" +
        crypto.randomUUID() +
        "." +
        extension;

      const uploadResult = await supabase.storage
        .from(ADVERTISEMENT_MEDIA_BUCKET)
        .upload(
          storagePath,
          buffer,
          {
            contentType: contentType,
            upsert: false
          }
        );

      if (uploadResult.error) {
        throw new Error(uploadResult.error.message);
      }

      const publicResult = supabase.storage
        .from(ADVERTISEMENT_MEDIA_BUCKET)
        .getPublicUrl(storagePath);

      return res.status(201).json({
        success: true,
        message: "Advertisement media uploaded successfully.",
        mediaUrl: publicResult.data.publicUrl,
        path: storagePath,
        mediaType: mediaType
      });

    } catch (error) {

      console.error(
        "Advertisement media upload error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to upload advertisement media."
      });

    }

  }
);

// =====================================
// ADMIN: GET ALL ADVERTISEMENTS
// =====================================

app.get(
  "/api/admin/advertisements",
  verifyPiUser,
  adminOnly,
  async (req, res) => {

    try {

      const result = await pool.query(`
        SELECT *
        FROM advertisements
        ORDER BY display_order ASC, created_at DESC
      `);

      return res.status(200).json({
        success: true,
        count: result.rows.length,
        advertisements: result.rows
      });

    } catch (error) {

      console.error(
        "Get advertisements error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to retrieve advertisements."
      });

    }

  }
);

// =====================================
// ADMIN: CREATE ADVERTISEMENT
// =====================================

app.post(
  "/api/admin/advertisements",
  verifyPiUser,
  adminOnly,
  async (req, res) => {

    try {

      const {
        title,
        description,
        advertiser_name,
        mediaUrl,
        mediaType,
        click_url,
        start_at,
        end_at,
        display_order
      } = req.body || {};

      // VALIDATE REQUIRED FIELDS
      const titleValue = String(title || "").trim();
      const mediaUrlValue = String(mediaUrl || "").trim();
      const mediaTypeValue = String(mediaType || "")
        .trim()
        .toUpperCase();

      if (
        !titleValue ||
        !mediaUrlValue ||
        !mediaTypeValue ||
        !start_at ||
        !end_at
      ) {
        return res.status(400).json({
          success: false,
          error: "Title, media, media type, start date and end date are required."
        });
      }

      if (titleValue.length > 200) {
        return res.status(400).json({
          success: false,
          error: "Advertisement title must not exceed 200 characters."
        });
      }

      // VALIDATE MEDIA TYPE
      if (!["IMAGE", "VIDEO"].includes(mediaTypeValue)) {
        return res.status(400).json({
          success: false,
          error: "Media type must be IMAGE or VIDEO."
        });
      }

      // VALIDATE SUPABASE MEDIA URL
      let parsedMediaUrl;

      try {
        parsedMediaUrl = new URL(mediaUrlValue);
      } catch {
        return res.status(400).json({
          success: false,
          error: "Invalid advertisement media URL."
        });
      }

      const expectedStoragePath =
        "/storage/v1/object/public/" +
        ADVERTISEMENT_MEDIA_BUCKET +
        "/";

      if (
        parsedMediaUrl.protocol !== "https:" ||
        parsedMediaUrl.origin !==
          new URL(process.env.SUPABASE_URL).origin ||
        !parsedMediaUrl.pathname.includes(expectedStoragePath)
      ) {
        return res.status(400).json({
          success: false,
          error: "Media must be uploaded to the advertisement storage bucket."
        });
      }

      // VALIDATE DATES
      const startDate = new Date(start_at);
      const endDate = new Date(end_at);

      if (
        Number.isNaN(startDate.getTime()) ||
        Number.isNaN(endDate.getTime()) ||
        endDate <= startDate
      ) {
        return res.status(400).json({
          success: false,
          error: "Invalid advertisement dates. End date must be after start date."
        });
      }

      // VALIDATE CLICK URL
      let clickUrlValue = null;

      if (click_url) {
        try {
          const parsedClickUrl = new URL(
            String(click_url).trim()
          );

          if (
            !["https:", "http:"].includes(parsedClickUrl.protocol)
          ) {
            throw new Error("Invalid URL protocol");
          }

          clickUrlValue = parsedClickUrl.toString();

        } catch {
          return res.status(400).json({
            success: false,
            error: "Please provide a valid advertisement click URL."
          });
        }
      }

      // VALIDATE DISPLAY ORDER
      const displayOrder = Number(display_order || 0);

      if (
        !Number.isInteger(displayOrder) ||
        displayOrder < 0
      ) {
        return res.status(400).json({
          success: false,
          error: "Display order must be a non-negative integer."
        });
      }

      // SAVE ADVERTISEMENT
      const result = await pool.query(
        `INSERT INTO advertisements
        (
          title,
          description,
          advertiser_name,
          media_url,
          media_type,
          click_url,
          status,
          start_at,
          end_at,
          display_order,
          created_by_pi_uid
        )
        VALUES
        ($1, $2, $3, $4, $5, $6, 'DRAFT',
         $7, $8, $9, $10)
        RETURNING *`,
        [
          titleValue,
          String(description || "").trim(),
          String(advertiser_name || "").trim(),
          mediaUrlValue,
          mediaTypeValue,
          clickUrlValue,
          startDate.toISOString(),
          endDate.toISOString(),
          displayOrder,
          req.piUser.uid
        ]
      );

      return res.status(201).json({
        success: true,
        message: "Advertisement created successfully. It is saved as DRAFT.",
        advertisement: result.rows[0]
      });

    } catch (error) {

      console.error(
        "Create advertisement error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to create advertisement."
      });

    }

  }
);
// =====================================
// ADMIN: UPDATE ADVERTISEMENT STATUS
// =====================================

app.patch(
  "/api/admin/advertisements/:id/status",
  verifyPiUser,
  adminOnly,
  async (req, res) => {
    try {
      const { id } = req.params;

      const status = String(
        req.body.status || ""
      ).trim().toUpperCase();

      const allowedStatuses = [
        "APPROVED",
        "PAUSED",
        "REJECTED"
      ];

      if (!allowedStatuses.includes(status)) {
        return res.status(400).json({
          success: false,
          error: "Invalid advertisement status."
        });
      }

      const result = await pool.query(
        `UPDATE advertisements
         SET status = $1,
             updated_at = NOW()
         WHERE id = $2
         RETURNING *`,
        [status, id]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({
          success: false,
          error: "Advertisement not found."
        });
      }

      return res.status(200).json({
        success: true,
        message: "Advertisement status updated successfully.",
        advertisement: result.rows[0]
      });

    } catch (error) {
      console.error(
        "Update advertisement status error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to update advertisement status."
      });
    }
  }
);


// =====================================
// PUBLIC: GET ACTIVE ADVERTISEMENTS
// =====================================

app.get(
  "/api/advertisements/active",
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT
           id,
           title,
           description,
           advertiser_name,
           media_url,
           media_type,
           click_url,
           start_at,
           end_at,
           display_order
         FROM advertisements
         WHERE status = 'APPROVED'
           AND start_at <= NOW()
           AND end_at > NOW()
         ORDER BY display_order ASC, created_at DESC
         LIMIT 20`
      );

      return res.status(200).json({
        success: true,
        count: result.rows.length,
        advertisements: result.rows
      });

    } catch (error) {
      console.error(
        "Get active advertisements error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to load advertisements."
      });
    }
  }
);
// =====================================
// CUSTOMER ORDERS
// SERVER-SIDE PRICE CALCULATION
// =====================================

// Customer: Submit a new order
app.post("/api/orders", verifyPiUser, async (req, res) => {
  let client;
  let transactionStarted = false;

  try {
    const {
      customerName,
      customer,
      phone,
      location,
      notes,
      items
    } = req.body;

    const customerValue = String(
      customerName || customer || ""
    ).trim();

    const phoneValue = String(phone || "").trim();
    const locationValue = String(location || "").trim();

    if (
      !customerValue ||
      !phoneValue ||
      !locationValue ||
      !Array.isArray(items) ||
      items.length === 0 ||
      items.length > 100
    ) {
      return res.status(400).json({
        success: false,
        error: "Please provide valid customer and order details."
      });
    }

    // VALIDATE PRODUCT IDS AND QUANTITIES
    const requestedItems = items.map(item => ({
      productId: String(
        item.productId || item.id || ""
      ).trim(),
      quantity: Number(item.quantity)
    }));

    for (const item of requestedItems) {
      if (
        !item.productId ||
        !Number.isInteger(item.quantity) ||
        item.quantity < 1 ||
        item.quantity > 10000
      ) {
        return res.status(400).json({
          success: false,
          error: "Invalid product or quantity."
        });
      }
    }

    // GET CURRENT PI PRICE
    const piSnapshot = await getFreshPiPriceSnapshot();

    const piPriceRWF = Number(
      piSnapshot.pi_price_rwf
    );

    if (
      !Number.isFinite(piPriceRWF) ||
      piPriceRWF <= 0
    ) {
      throw new Error("Invalid Pi price.");
    }

    // CONNECT TO DATABASE
    client = await pool.connect();

    await client.query("BEGIN");
    transactionStarted = true;

    // GET REAL PRODUCT PRICES FROM DATABASE
    const productIds = [
      ...new Set(
        requestedItems.map(item => item.productId)
      )
    ];

    const productsResult = await client.query(
      `SELECT id, name, price
       FROM products
       WHERE id = ANY($1::text[])
       AND active = TRUE
       FOR SHARE`,
      [productIds]
    );

    const productMap = new Map();

    productsResult.rows.forEach(product => {
      productMap.set(product.id, product);
    });

    if (productMap.size !== productIds.length) {
      await client.query("ROLLBACK");
      transactionStarted = false;

      return res.status(400).json({
        success: false,
        error: "One or more products are unavailable."
      });
    }

    // CALCULATE ORDER USING DATABASE PRICES
    let orderTotal = 0;

    const verifiedItems = requestedItems.map(item => {
      const product = productMap.get(item.productId);
      const productPrice = Number(product.price);

      if (
        !Number.isFinite(productPrice) ||
        productPrice <= 0
      ) {
        throw new Error("Invalid product price.");
      }

      const itemTotal = Number(
        (productPrice * item.quantity).toFixed(2)
      );

      orderTotal += itemTotal;

      return {
        productId: product.id,
        productName: product.name,
        price: productPrice,
        quantity: item.quantity,
        total: itemTotal
      };
    });

    orderTotal = Number(orderTotal.toFixed(2));

    if (
      !Number.isFinite(orderTotal) ||
      orderTotal <= 0
    ) {
      throw new Error("Invalid order total.");
    }

    // CONVERT RWF TO PI
    const piAmount = Number(
      (orderTotal / piPriceRWF).toFixed(7)
    );

    if (
      !Number.isFinite(piAmount) ||
      piAmount <= 0
    ) {
      throw new Error("Invalid Pi payment amount.");
    }

    // CREATE ORDER ID
    const orderId =
      "ORDER-" +
      Date.now() +
      "-" +
      crypto.randomUUID().slice(0, 8);

    // SAVE ORDER AND PI PRICE SNAPSHOT
    const result = await client.query(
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
         status,
         pi_amount,
         pi_price_rwf,
         payment_status
       )
       VALUES
       ($1, $2, $3, $4, $5, $6, $7, $8, $9,
        'PENDING', $10, $11, 'UNPAID')
       RETURNING *,
       customer AS customer_name`,
      [
        orderId,
        req.piUser.uid,
        req.piUser.username,
        customerValue,
        phoneValue,
        locationValue,
        String(notes || ""),
        JSON.stringify(verifiedItems),
        orderTotal,
        piAmount,
        piPriceRWF
      ]
    );

    await client.query("COMMIT");
    transactionStarted = false;

    return res.status(201).json({
      success: true,
      message: "Order created successfully. Pi payment is pending.",
      order: result.rows[0],
      payment: {
        currency: "Pi",
        pi_amount: piAmount,
        pi_price_rwf: piPriceRWF,
        total_rwf: orderTotal,
        payment_status: "UNPAID"
      }
    });

  } catch (error) {
    if (client && transactionStarted) {
      await client.query("ROLLBACK").catch(() => {});
    }

    console.error(
      "Submit customer order error:",
      error.message
    );

    return res.status(500).json({
      success: false,
      error: "Failed to create customer order."
    });

  } finally {
    if (client) {
      client.release();
    }
  }
});

// =====================================
// CUSTOMER: GET MY ORDERS
// PI AUTHENTICATION REQUIRED
// =====================================

app.get(
  "/api/orders/me",
  verifyPiUser,
  async (req, res) => {
    try {
      console.log(
        "MY ORDERS REQUEST:",
        req.piUser.username,
        req.piUser.uid
      );

      const result = await pool.query(
        `SELECT *,
         customer AS customer_name
         FROM customer_orders
         WHERE pi_user_id = $1
         ORDER BY created_at DESC`,
        [req.piUser.uid]
      );

      console.log(
        "MY ORDERS SUCCESS:",
        req.piUser.username,
        "ORDERS:",
        result.rows.length
      );

      return res.json({
        success: true,
        orders: result.rows
      });

    } catch (error) {
      console.error(
        "My orders error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to load your orders."
      });
    }
  }
);

// =====================================
// CUSTOMER: GET MY NOTIFICATIONS
// =====================================

app.get("/api/notifications/me", verifyPiUser, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT *
       FROM customer_notifications
       WHERE pi_user_id = $1
       ORDER BY created_at DESC`,
      [req.piUser.uid]
    );

    return res.json({
      success: true,
      notifications: result.rows
    });

  } catch (error) {
    console.error("My notifications error:", error.message);

    return res.status(500).json({
      success: false,
      error: "Failed to load notifications"
    });
  }
});

// =====================================
// CUSTOMER: MARK NOTIFICATION AS READ
// =====================================

app.patch(
  "/api/notifications/:id/read",
  verifyPiUser,
  async (req, res) => {
    try {

      const { id } = req.params;

      const result = await pool.query(
        `UPDATE customer_notifications
         SET is_read = TRUE
         WHERE id = $1
         AND pi_user_id = $2
         RETURNING *`,
        [id, req.piUser.uid]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({
          success: false,
          error: "Notification not found"
        });
      }

      return res.json({
        success: true,
        message: "Notification marked as read",
        notification: result.rows[0]
      });

    } catch (error) {

      console.error(
        "Mark notification as read error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to mark notification as read"
      });

    }
  }
);

// =====================================
// ADMIN: GET ALL CUSTOMER ORDERS
// =====================================

app.get(
  "/api/admin/orders",
  verifyPiUser,
  adminOnly,
  async (req, res) => {

    try {

      console.log(
        "ADMIN ORDERS REQUEST:",
        req.piUser.username
      );

      const result = await pool.query(
        `SELECT *,
                customer AS customer_name
         FROM customer_orders
         ORDER BY created_at DESC`
      );

      console.log(
        "ADMIN ORDERS SUCCESS:",
        result.rows.length
      );

      return res.status(200).json({
        success: true,
        orders: result.rows
      });

    } catch (error) {

      console.error(
        "Get admin customer orders error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to load customer orders."
      });

    }
  }
);

// =====================================
// ADMIN: UPDATE CUSTOMER ORDER
// FULFILLMENT STATUS
// WITH STRICT STATUS TRANSITIONS
// =====================================

app.patch(
  "/api/admin/orders/:id/status",
  verifyPiUser,
  adminOnly,
  async (req, res) => {

    try {

      const { id } = req.params;

      const status = String(
        req.body.status || ""
      ).trim().toUpperCase();

      const allowedStatuses = [
        "CONFIRMED",
        "PROCESSING",
        "COMPLETED",
        "REJECTED"
      ];

      if (!allowedStatuses.includes(status)) {
        return res.status(400).json({
          success: false,
          error: "Invalid fulfillment status."
        });
      }

      // GET EXISTING ORDER

      const previousOrder = await pool.query(
        `SELECT
           id,
           payment_status,
           fulfillment_status,
           pi_user_id
         FROM customer_orders
         WHERE id = $1`,
        [id]
      );

      if (previousOrder.rows.length === 0) {
        return res.status(404).json({
          success: false,
          error: "Order not found."
        });
      }

      const order = previousOrder.rows[0];

      const oldStatus = String(
        order.fulfillment_status || "PENDING"
      ).trim().toUpperCase();

      const paymentStatus = String(
        order.payment_status || ""
      ).trim().toUpperCase();

      console.log("ORDER STATUS UPDATE:", {
        id,
        oldStatus,
        paymentStatus,
        requestedStatus: status
      });

      // TERMINAL STATUS PROTECTION

      if (
        oldStatus === "COMPLETED" ||
        oldStatus === "REJECTED"
      ) {
        return res.status(409).json({
          success: false,
          error: `This order is already ${oldStatus} and cannot be changed.`,
          current_status: oldStatus
        });
      }

      // DEFINE ALLOWED TRANSITIONS

      const allowedTransitions = {
        PENDING: [
          "CONFIRMED",
          "REJECTED"
        ],

        CONFIRMED: [
          "PROCESSING",
          "REJECTED"
        ],

        PROCESSING: [
          "COMPLETED",
          "REJECTED"
        ]
      };

      const nextStatuses =
        allowedTransitions[oldStatus] || [];

      if (!nextStatuses.includes(status)) {
        return res.status(409).json({
          success: false,
          error: `Invalid order transition: ${oldStatus} to ${status}.`,
          current_status: oldStatus,
          requested_status: status,
          allowed_next_statuses: nextStatuses
        });
      }

      // PAYMENT MUST BE COMPLETED
      // BEFORE CONFIRMING OR PROCESSING

      if (
        status !== "REJECTED" &&
        paymentStatus !== "COMPLETED"
      ) {
        return res.status(409).json({
          success: false,
          error: "Payment must be completed before processing this order.",
          payment_status: paymentStatus
        });
      }

      // UPDATE ONLY IF STATUS HAS NOT CHANGED
      // THIS ALSO PROTECTS AGAINST SIMULTANEOUS UPDATES

      const result = await pool.query(
        `UPDATE customer_orders
         SET fulfillment_status = $1
         WHERE id = $2
         AND COALESCE(
           NULLIF(UPPER(fulfillment_status), ''),
           'PENDING'
         ) = $3
         RETURNING *`,
        [
          status,
          id,
          oldStatus
        ]
      );

      if (result.rows.length === 0) {
        return res.status(409).json({
          success: false,
          error: "Order status changed. Please refresh and try again."
        });
      }

      // CREATE CUSTOMER NOTIFICATION

      if (
        oldStatus !== status &&
        order.pi_user_id
      ) {

        try {

          await pool.query(
            `INSERT INTO customer_notifications
             (
               order_id,
               pi_user_id,
               notification_type,
               title,
               message
             )
             VALUES ($1, $2, $3, $4, $5)`,
            [
              id,
              order.pi_user_id,
              status,
              "Order Status Updated",
              `Your order ${id} is now ${status}.`
            ]
          );

        } catch (notificationError) {

          console.error(
            "Customer notification error:",
            notificationError.message
          );

        }
      }

      console.log("ORDER STATUS UPDATED SUCCESSFULLY:", {
        id,
        previousStatus: oldStatus,
        newStatus: status
      });

      return res.status(200).json({
        success: true,
        message: "Order fulfillment status updated successfully.",
        order: result.rows[0]
      });

    } catch (error) {

      console.error(
        "Update order fulfillment status error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Failed to update order fulfillment status."
      });

    }

  }
);

// =====================================
// GLOBAL ERROR HANDLER
// =====================================

app.use((error, req, res, next) => {
  console.error("Server error:", error.message);

  if (res.headersSent) {
    return next(error);
  }

  return res.status(500).json({
    error: "Internal server error"
  });
});

// =====================================
// START SERVER
// =====================================

app.listen(PORT, () => {
  console.log(`AMANA HUB server running on port ${PORT}`);
});
