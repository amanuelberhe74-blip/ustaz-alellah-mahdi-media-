
/*
========================================
USTAZ ALELLAH MAHDI MEDIA
MAIN SERVER
========================================
*/

const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 10000;

// ========================================
// ENVIRONMENT VARIABLES
// ========================================

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY;

const ADMIN_CODE = process.env.ADMIN_CODE;
const ADMIN_SESSION_SECRET =
  process.env.ADMIN_SESSION_SECRET;

const TELEGRAM_BOT_TOKEN =
  process.env.TELEGRAM_BOT_TOKEN;

const TELEGRAM_CHANNEL =
  process.env.TELEGRAM_CHANNEL || "@ustaz_alellah_mahdi";

// ========================================
// BASIC SETTINGS
// ========================================

app.use(express.json({ limit: "10mb" }));
app.use(express.static(path.join(__dirname, "public")));

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    app: "USTAZ ALELLAH MAHDI MEDIA"
  });
});

// ========================================
// CHECK CONFIGURATION
// ========================================

function checkDatabase() {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    throw new Error("Supabase environment variables are missing");
  }
}

// ========================================
// SUPABASE REST HELPER
// ========================================

async function databaseRequest(
  table,
  method = "GET",
  query = "",
  body = null
) {
  checkDatabase();

  const url =
    `${SUPABASE_URL}/rest/v1/${table}` +
    (query ? `?${query}` : "");

  const headers = {
    "apikey": SUPABASE_SERVICE_ROLE_KEY,
    "Authorization": `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`,
    "Content-Type": "application/json",
    "Prefer": "return=representation"
  };

  const response = await fetch(url, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined
  });

  const resultText = await response.text();

  if (!response.ok) {
    console.error("Database error:", resultText);
    throw new Error("Database request failed");
  }

  return resultText ? JSON.parse(resultText) : [];
}

// ========================================
// ADMIN SESSION SECURITY
// ========================================

function createAdminToken() {
  const payload = Buffer.from(
    JSON.stringify({
      admin: true,
      expires: Date.now() + 8 * 60 * 60 * 1000
    })
  ).toString("base64url");

  const signature = crypto
    .createHmac("sha256", ADMIN_SESSION_SECRET)
    .update(payload)
    .digest("hex");

  return `${payload}.${signature}`;
}

function verifyAdminToken(token) {
  if (!token || !ADMIN_SESSION_SECRET) return false;

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  const [payload, signature] = parts;

  const expected = crypto
    .createHmac("sha256", ADMIN_SESSION_SECRET)
    .update(payload)
    .digest("hex");

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);

  if (a.length !== b.length) return false;
  if (!crypto.timingSafeEqual(a, b)) return false;

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString()
    );

    return data.admin === true && data.expires > Date.now();
  } catch {
    return false;
  }
}

function requireAdmin(req, res, next) {
  const token = (req.headers.authorization || "")
    .replace(/^Bearer\s+/i, "");

  if (!verifyAdminToken(token)) {
    return res.status(401).json({
      error: "Admin login required"
    });
  }

  next();
}

// ========================================
// ADMIN LOGIN
// ========================================

app.post("/api/admin/login", (req, res) => {
  if (!ADMIN_CODE || !ADMIN_SESSION_SECRET) {
    return res.status(500).json({
      error: "Admin environment variables are missing"
    });
  }

  const submittedCode = String(req.body.code || "");

  const submitted = Buffer.from(submittedCode);
  const saved = Buffer.from(ADMIN_CODE);

  if (
    submitted.length !== saved.length ||
    !crypto.timingSafeEqual(submitted, saved)
  ) {
    return res.status(401).json({
      error: "Incorrect admin code"
    });
  }

  res.json({
    success: true,
    token: createAdminToken()
  });
});

// ========================================
// PUBLIC: GET PUBLISHED POSTS
// ========================================

app.get("/api/posts", async (req, res) => {
  try {
    const posts = await databaseRequest(
      "media_posts",
      "GET",
      "select=*&is_published=eq.true&order=created_at.desc"
    );

    res.json(posts);
  } catch (error) {
    res.status(500).json({ error: "Could not load posts" });
  }
});

// ========================================
// PUBLIC: GET COMMENTS
// ========================================

app.get("/api/posts/:id/comments", async (req, res) => {
  try {
    const id = encodeURIComponent(req.params.id);

    const comments = await databaseRequest(
      "media_comments",
      "GET",
      `select=*&post_id=eq.${id}&order=created_at.asc`
    );

    res.json(comments);
  } catch (error) {
    res.status(500).json({ error: "Could not load comments" });
  }
});

// ========================================
// PUBLIC: ADD COMMENT
// ========================================

app.post("/api/posts/:id/comments", async (req, res) => {
  try {
    const { visitor_id, visitor_name, comment_text } = req.body;

    if (
      typeof visitor_id !== "string" ||
      visitor_id.length < 10 ||
      visitor_id.length > 100 ||
      typeof visitor_name !== "string" ||
      visitor_name.trim().length < 1 ||
      visitor_name.length > 80 ||
      typeof comment_text !== "string" ||
      comment_text.trim().length < 1 ||
      comment_text.length > 2000
    ) {
      return res.status(400).json({
        error: "Invalid comment information"
      });
    }

    const result = await databaseRequest(
      "media_comments",
      "POST",
      "",
      {
        post_id: req.params.id,
        visitor_id,
        visitor_name: visitor_name.trim(),
        comment_text: comment_text.trim()
      }
    );

    res.status(201).json(result[0]);
  } catch (error) {
    res.status(500).json({ error: "Could not save comment" });
  }
});

// ========================================
// PUBLIC: GET LIKE COUNT
// ========================================

app.get("/api/posts/:id/likes", async (req, res) => {
  try {
    const id = encodeURIComponent(req.params.id);

    const likes = await databaseRequest(
      "media_likes",
      "GET",
      `select=id&post_id=eq.${id}`
    );

    res.json({ count: likes.length });
  } catch (error) {
    res.status(500).json({ error: "Could not load likes" });
  }
});

// ========================================
// PUBLIC: ADD LIKE
// ========================================

app.post("/api/posts/:id/likes", async (req, res) => {
  try {
    const { visitor_id } = req.body;

    if (
      typeof visitor_id !== "string" ||
      visitor_id.length < 10 ||
      visitor_id.length > 100
    ) {
      return res.status(400).json({
        error: "Invalid visitor ID"
      });
    }

    const result = await databaseRequest(
      "media_likes",
      "POST",
      "",
      {
        post_id: req.params.id,
        visitor_id
      }
    );

    res.status(201).json({
      success: true,
      like: result[0]
    });
  } catch (error) {
    res.status(500).json({
      error: "Like could not be added"
    });
  }
});

// ========================================
// PUBLIC: REMOVE LIKE
// ========================================

app.delete("/api/posts/:id/likes", async (req, res) => {
  try {
    const visitorId = String(req.query.visitor_id || "");

    if (visitorId.length < 10 || visitorId.length > 100) {
      return res.status(400).json({
        error: "Invalid visitor ID"
      });
    }

    const id = encodeURIComponent(req.params.id);
    const visitor = encodeURIComponent(visitorId);

    await databaseRequest(
      "media_likes",
      "DELETE",
      `post_id=eq.${id}&visitor_id=eq.${visitor}`
    );

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({
      error: "Like could not be removed"
    });
  }
});

// ========================================
// TELEGRAM: SEND PUBLISHED POST
// ========================================

async function sendToTelegram(post) {
  if (!TELEGRAM_BOT_TOKEN) {
    console.log("Telegram token is not configured.");
    return null;
  }

  const message = [
    "📢 USTAZ ALELLAH MAHDI MEDIA",
    "",
    post.title || "",
    post.content || "",
    "",
    post.media_url || ""
  ].filter(Boolean).join("\n");

  const response = await fetch(
    `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        chat_id: TELEGRAM_CHANNEL,
        text: message.slice(0, 4000),
        disable_web_page_preview: false
      })
    }
  );

  const result = await response.json();

  if (!result.ok) {
    console.error("Telegram publishing failed:", result.description);
    return null;
  }

  return String(result.result.message_id);
}

// ========================================
// ADMIN: CREATE POST
// ========================================

app.post(
  "/api/admin/posts",
  requireAdmin,
  async (req, res) => {
    try {
      const {
        title,
        content,
        media_type,
        media_url,
        thumbnail_url,
        is_published
      } = req.body;

      if (
        !["text", "image", "video"].includes(media_type)
      ) {
        return res.status(400).json({
          error: "Invalid media type"
        });
      }

      const posts = await databaseRequest(
        "media_posts",
        "POST",
        "",
        {
          title: String(title || "").slice(0, 250),
          content: String(content || "").slice(0, 20000),
          media_type,
          media_url: media_url || null,
          thumbnail_url: thumbnail_url || null,
          is_published: is_published !== false
        }
      );

      const post = posts[0];

      if (post.is_published) {
        const telegramId = await sendToTelegram(post);

        if (telegramId) {
          await databaseRequest(
            "media_posts",
            "PATCH",
            `id=eq.${encodeURIComponent(post.id)}`,
            { telegram_message_id: telegramId }
          );
        }
      }

      res.status(201).json({
        success: true,
        post
      });
    } catch (error) {
      console.error(error);
      res.status(500).json({
        error: "Could not create post"
      });
    }
  }
);

// ========================================
// ADMIN: EDIT POST
// ========================================

app.patch(
  "/api/admin/posts/:id",
  requireAdmin,
  async (req, res) => {
    try {
      const allowed = [
        "title",
        "content",
        "media_type",
        "media_url",
        "thumbnail_url",
        "is_published"
      ];

      const update = {};

      for (const key of allowed) {
        if (req.body[key] !== undefined) {
          update[key] = req.body[key];
        }
      }

      update.updated_at = new Date().toISOString();

      const result = await databaseRequest(
        "media_posts",
        "PATCH",
        `id=eq.${encodeURIComponent(req.params.id)}`,
        update
      );

      res.json({
        success: true,
        post: result[0] || null
      });
    } catch (error) {
      res.status(500).json({
        error: "Could not edit post"
      });
    }
  }
);

// ========================================
// ADMIN: DELETE POST
// ========================================

app.delete(
  "/api/admin/posts/:id",
  requireAdmin,
  async (req, res) => {
    try {
      await databaseRequest(
        "media_posts",
        "DELETE",
        `id=eq.${encodeURIComponent(req.params.id)}`
      );

      res.json({ success: true });
    } catch (error) {
      res.status(500).json({
        error: "Could not delete post"
      });
    }
  }
);

// ========================================
// HOME PAGE
// ========================================

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// ========================================
// START SERVER
// ========================================

app.listen(PORT, () => {
  console.log(
    `USTAZ ALELLAH MAHDI MEDIA running on port ${PORT}`
  );
});
