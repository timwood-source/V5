// Google Drive integration for report attachments (v4.1).
//
// Files are stored in a Shared Drive folder owned by PHS Security.
// A Google Cloud service account (member of that Shared Drive) authenticates
// server-side; the browser never sees Google credentials. Uploads use Drive's
// resumable protocol: this server mints a one-time upload session, and the
// browser streams file bytes straight to Google against that session URL.
//
// Required Netlify environment variables:
//   GOOGLE_SERVICE_ACCOUNT_EMAIL  service account's client_email
//   GOOGLE_SERVICE_ACCOUNT_KEY   service account's private_key (PEM). Paste
//                                 with literal \n sequences or real newlines.
//   DRIVE_FOLDER_ID              ID of the attachments folder in the Shared Drive

import { importPKCS8, SignJWT } from "jose";

const TOKEN_URL = "https://oauth2.googleapis.com/token";
const DRIVE_SCOPE = "https://www.googleapis.com/auth/drive";

export const DRIVE_FILE_ID_PATTERN = /^[A-Za-z0-9_-]{10,128}$/;

export function driveConfig() {
  const email = process.env.GOOGLE_SERVICE_ACCOUNT_EMAIL || "";
  const rawKey = process.env.GOOGLE_SERVICE_ACCOUNT_KEY || "";
  const folderId = process.env.DRIVE_FOLDER_ID || "";
  if (!email) throw new Error("Missing Netlify environment variable: GOOGLE_SERVICE_ACCOUNT_EMAIL");
  if (!rawKey) throw new Error("Missing Netlify environment variable: GOOGLE_SERVICE_ACCOUNT_KEY");
  if (!folderId) throw new Error("Missing Netlify environment variable: DRIVE_FOLDER_ID");
  // Netlify env vars often arrive with escaped newlines; normalize either way.
  const privateKey = rawKey.includes("\\n") ? rawKey.replace(/\\n/g, "\n") : rawKey;
  return { email, privateKey, folderId };
}

// Access token cache (module scope survives warm invocations).
let cachedToken = null;
let cachedTokenExpires = 0;

export async function getDriveAccessToken() {
  const now = Date.now();
  if (cachedToken && now < cachedTokenExpires - 60_000) return cachedToken;

  const { email, privateKey } = driveConfig();
  const key = await importPKCS8(privateKey, "RS256");

  const assertion = await new SignJWT({ scope: DRIVE_SCOPE })
    .setProtectedHeader({ alg: "RS256", typ: "JWT" })
    .setIssuer(email)
    .setSubject(email)
    .setAudience(TOKEN_URL)
    .setIssuedAt()
    .setExpirationTime("1h")
    .sign(key);

  const response = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.access_token) {
    throw new Error(`Google auth failed (${response.status}): ${data.error_description || data.error || "no token returned"}`);
  }

  cachedToken = data.access_token;
  cachedTokenExpires = now + Number(data.expires_in || 3600) * 1000;
  return cachedToken;
}

/**
 * Fetches Drive file metadata and verifies the file really lives in the
 * hub's attachments folder. Throws on any mismatch so callers can't submit
 * or download arbitrary Drive file IDs.
 */
export async function getVerifiedAttachmentMeta(fileId) {
  const { folderId } = driveConfig();
  if (!DRIVE_FILE_ID_PATTERN.test(String(fileId || ""))) {
    throw new Error("Invalid attachment reference.");
  }

  const token = await getDriveAccessToken();
  const fields = "id,name,size,mimeType,parents,trashed";
  const response = await fetch(
    `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?fields=${fields}&supportsAllDrives=true`,
    { headers: { Authorization: `Bearer ${token}` } }
  );

  if (response.status === 404) throw new Error("Attachment not found in Drive.");
  const meta = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(`Drive lookup failed (${response.status}): ${meta.error?.message || "unknown error"}`);

  if (meta.trashed) throw new Error("Attachment has been moved to Drive trash.");
  const parents = Array.isArray(meta.parents) ? meta.parents : [];
  if (!parents.includes(folderId)) {
    throw new Error("Attachment is not in the Security Hub attachments folder.");
  }

  return {
    id: meta.id,
    name: String(meta.name || "attachment"),
    mimeType: String(meta.mimeType || "application/octet-stream"),
    size: Number(meta.size || 0)
  };
}
