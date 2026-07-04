// Mints a Google Drive resumable upload session for one attachment (v4.1).
//
// Flow: the signed-in officer's browser asks for a session, this function
// creates it server-side with the service account (passing the site's Origin
// so Google allows the browser's cross-origin PUTs), and the browser then
// streams the file's bytes directly to Google in chunks. No file bytes pass
// through Netlify, no base64 inflation, and interrupted uploads can resume.
//
// The session URL itself is the credential for that single upload — it grants
// no other Drive access and expires within a week (Google-enforced).

import path from "node:path";
import { json, requireOfficer, errorResponse } from "./lib/shared.mjs";
import { driveConfig, getDriveAccessToken } from "./lib/google-drive.mjs";

const MAX_FILE_BYTES = 50 * 1024 * 1024;

function safeName(name) {
  const parsed = path.basename(String(name || "attachment"));
  return parsed.replace(/[^a-zA-Z0-9._ -]/g, "_").slice(0, 120) || "attachment";
}

export default async (request) => {
  if (request.method !== "POST") return json(405, { ok: false, error: "Method not allowed." });

  try {
    await requireOfficer(request);
    const { folderId } = driveConfig();

    let body;
    try {
      body = JSON.parse(await request.text());
    } catch {
      return json(400, { ok: false, error: "Invalid JSON request." });
    }

    const name = safeName(body.name);
    const size = Number(body.size || 0);
    const mimeType = String(body.type || "application/octet-stream").slice(0, 200);

    if (!Number.isFinite(size) || size <= 0) throw new Error("Missing or invalid file size.");
    if (size > MAX_FILE_BYTES) throw new Error(`${name} is too large. Maximum file size is 50 MB.`);

    const token = await getDriveAccessToken();
    const origin = request.headers.get("origin") || new URL(request.url).origin;

    // Stamp the upload so files are traceable even before the report exists.
    const stamped = `${new Date().toISOString().slice(0, 10)}_${name}`;

    const initResponse = await fetch(
      "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json; charset=UTF-8",
          "X-Upload-Content-Type": mimeType,
          "X-Upload-Content-Length": String(size),
          Origin: origin
        },
        body: JSON.stringify({ name: stamped, parents: [folderId], mimeType })
      }
    );

    if (!initResponse.ok) {
      const detail = await initResponse.json().catch(() => ({}));
      throw new Error(`Could not start the Drive upload (${initResponse.status}): ${detail.error?.message || "check the Drive folder and service account setup"}`);
    }

    const sessionUrl = initResponse.headers.get("location");
    if (!sessionUrl) throw new Error("Drive did not return an upload session.");

    return json(200, { ok: true, sessionUrl, name: stamped });
  } catch (err) {
    return errorResponse(err);
  }
};

export const config = { path: "/api/upload-session" };
