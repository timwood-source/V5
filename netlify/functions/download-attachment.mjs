// Serves report attachments from Google Drive (v4.1).
//
// Access model: the caller must be a signed-in officer (Auth0). There are no
// bearer links — the Sheet stores Drive file IDs only, and this function is
// the single door to the files. It verifies the requested file actually lives
// in the hub's attachments folder before streaming it, so a stolen or guessed
// file ID from outside that folder returns nothing.

import path from "node:path";
import { json, requireOfficer, errorResponse } from "./lib/shared.mjs";
import { getDriveAccessToken, getVerifiedAttachmentMeta } from "./lib/google-drive.mjs";

function safeDownloadName(name) {
  return path.basename(String(name || "attachment")).replace(/["\r\n]/g, "_") || "attachment";
}

export default async (request) => {
  if (request.method !== "GET") return json(405, { ok: false, error: "Method not allowed." });

  try {
    await requireOfficer(request);

    const url = new URL(request.url);
    const id = url.searchParams.get("id") || "";
    if (!id) return json(400, { ok: false, error: "Missing attachment ID." });

    const meta = await getVerifiedAttachmentMeta(id);
    const token = await getDriveAccessToken();

    const fileResponse = await fetch(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(meta.id)}?alt=media&supportsAllDrives=true`,
      { headers: { Authorization: `Bearer ${token}` } }
    );

    if (!fileResponse.ok || !fileResponse.body) {
      return json(502, { ok: false, error: `Drive did not return the file (${fileResponse.status}).` });
    }

    const headers = {
      "Content-Type": meta.mimeType,
      "Content-Disposition": `attachment; filename="${safeDownloadName(meta.name)}"`,
      "Cache-Control": "no-store"
    };
    if (meta.size) headers["Content-Length"] = String(meta.size);

    return new Response(fileResponse.body, { status: 200, headers });
  } catch (err) {
    return errorResponse(err);
  }
};

export const config = { path: "/api/download-attachment" };
