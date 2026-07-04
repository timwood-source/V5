// Submits Incident Reports (IR-01) and Daily Activity Logs (DA-02).
// v4.1 changes:
//  - Attachments now live in Google Drive. The browser uploads directly to a
//    Drive resumable session minted by /api/upload-session, then submits only
//    Drive file IDs here. No file bytes or base64 pass through this function.
//  - Every submitted file ID is verified against Drive: it must exist, be
//    untrashed, and sit inside the hub's attachments folder. Officers cannot
//    reference arbitrary Drive files.
//  - The Sheet stores Drive file IDs only — never live download links.
//    Downloads happen through /api/download-attachment behind officer login.

import { json, getBackendConfig, requireOfficer, errorResponse } from "./lib/shared.mjs";
import { getVerifiedAttachmentMeta } from "./lib/google-drive.mjs";

const MAX_FILE_BYTES = 50 * 1024 * 1024;
const MAX_ATTACHMENTS = 10;

function validatePayload(incoming) {
  if (!incoming.submittedBy) throw new Error("Missing required field: submittedBy");
  if (!incoming.campus) throw new Error("Missing required field: campus");
  if (!incoming.location) throw new Error("Missing required field: location");
  if (!incoming.dateOfIncident) throw new Error("Missing required field: dateOfIncident");
  if (!incoming.timeOfIncident) throw new Error("Missing required field: timeOfIncident");
  if (!incoming.summary) throw new Error("Missing required field: summary");
  if (!incoming.roomNumber) throw new Error("Missing required field: roomNumber");

  if (incoming.reportType === "daily_activity") {
    if (!incoming.activityType) throw new Error("Missing required field: activityType");
  } else {
    if (!incoming.reportType) throw new Error("Missing required field: reportType");
    if (!incoming.priority) throw new Error("Missing required field: priority");
    if (!incoming.peopleInvolvedChoice) throw new Error("Missing required field: peopleInvolvedChoice");
    if (incoming.peopleInvolvedChoice === "Yes" && !incoming.peopleInvolved) {
      throw new Error("Missing required field: peopleInvolved");
    }
    if (!incoming.actionTaken) throw new Error("Missing required field: actionTaken");
  }
}

// Verifies each Drive file ID the browser claims to have uploaded and returns
// clean attachment records built from Drive's own metadata (not the client's).
async function verifyDriveAttachments(attachments) {
  if (!Array.isArray(attachments) || !attachments.length) return [];
  if (attachments.length > MAX_ATTACHMENTS) {
    throw new Error(`Too many attachments. Maximum is ${MAX_ATTACHMENTS} files per report.`);
  }

  const verified = [];
  for (const file of attachments) {
    const meta = await getVerifiedAttachmentMeta(file.driveFileId);
    if (meta.size > MAX_FILE_BYTES) {
      throw new Error(`${meta.name} is too large. Maximum file size is 50 MB.`);
    }
    verified.push({ name: meta.name, type: meta.mimeType, size: meta.size, driveFileId: meta.id });
  }
  return verified;
}

export default async (request) => {
  if (request.method !== "POST") return json(405, { ok: false, error: "Method not allowed." });

  try {
    const session = await requireOfficer(request);
    const { url, token } = getBackendConfig();

    let incoming;
    try {
      incoming = JSON.parse(await request.text());
    } catch {
      return json(400, { ok: false, error: "Invalid JSON request." });
    }

    // Verified identity wins over anything the browser typed.
    if (session.enabled && session.officer) {
      const verifiedName = session.officer.name || session.officer.email;
      if (verifiedName) incoming.submittedBy = verifiedName;
      incoming.submittedByVerified = session.officer.email || session.officer.sub;
    }

    validatePayload(incoming);

    const savedAttachments = await verifyDriveAttachments(incoming.attachments || []);

    // ID-only lines for the Sheet. Deliberately NOT clickable links: opening
    // a file requires signing in to the hub, so Sheet access alone is never
    // enough to read evidence.
    const attachmentLinks = savedAttachments
      .map((file) => `${file.name} — Drive file: ${file.driveFileId}`)
      .join("\n");

    const payload = {
      ...incoming,
      token,
      attachments: savedAttachments,
      attachmentCount: savedAttachments.length,
      attachmentLinks,
      attachmentNote: incoming.attachmentNote ||
        (savedAttachments.length ? "Files stored in Google Drive. Open attachments through the Security Hub — the Sheet holds file IDs only." : "")
    };

    delete payload.formMode;
    delete payload.reportId; // Apps Script assigns the sequential PHS/DAR number.

    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(payload)
    });

    const text = await response.text();
    let result;
    try {
      result = JSON.parse(text);
    } catch {
      return json(502, { ok: false, error: "Apps Script did not return JSON.", status: response.status });
    }

    return json(response.ok ? 200 : response.status, {
      ...result,
      attachmentsSaved: savedAttachments.length > 0,
      attachmentCount: savedAttachments.length,
      attachments: savedAttachments
    });
  } catch (err) {
    return errorResponse(err);
  }
};

export const config = { path: "/api/submit-report" };
