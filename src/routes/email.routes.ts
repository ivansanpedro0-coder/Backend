import { Router } from "express";
import { requireAdmin, requireAuth } from "../middleware/auth.middleware";
import { HttpError } from "../middleware/error.middleware";
import { asyncHandler } from "../utils/asyncHandler";

const router = Router();
router.use(asyncHandler(requireAuth), requireAdmin);

router.post("/send", asyncHandler(async (req, res) => {
  const { to, subject, message } = (req.body ?? {}) as {
    to?: unknown; subject?: unknown; message?: unknown;
  };
  if (typeof to !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to.trim())) {
    throw new HttpError(400, "Enter a valid recipient email address.");
  }
  if (typeof subject !== "string" || !subject.trim() || subject.length > 200) {
    throw new HttpError(400, "Subject is required and must be 200 characters or fewer.");
  }
  if (typeof message !== "string" || !message.trim() || message.length > 20000) {
    throw new HttpError(400, "Message is required and must be 20,000 characters or fewer.");
  }

  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.EMAIL_FROM;
  if (!apiKey || !from) {
    throw new HttpError(503, "Email sending is not configured. Add RESEND_API_KEY and EMAIL_FROM to the Server .env file.");
  }

  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from, to: [to.trim()], subject: subject.trim(), text: message.trim() }),
  });
  const result = await response.json().catch(() => ({})) as { message?: string; id?: string };
  if (!response.ok) {
    console.error("Email provider rejected message:", response.status, result.message);
    throw new HttpError(502, result.message || "The email provider could not send the message.");
  }
  res.status(200).json({ success: true, message: "Email sent successfully.", id: result.id });
}));

export default router;
