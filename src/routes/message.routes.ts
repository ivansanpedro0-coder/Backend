import { Router } from "express";
import { pool } from "../config/database";
import { getAuthUser, requireAuth } from "../middleware/auth.middleware";
import { HttpError } from "../middleware/error.middleware";
import { asyncHandler } from "../utils/asyncHandler";

const router = Router();
router.use(asyncHandler(requireAuth));

router.get("/", asyncHandler(async (_req, res) => {
  const me = getAuthUser(res);
  const result = await pool.query(
    `SELECT m.id, m.user_id AS "userId", m.user_name AS "userName",
            m.sender_id AS "senderId", m.sender_name AS "senderName",
            m.sender_role AS "senderRole", m.message_text AS text,
            m.sent_at AS "sentAt", m.read_by AS "readBy"
     FROM messages m
     WHERE ($1::text = 'admin' OR m.user_id = $2::uuid)
     ORDER BY m.sent_at ASC`, [me.role, me.id]
  );
  res.json({ success: true, data: result.rows });
}));

router.post("/", asyncHandler(async (req, res) => {
  const me = getAuthUser(res);
  const text = typeof req.body?.text === "string" ? req.body.text.trim() : "";
  const targetId = me.role === "admin" ? req.body?.userId : me.id;
  if (!text || text.length > 4000) throw new HttpError(400, "Message must contain 1 to 4000 characters.");
  if (typeof targetId !== "string") throw new HttpError(400, "A member must be selected.");
  const member = await pool.query(`SELECT id, first_name, last_name, role FROM users_info WHERE id = $1`, [targetId]);
  const target = member.rows[0];
  if (!target || target.role !== "user") throw new HttpError(404, "Member not found.");
  const userName = `${target.first_name} ${target.last_name}`.trim();
  const senderName = `${me.first_name} ${me.last_name}`.trim();
  const result = await pool.query(
    `INSERT INTO messages (user_id, user_name, sender_id, sender_name, sender_role, message_text, read_by)
     VALUES ($1, $2, $3, $4, $5, $6, ARRAY[$3]::uuid[])
     RETURNING id, user_id AS "userId", user_name AS "userName", sender_id AS "senderId",
       sender_name AS "senderName", sender_role AS "senderRole", message_text AS text,
       sent_at AS "sentAt", read_by AS "readBy"`,
    [targetId, userName, me.id, senderName, me.role, text]
  );
  res.status(201).json({ success: true, data: result.rows[0] });
}));

router.post("/:userId/read", asyncHandler(async (req, res) => {
  const me = getAuthUser(res);
  const userId = me.role === "admin" ? req.params.userId : me.id;
  if (me.role === "user" && req.params.userId !== me.id) throw new HttpError(403, "Not allowed.");
  await pool.query(
    `UPDATE messages SET read_by = array_append(read_by, $1::uuid)
     WHERE user_id = $2 AND sender_id <> $1 AND NOT ($1::uuid = ANY(read_by))`, [me.id, userId]
  );
  res.json({ success: true });
}));
export default router;
