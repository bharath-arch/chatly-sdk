const SELECT_MESSAGES = `
  SELECT id, sender_id AS "senderId", receiver_id AS "receiverId", group_id AS "groupId",
         ciphertext, iv, timestamp, type, media
  FROM messages`;

export class PostgreSQLMessageStore {
  constructor(pool) {
    this.pool = pool;
  }

  async create(message) {
    await this.pool.query(
      `INSERT INTO messages (id, sender_id, receiver_id, group_id, ciphertext, iv, timestamp, type, media)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        message.id,
        message.senderId,
        message.receiverId ?? null,
        message.groupId ?? null,
        message.ciphertext,
        message.iv,
        message.timestamp,
        message.type,
        message.media ? JSON.stringify(message.media) : null,
      ]
    );
    return message;
  }

  async findById(id) {
    const result = await this.pool.query(`${SELECT_MESSAGES} WHERE id = $1`, [id]);
    return result.rows[0] && toMessage(result.rows[0]);
  }

  async delete(id) {
    await this.pool.query('DELETE FROM messages WHERE id = $1', [id]);
  }

  async listByUser(userId) {
    const result = await this.pool.query(
      `${SELECT_MESSAGES} WHERE receiver_id = $1 OR sender_id = $1 ORDER BY timestamp`,
      [userId]
    );
    return result.rows.map(toMessage);
  }

  async listByGroup(groupId) {
    const result = await this.pool.query(`${SELECT_MESSAGES} WHERE group_id = $1 ORDER BY timestamp`, [groupId]);
    return result.rows.map(toMessage);
  }
}

/** Leaves out empty fields. PostgreSQL returns BIGINT as text. */
function toMessage({ receiverId, groupId, media, timestamp, ...row }) {
  return {
    ...row,
    timestamp: Number(timestamp),
    ...(receiverId && { receiverId }),
    ...(groupId && { groupId }),
    ...(media && { media }),
  };
}
