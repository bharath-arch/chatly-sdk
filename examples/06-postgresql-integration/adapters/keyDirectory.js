// Runs on your server. Before calling it, check who is asking: users may only put or
// add their own keys. Rate-limit claimKeys(), which uses up a key on every call.
export class PostgreSQLKeyDirectory {
  constructor(pool) {
    this.pool = pool;
  }

  async getDeviceKeys(userId) {
    const result = await this.pool.query('SELECT * FROM device_keys WHERE user_id = $1', [userId]);
    return result.rows[0] && toDeviceKeys(result.rows[0]);
  }

  async putDeviceKeys(keys) {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      // A new identity makes the old one-time keys useless; they are deleted with it
      await client.query(
        'DELETE FROM device_keys WHERE user_id = $1 AND identity_key <> $2',
        [keys.userId, keys.identityKey]
      );
      await client.query(
        `INSERT INTO device_keys
           (user_id, identity_key, signing_key, signature, fallback_key, fallback_signature)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (user_id) DO UPDATE SET
           identity_key = EXCLUDED.identity_key,
           signing_key = EXCLUDED.signing_key,
           signature = EXCLUDED.signature,
           fallback_key = EXCLUDED.fallback_key,
           fallback_signature = EXCLUDED.fallback_signature`,
        [
          keys.userId,
          keys.identityKey,
          keys.signingKey,
          keys.signature,
          keys.fallbackKey.key,
          keys.fallbackKey.signature,
        ]
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async addOneTimeKeys(userId, identityKey, keys) {
    // The foreign key on (user_id, identity_key) rejects keys for a replaced identity
    await this.pool.query(
      `INSERT INTO one_time_keys (user_id, identity_key, key, signature)
       SELECT $1, $2, * FROM unnest($3::text[], $4::text[])`,
      [userId, identityKey, keys.map((k) => k.key), keys.map((k) => k.signature)]
    );
  }

  async countOneTimeKeys(userId) {
    const result = await this.pool.query(
      'SELECT count(*)::int AS count FROM one_time_keys WHERE user_id = $1',
      [userId]
    );
    return result.rows[0].count;
  }

  async claimKeys(userId) {
    // SKIP LOCKED gives simultaneous callers different keys
    const result = await this.pool.query(
      `WITH claimed AS (
         DELETE FROM one_time_keys
         WHERE id = (
           SELECT id FROM one_time_keys
           WHERE user_id = $1 ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED
         )
         RETURNING identity_key, key, signature
       )
       SELECT d.*, c.key AS one_time_key, c.signature AS one_time_signature
       FROM device_keys d
       LEFT JOIN claimed c ON c.identity_key = d.identity_key
       WHERE d.user_id = $1`,
      [userId]
    );
    const row = result.rows[0];
    if (!row) return undefined;
    const deviceKeys = toDeviceKeys(row);
    return row.one_time_key
      ? { deviceKeys, oneTimeKey: { key: row.one_time_key, signature: row.one_time_signature } }
      : { deviceKeys };
  }
}

function toDeviceKeys(row) {
  return {
    userId: row.user_id,
    identityKey: row.identity_key,
    signingKey: row.signing_key,
    signature: row.signature,
    fallbackKey: { key: row.fallback_key, signature: row.fallback_signature },
  };
}
