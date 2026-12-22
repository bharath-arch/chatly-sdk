const SELECT_GROUPS = `
  SELECT g.id, g.name, g.created_at, json_agg(json_build_object(
    'id', u.id, 'username', u.username, 'publicKey', u.public_key, 'identityKey', u.public_key
  )) AS members
  FROM groups g
  JOIN group_members m ON m.group_id = g.id
  JOIN users u ON u.id = m.user_id`;

export class PostgreSQLGroupStore {
  constructor(pool) {
    this.pool = pool;
  }

  async create(group) {
    await this.inTransaction(async (client) => {
      await client.query('INSERT INTO groups (id, name, created_at) VALUES ($1, $2, $3)', [
        group.id,
        group.name,
        new Date(group.createdAt),
      ]);
      await insertMembers(client, group);
    });
    return group;
  }

  async save(group) {
    await this.inTransaction(async (client) => {
      await client.query('UPDATE groups SET name = $2 WHERE id = $1', [group.id, group.name]);
      await client.query('DELETE FROM group_members WHERE group_id = $1', [group.id]);
      await insertMembers(client, group);
    });
  }

  // Always reads the current members: they decide who gets the key for new messages
  async findById(id) {
    const result = await this.pool.query(`${SELECT_GROUPS} WHERE g.id = $1 GROUP BY g.id`, [id]);
    return result.rows[0] && toGroup(result.rows[0]);
  }

  async list() {
    const result = await this.pool.query(`${SELECT_GROUPS} GROUP BY g.id`);
    return result.rows.map(toGroup);
  }

  async inTransaction(work) {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await work(client);
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }
}

async function insertMembers(client, group) {
  await client.query(
    'INSERT INTO group_members (group_id, user_id) SELECT $1, unnest($2::text[])',
    [group.id, group.members.map((member) => member.id)]
  );
}

function toGroup(row) {
  return { id: row.id, name: row.name, members: row.members, createdAt: row.created_at.getTime() };
}
