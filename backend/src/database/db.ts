import { Database } from '../config/database';
import { config } from '../config/environment';
import { ConflictError } from '../errors';

export interface UserRow {
  id: string;
  enrollment_id: string;
  msp_id: string;
  role: string;
  public_key: string;
  signing_public_key?: string | null;
  is_verified: boolean;
  full_name?: string;
  created_at?: Date;
}

export interface MedicalRecordRow {
  id: string;
  record_id: string;
  patient_enrollment_id: string;
  creator_enrollment_id: string;
  record_type: string;
  title: string;
  description?: string;
  ipfs_cid: string;
  file_hash: string;
  file_size_bytes?: number;
  mime_type?: string;
  created_at?: Date;
}

export interface AccessKeyRow {
  id: string;
  record_id: string;
  grantee_enrollment_id: string;
  encrypted_symmetric_key: string;
  iv: string;
  auth_tag: string;
  status: string;
  expires_at?: Date;
}

export interface AuthChallengeRow {
  id: string;
  enrollment_id: string;
  nonce: string;
  expires_at: Date;
  consumed_at?: Date | null;
}

/** An unexpired, unrevoked session joined with its user's CURRENT role / verification state. */
export interface ActiveSessionRow {
  sid: string;
  enrollment_id: string;
  expires_at: Date;
  role: string;
  msp_id: string;
  is_verified: boolean;
}

export interface FabricIdentityRow {
  enrollment_id: string;
  msp_id: string;
  certificate_pem: string;
  encrypted_private_key: string;
  wrapped_dek: string;
  kek_id: string;
  created_at?: Date;
  rotated_at?: Date | null;
}

export interface AuditLogRow {
  id: string;
  tx_id: string;
  block_number?: number;
  record_id: string;
  event_type: string;
  actor_enrollment_id: string;
  actor_msp_id: string;
  timestamp: Date;
  details?: any;
}

// In-memory repository. ONLY used when config.allowMocks is true (tests / explicit local demo).
class MockDBStore {
  public users = new Map<string, UserRow>();
  public records = new Map<string, MedicalRecordRow>();
  public accessKeys = new Map<string, AccessKeyRow>();
  public auditLogs: AuditLogRow[] = [];
  public identities = new Map<string, FabricIdentityRow>();
  public challenges = new Map<string, AuthChallengeRow>();
  public sessions = new Map<string, { sid: string; enrollment_id: string; expires_at: Date; revoked_at: Date | null }>();
}
export const mockStore = new MockDBStore();

/**
 * Run a live Postgres operation. If Postgres fails, errors propagate unless mocks are explicitly
 * allowed, in which case the in-memory fallback runs. A *successful* query that returns no rows
 * is a real answer and is never replaced by mock data.
 */
async function withFallback<T>(live: () => Promise<T>, fallback: () => T): Promise<T> {
  try {
    return await live();
  } catch (err) {
    if (err instanceof ConflictError) throw err;
    if (!config.allowMocks) throw err;
    return fallback();
  }
}

const PG_UNIQUE_VIOLATION = '23505';

export class DBService {
  /**
   * Registers a NEW user. Never overwrites an existing identity: replacing a user's public key
   * would let an attacker receive keys wrapped for the victim. Key rotation must be a separate,
   * authenticated operation.
   */
  public static async createUser(user: Omit<UserRow, 'id' | 'created_at' | 'updated_at'>): Promise<UserRow> {
    return withFallback(
      async () => {
        try {
          const res = await Database.query(
            `INSERT INTO users (enrollment_id, msp_id, role, public_key, signing_public_key, is_verified, full_name)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING *`,
            [user.enrollment_id, user.msp_id, user.role, user.public_key, user.signing_public_key || null, user.is_verified, user.full_name || '']
          );
          return res.rows[0] as UserRow;
        } catch (err: any) {
          if (err && err.code === PG_UNIQUE_VIOLATION) {
            throw new ConflictError(`Identity '${user.enrollment_id}' is already enrolled.`);
          }
          throw err;
        }
      },
      () => {
        if (mockStore.users.has(user.enrollment_id)) {
          throw new ConflictError(`Identity '${user.enrollment_id}' is already enrolled.`);
        }
        const fullUser: UserRow = {
          ...user,
          id: `user_${Date.now()}_${Math.random().toString(36).substring(7)}`,
          created_at: new Date()
        };
        mockStore.users.set(user.enrollment_id, fullUser);
        return fullUser;
      }
    );
  }

  public static async setUserVerified(enrollmentId: string, isVerified: boolean): Promise<UserRow | null> {
    return withFallback(
      async () => {
        const res = await Database.query(
          `UPDATE users SET is_verified = $2, updated_at = CURRENT_TIMESTAMP
           WHERE enrollment_id = $1 RETURNING *`,
          [enrollmentId, isVerified]
        );
        return (res.rows[0] as UserRow) || null;
      },
      () => {
        const existing = mockStore.users.get(enrollmentId);
        if (!existing) return null;
        existing.is_verified = isVerified;
        return existing;
      }
    );
  }

  public static async getUserByEnrollmentId(enrollmentId: string): Promise<UserRow | null> {
    return withFallback(
      async () => {
        const res = await Database.query('SELECT * FROM users WHERE enrollment_id = $1', [enrollmentId]);
        return (res.rows[0] as UserRow) || null;
      },
      () => mockStore.users.get(enrollmentId) || null
    );
  }

  public static async listUsersByRole(role: string): Promise<UserRow[]> {
    return withFallback(
      async () => {
        const res = await Database.query('SELECT * FROM users WHERE role = $1 ORDER BY created_at ASC', [role]);
        return res.rows as UserRow[];
      },
      () => Array.from(mockStore.users.values()).filter((u) => u.role === role)
    );
  }

  public static async createRecord(rec: Omit<MedicalRecordRow, 'id' | 'created_at'>): Promise<MedicalRecordRow> {
    return withFallback(
      async () => {
        const res = await Database.query(
          `INSERT INTO medical_records (record_id, patient_enrollment_id, creator_enrollment_id, record_type, title, description, ipfs_cid, file_hash, file_size_bytes, mime_type)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           RETURNING *`,
          [rec.record_id, rec.patient_enrollment_id, rec.creator_enrollment_id, rec.record_type, rec.title, rec.description || '', rec.ipfs_cid, rec.file_hash, rec.file_size_bytes || 0, rec.mime_type || '']
        );
        return res.rows[0] as MedicalRecordRow;
      },
      () => {
        const fullRec: MedicalRecordRow = {
          ...rec,
          id: `rec_${Date.now()}_${Math.random().toString(36).substring(7)}`,
          created_at: new Date()
        };
        mockStore.records.set(rec.record_id, fullRec);
        return fullRec;
      }
    );
  }

  public static async getRecord(recordId: string): Promise<MedicalRecordRow | null> {
    return withFallback(
      async () => {
        const res = await Database.query('SELECT * FROM medical_records WHERE record_id = $1', [recordId]);
        return (res.rows[0] as MedicalRecordRow) || null;
      },
      () => mockStore.records.get(recordId) || null
    );
  }

  public static async listPatientRecords(patientEnrollmentId: string): Promise<MedicalRecordRow[]> {
    return withFallback(
      async () => {
        const res = await Database.query(
          'SELECT * FROM medical_records WHERE patient_enrollment_id = $1 ORDER BY created_at DESC',
          [patientEnrollmentId]
        );
        return res.rows as MedicalRecordRow[];
      },
      () => Array.from(mockStore.records.values()).filter((r) => r.patient_enrollment_id === patientEnrollmentId)
    );
  }

  public static async saveAccessKey(keyData: Omit<AccessKeyRow, 'id' | 'created_at' | 'updated_at'>): Promise<AccessKeyRow> {
    return withFallback(
      async () => {
        const res = await Database.query(
          `INSERT INTO record_access_keys (record_id, grantee_enrollment_id, encrypted_symmetric_key, iv, auth_tag, status, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           ON CONFLICT (record_id, grantee_enrollment_id) DO UPDATE SET
             encrypted_symmetric_key = EXCLUDED.encrypted_symmetric_key,
             iv = EXCLUDED.iv,
             auth_tag = EXCLUDED.auth_tag,
             status = EXCLUDED.status,
             expires_at = EXCLUDED.expires_at,
             updated_at = CURRENT_TIMESTAMP
           RETURNING *`,
          [keyData.record_id, keyData.grantee_enrollment_id, keyData.encrypted_symmetric_key, keyData.iv, keyData.auth_tag, keyData.status, keyData.expires_at || null]
        );
        return res.rows[0] as AccessKeyRow;
      },
      () => {
        const key = `${keyData.record_id}_${keyData.grantee_enrollment_id}`;
        const fullKey: AccessKeyRow = { ...keyData, id: `grant_${Date.now()}` };
        mockStore.accessKeys.set(key, fullKey);
        return fullKey;
      }
    );
  }

  public static async getAccessKey(recordId: string, granteeEnrollmentId: string): Promise<AccessKeyRow | null> {
    return withFallback(
      async () => {
        const res = await Database.query(
          'SELECT * FROM record_access_keys WHERE record_id = $1 AND grantee_enrollment_id = $2',
          [recordId, granteeEnrollmentId]
        );
        return (res.rows[0] as AccessKeyRow) || null;
      },
      () => mockStore.accessKeys.get(`${recordId}_${granteeEnrollmentId}`) || null
    );
  }

  public static async insertAuditLog(log: Omit<AuditLogRow, 'id'>): Promise<AuditLogRow> {
    return withFallback(
      async () => {
        const res = await Database.query(
          `INSERT INTO audit_logs (tx_id, block_number, record_id, event_type, actor_enrollment_id, actor_msp_id, timestamp, details)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING *`,
          [log.tx_id, log.block_number || null, log.record_id, log.event_type, log.actor_enrollment_id, log.actor_msp_id, log.timestamp, JSON.stringify(log.details || {})]
        );
        return res.rows[0] as AuditLogRow;
      },
      () => {
        const fullLog: AuditLogRow = {
          ...log,
          id: `audit_${Date.now()}_${Math.random().toString(36).substring(7)}`
        };
        mockStore.auditLogs.unshift(fullLog);
        return fullLog;
      }
    );
  }

  public static async getAuditLogs(recordId: string): Promise<AuditLogRow[]> {
    return withFallback(
      async () => {
        const res = await Database.query(
          'SELECT * FROM audit_logs WHERE record_id = $1 ORDER BY timestamp DESC',
          [recordId]
        );
        return res.rows as AuditLogRow[];
      },
      () => mockStore.auditLogs.filter((a) => a.record_id === recordId)
    );
  }

  // --- Fabric identity vault rows (ciphertext only; see services/identityVault.ts) ---

  /** Insert or replace (certificate re-issue / key rotation) a user's encrypted Fabric identity. */
  public static async saveIdentity(row: Omit<FabricIdentityRow, 'created_at' | 'rotated_at'>): Promise<FabricIdentityRow> {
    return withFallback(
      async () => {
        const res = await Database.query(
          `INSERT INTO fabric_identities (enrollment_id, msp_id, certificate_pem, encrypted_private_key, wrapped_dek, kek_id)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (enrollment_id) DO UPDATE SET
             msp_id = EXCLUDED.msp_id,
             certificate_pem = EXCLUDED.certificate_pem,
             encrypted_private_key = EXCLUDED.encrypted_private_key,
             wrapped_dek = EXCLUDED.wrapped_dek,
             kek_id = EXCLUDED.kek_id,
             rotated_at = CURRENT_TIMESTAMP
           RETURNING *`,
          [row.enrollment_id, row.msp_id, row.certificate_pem, row.encrypted_private_key, row.wrapped_dek, row.kek_id]
        );
        return res.rows[0] as FabricIdentityRow;
      },
      () => {
        const full: FabricIdentityRow = { ...row, created_at: new Date() };
        mockStore.identities.set(row.enrollment_id, full);
        return full;
      }
    );
  }

  public static async getIdentity(enrollmentId: string): Promise<FabricIdentityRow | null> {
    return withFallback(
      async () => {
        const res = await Database.query('SELECT * FROM fabric_identities WHERE enrollment_id = $1', [enrollmentId]);
        return (res.rows[0] as FabricIdentityRow) || null;
      },
      () => mockStore.identities.get(enrollmentId) || null
    );
  }

  public static async deleteIdentity(enrollmentId: string): Promise<void> {
    await withFallback(
      async () => {
        await Database.query('DELETE FROM fabric_identities WHERE enrollment_id = $1', [enrollmentId]);
      },
      () => {
        mockStore.identities.delete(enrollmentId);
      }
    );
  }

  public static async listIdentitiesNotUnderKek(kekId: string): Promise<FabricIdentityRow[]> {
    return withFallback(
      async () => {
        const res = await Database.query('SELECT * FROM fabric_identities WHERE kek_id <> $1', [kekId]);
        return res.rows as FabricIdentityRow[];
      },
      () => Array.from(mockStore.identities.values()).filter((r) => r.kek_id !== kekId)
    );
  }

  // --- Authentication: challenges and sessions ---

  public static async createChallenge(row: AuthChallengeRow): Promise<void> {
    await withFallback(
      async () => {
        await Database.query(
          'INSERT INTO auth_challenges (id, enrollment_id, nonce, expires_at) VALUES ($1, $2, $3, $4)',
          [row.id, row.enrollment_id, row.nonce, row.expires_at]
        );
      },
      () => {
        mockStore.challenges.set(row.id, { ...row, consumed_at: null });
      }
    );
  }

  /** Atomically marks a challenge consumed. Returns it only if it was unused and unexpired: single use. */
  public static async consumeChallenge(id: string): Promise<AuthChallengeRow | null> {
    return withFallback(
      async () => {
        const res = await Database.query(
          `UPDATE auth_challenges SET consumed_at = CURRENT_TIMESTAMP
           WHERE id = $1 AND consumed_at IS NULL AND expires_at > CURRENT_TIMESTAMP
           RETURNING *`,
          [id]
        );
        return (res.rows[0] as AuthChallengeRow) || null;
      },
      () => {
        const row = mockStore.challenges.get(id);
        if (!row || row.consumed_at || row.expires_at.getTime() <= Date.now()) return null;
        row.consumed_at = new Date();
        return row;
      }
    );
  }

  public static async createSession(row: { sid: string; enrollment_id: string; expires_at: Date }): Promise<void> {
    await withFallback(
      async () => {
        await Database.query('INSERT INTO auth_sessions (sid, enrollment_id, expires_at) VALUES ($1, $2, $3)', [
          row.sid,
          row.enrollment_id,
          row.expires_at
        ]);
      },
      () => {
        mockStore.sessions.set(row.sid, { ...row, revoked_at: null });
      }
    );
  }

  public static async getActiveSession(sid: string): Promise<ActiveSessionRow | null> {
    return withFallback(
      async () => {
        const res = await Database.query(
          `SELECT s.sid, s.enrollment_id, s.expires_at, u.role, u.msp_id, u.is_verified
           FROM auth_sessions s JOIN users u ON u.enrollment_id = s.enrollment_id
           WHERE s.sid = $1 AND s.revoked_at IS NULL AND s.expires_at > CURRENT_TIMESTAMP`,
          [sid]
        );
        return (res.rows[0] as ActiveSessionRow) || null;
      },
      () => {
        const session = mockStore.sessions.get(sid);
        if (!session || session.revoked_at || session.expires_at.getTime() <= Date.now()) return null;
        const user = mockStore.users.get(session.enrollment_id);
        if (!user) return null;
        return {
          sid: session.sid,
          enrollment_id: session.enrollment_id,
          expires_at: session.expires_at,
          role: user.role,
          msp_id: user.msp_id,
          is_verified: user.is_verified
        };
      }
    );
  }

  public static async revokeSession(sid: string): Promise<void> {
    await withFallback(
      async () => {
        await Database.query('UPDATE auth_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE sid = $1 AND revoked_at IS NULL', [sid]);
      },
      () => {
        const session = mockStore.sessions.get(sid);
        if (session && !session.revoked_at) session.revoked_at = new Date();
      }
    );
  }

  public static async revokeSessionsForUser(enrollmentId: string): Promise<void> {
    await withFallback(
      async () => {
        await Database.query(
          'UPDATE auth_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE enrollment_id = $1 AND revoked_at IS NULL',
          [enrollmentId]
        );
      },
      () => {
        for (const session of mockStore.sessions.values()) {
          if (session.enrollment_id === enrollmentId && !session.revoked_at) session.revoked_at = new Date();
        }
      }
    );
  }

  /** Housekeeping: drop challenges and sessions that expired more than a day ago. */
  public static async purgeExpiredAuth(): Promise<void> {
    await withFallback(
      async () => {
        await Database.query("DELETE FROM auth_challenges WHERE expires_at < CURRENT_TIMESTAMP - INTERVAL '1 day'");
        await Database.query("DELETE FROM auth_sessions WHERE expires_at < CURRENT_TIMESTAMP - INTERVAL '1 day'");
      },
      () => {
        const cutoff = Date.now() - 24 * 3600 * 1000;
        for (const [id, c] of mockStore.challenges) if (c.expires_at.getTime() < cutoff) mockStore.challenges.delete(id);
        for (const [sid, s] of mockStore.sessions) if (s.expires_at.getTime() < cutoff) mockStore.sessions.delete(sid);
      }
    );
  }

  /** Records of one patient that a doctor currently holds an active, unexpired access key for. */
  public static async listRecordsGrantedTo(doctorEnrollmentId: string, patientEnrollmentId: string): Promise<MedicalRecordRow[]> {
    return withFallback(
      async () => {
        const res = await Database.query(
          `SELECT r.* FROM medical_records r
           JOIN record_access_keys k ON k.record_id = r.record_id
           WHERE r.patient_enrollment_id = $1 AND k.grantee_enrollment_id = $2
             AND k.status = 'ACTIVE' AND (k.expires_at IS NULL OR k.expires_at > CURRENT_TIMESTAMP)
           ORDER BY r.created_at DESC`,
          [patientEnrollmentId, doctorEnrollmentId]
        );
        return res.rows as MedicalRecordRow[];
      },
      () =>
        Array.from(mockStore.records.values()).filter((r) => {
          if (r.patient_enrollment_id !== patientEnrollmentId) return false;
          const key = mockStore.accessKeys.get(`${r.record_id}_${doctorEnrollmentId}`);
          return !!key && key.status === 'ACTIVE' && (!key.expires_at || new Date(key.expires_at).getTime() > Date.now());
        })
    );
  }
}
