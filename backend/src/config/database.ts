import { Pool, QueryResult } from 'pg';
import { config } from './environment';

export const pool = new Pool(
  config.database.connectionString
    ? { connectionString: config.database.connectionString }
    : {
        host: config.database.host,
        port: config.database.port,
        database: config.database.database,
        user: config.database.user,
        password: config.database.password,
      }
);

export class Database {
  public static async query(text: string, params?: any[]): Promise<QueryResult> {
    try {
      return await pool.query(text, params);
    } catch (error) {
      console.error('Database query error:', error);
      throw error;
    }
  }
}
