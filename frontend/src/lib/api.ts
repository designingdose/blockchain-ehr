import { UserProfile, MedicalRecordItem } from './types';
import { API_BASE } from './config';
import { Session } from './session';

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = 'ApiError';
  }
}

interface RequestOptions {
  method?: 'GET' | 'POST';
  body?: unknown;
  /** Attach the session token (default). Public endpoints (enroll) pass false. */
  auth?: boolean;
  headers?: Record<string, string>;
  fallbackError: string;
}

export class ApiClient {
  /**
   * Single place that talks to the backend. The caller's identity is NEVER sent as a parameter: the server
   * derives it from the session token. A 401 triggers one silent re-login (e.g. after the token expired or an
   * admin verified this doctor) and a retry.
   */
  private static async request<T>(path: string, opts: RequestOptions): Promise<T> {
    const { method = 'GET', body, auth = true, headers = {}, fallbackError } = opts;

    const send = (token?: string) =>
      fetch(`${API_BASE}${path}`, {
        method,
        headers: {
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });

    let res = await send(auth ? await Session.ensureToken() : undefined);
    if (res.status === 401 && auth) {
      res = await send(await Session.refresh());
    }

    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new ApiError(res.status, json.error || fallbackError);
    return json.data as T;
  }

  public static enroll(params: {
    enrollmentId: string;
    role: string;
    publicKeyPEM: string;
    signingPublicKeyPEM: string;
    fullName?: string;
    /** Only for creating an admin: the operator-issued bootstrap token. */
    bootstrapToken?: string;
  }): Promise<UserProfile> {
    const { bootstrapToken, ...body } = params;
    return this.request<UserProfile>('/auth/enroll', {
      method: 'POST',
      body,
      auth: false,
      headers: bootstrapToken ? { 'x-bootstrap-token': bootstrapToken } : {},
      fallbackError: 'Enrollment failed',
    });
  }

  public static listDoctors(): Promise<UserProfile[]> {
    return this.request('/auth/doctors', { fallbackError: 'Failed to list doctors' });
  }

  public static verifyDoctor(doctorEnrollmentId: string): Promise<UserProfile> {
    return this.request('/auth/verify-doctor', { method: 'POST', body: { doctorEnrollmentId }, fallbackError: 'Verification failed' });
  }

  public static uploadRecord(payload: any): Promise<any> {
    return this.request('/records/upload', { method: 'POST', body: payload, fallbackError: 'Upload failed' });
  }

  public static listPatientRecords(patientId: string): Promise<MedicalRecordItem[]> {
    return this.request(`/records/patient/${encodeURIComponent(patientId)}`, { fallbackError: 'Failed to fetch records' });
  }

  public static grantAccess(recordId: string, payload: any): Promise<any> {
    return this.request(`/records/${encodeURIComponent(recordId)}/grant`, { method: 'POST', body: payload, fallbackError: 'Grant failed' });
  }

  public static revokeAccess(recordId: string, doctorEnrollmentId: string): Promise<any> {
    return this.request(`/records/${encodeURIComponent(recordId)}/revoke`, {
      method: 'POST',
      body: { doctorEnrollmentId },
      fallbackError: 'Revoke failed',
    });
  }

  public static getRecordForReading(recordId: string): Promise<any> {
    return this.request(`/records/${encodeURIComponent(recordId)}`, { fallbackError: 'Failed to read record' });
  }

  public static getAudit(recordId: string): Promise<any> {
    return this.request(`/records/${encodeURIComponent(recordId)}/audit`, { fallbackError: 'Audit fetch failed' });
  }
}
