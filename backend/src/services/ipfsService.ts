import { config } from '../config/environment';
import { ServiceUnavailableError } from '../errors';

export interface IPFSUploadResult {
  cid: string;
  size: number;
}

export class IPFSService {
  // In-memory fallback storage. ONLY used when config.allowMocks is true (tests / explicit local demo).
  private static mockStore = new Map<string, Buffer>();

  /**
   * Upload encrypted file buffer to IPFS.
   * Supports local Kubo IPFS node or Cloud Pinata API.
   */
  public static async uploadEncryptedFile(fileBuffer: Buffer): Promise<IPFSUploadResult> {
    if (config.ipfs.usePinata && config.ipfs.pinataApiKey) {
      const formData = new FormData();
      formData.append('file', new Blob([fileBuffer]));

      const res = await fetch('https://api.pinata.cloud/pinning/pinFileToIPFS', {
        method: 'POST',
        headers: {
          pinata_api_key: config.ipfs.pinataApiKey,
          pinata_secret_api_key: config.ipfs.pinataSecretKey
        },
        body: formData
      });

      const data = (await res.json().catch(() => ({}))) as any;
      if (!res.ok || !data.IpfsHash) {
        throw new ServiceUnavailableError(`Pinata upload failed (HTTP ${res.status}).`);
      }
      return { cid: data.IpfsHash, size: fileBuffer.length };
    }

    // Local Kubo IPFS node (/api/v0/add)
    try {
      const formData = new FormData();
      formData.append('file', new Blob([fileBuffer]));

      const res = await fetch(`${config.ipfs.url}/api/v0/add`, { method: 'POST', body: formData });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = (await res.json()) as any;
      return { cid: data.Hash, size: Number(data.Size) || fileBuffer.length };
    } catch (err) {
      if (!config.allowMocks) {
        throw new ServiceUnavailableError(`IPFS unavailable: ${(err as Error).message}`);
      }
    }

    // Local deterministic CID generator for tests / explicit local demo only
    const crypto = await import('crypto');
    const hash = crypto.createHash('sha256').update(fileBuffer).digest('hex');
    const cid = `QmMock${hash.substring(0, 42)}`;
    this.mockStore.set(cid, fileBuffer);

    return { cid, size: fileBuffer.length };
  }

  /**
   * Retrieve encrypted file buffer by IPFS CID.
   */
  public static async getEncryptedFile(cid: string): Promise<Buffer> {
    if (config.allowMocks && this.mockStore.has(cid)) {
      return this.mockStore.get(cid)!;
    }

    try {
      const res = await fetch(`${config.ipfs.gateway}/${cid}`);
      if (res.ok) {
        return Buffer.from(await res.arrayBuffer());
      }
    } catch {
      // handled below
    }

    throw new ServiceUnavailableError(`IPFS: Content with CID '${cid}' could not be retrieved.`);
  }
}
