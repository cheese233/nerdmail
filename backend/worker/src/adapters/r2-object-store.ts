import type { ObjectStore } from "@nerdmail/backend-core";

export class R2ObjectStore implements ObjectStore {
  constructor(private readonly bucket: R2Bucket) {}

  async get(key: string): Promise<Uint8Array | null> {
    const obj = await this.bucket.get(key);
    if (!obj) return null;
    return new Uint8Array(await obj.arrayBuffer());
  }

  async put(key: string, body: Uint8Array, contentType?: string): Promise<void> {
    await this.bucket.put(key, body, {
      httpMetadata: contentType ? { contentType } : undefined,
    });
  }

  async delete(key: string): Promise<void> {
    await this.bucket.delete(key);
  }

  async head(key: string): Promise<{ size: number } | null> {
    const obj = await this.bucket.head(key);
    return obj ? { size: obj.size } : null;
  }
}
