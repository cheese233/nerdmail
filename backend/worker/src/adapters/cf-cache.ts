import type { CachePort } from "@nerdmail/backend-core";

export class CloudflareCacheAdapter implements CachePort {
  async match(request: Request): Promise<Response | null> {
    const cache = (caches as unknown as { default?: Cache }).default;
    if (!cache) return null;
    const hit = await cache.match(request);
    return hit ?? null;
  }

  async put(request: Request, response: Response): Promise<void> {
    const cache = (caches as unknown as { default?: Cache }).default;
    if (!cache) return;
    await cache.put(request, response);
  }
}
