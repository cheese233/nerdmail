import type { JobQueuePort, OutboundQueueMessage } from "@nerdmail/backend-core";

export class CloudflareQueueAdapter<T = OutboundQueueMessage> implements JobQueuePort<T> {
  constructor(private readonly queue: Queue<T>) {}

  async enqueue(message: T, opts?: { readonly delaySeconds?: number }): Promise<void> {
    await this.queue.send(
      message,
      opts?.delaySeconds !== undefined ? { delaySeconds: opts.delaySeconds } : undefined,
    );
  }
}
